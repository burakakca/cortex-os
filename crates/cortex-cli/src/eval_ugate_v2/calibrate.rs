//! Multi-architecture real-`multilingual-e5-small` `DecisionHead` calibrator and shootout
//! (`384 -> 64 -> 4` vs. `384 -> 16 -> 4` vs. regularized `384 -> 4` linear with temperature
//! scaling and `||delta||_2 = 0.13` perturbation robustness), writing `decision_head_mlp.f16`
//! and atomic `decision_head_mlp.provenance.json` (`ADR-0029` §2–§3).

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use super::super::schema::{
        DEFAULT_UGATE_V2_BENCHMARK_FILENAME, DecisionHeadProvenance,
        DecisionHeadProvenanceMetrics, LabeledUtterance, canonical_train_val_splits_blake3,
        load_ugate_v2_benchmark, validate_benchmark_integrity,
    };
    use crate::commands::common::resolve_cortex_home_dir;
    use crate::neural_embed::{
        EmbedderResolveOptions, EmbedderSelectionMode, resolve_workspace_embedder_detailed,
    };
    use cortex_core::ugate::decision_head::{encode_f16_linear, encode_f16_mlp, inspect_f16_header};
    use cortex_core::{
        DECISION_HEAD_INPUT_DIM, DECISION_HEAD_NUM_CLASSES, DecisionHead, IntentClass,
        PrefilterOutcome, prefilter_sentence, split_sentences_for_ingest,
    };
    use std::fs;
    use std::path::{Path, PathBuf};

    const SEED_INIT: u64 = 0xC07E_0390_5EED_0001;
    const SEED_TRAIN: u64 = 0x5A17_3900_CAFE_BABE;
    const SEED_PERTURB: u64 = 0xD017_0130_A1B2_C3D4;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn next_f32_unit(&mut self) -> f32 {
            ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
        }
        fn uniform(&mut self, lo: f32, hi: f32) -> f32 {
            lo + (hi - lo) * self.next_f32_unit()
        }
    }

    #[derive(Clone, Copy)]
    struct AdamwCfg {
        lr: f32,
        wd: f32,
        b1t: f32,
        b2t: f32,
    }

    fn adamw_step(w: &mut f32, g: f32, m: &mut f32, v: &mut f32, cfg: AdamwCfg) {
        *m = 0.9 * *m + 0.1 * g;
        *v = 0.999 * *v + 0.001 * g * g;
        *w -= cfg.lr * ((*m / (1.0 - cfg.b1t)) / ((*v / (1.0 - cfg.b2t)).sqrt() + 1e-8) + cfg.wd * *w);
    }

    fn softmax_f32(logits: [f32; DECISION_HEAD_NUM_CLASSES]) -> [f32; DECISION_HEAD_NUM_CLASSES] {
        let max_l = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let mut probs = [0.0f32; DECISION_HEAD_NUM_CLASSES];
        let mut sum = 0.0f32;
        for c in 0..DECISION_HEAD_NUM_CLASSES {
            probs[c] = (logits[c] - max_l).exp();
            sum += probs[c];
        }
        let inv = 1.0 / sum.max(f32::MIN_POSITIVE);
        for p in &mut probs {
            *p *= inv;
        }
        probs
    }

    #[derive(Clone)]
    struct DynamicMlp {
        hidden: usize,
        w1: Vec<[f32; DECISION_HEAD_INPUT_DIM]>,
        b1: Vec<f32>,
        w2: Vec<f32>, // row-major [DECISION_HEAD_NUM_CLASSES * hidden]
        b2: [f32; DECISION_HEAD_NUM_CLASSES],
    }

    impl DynamicMlp {
        fn zeros(hidden: usize) -> Self {
            Self {
                hidden,
                w1: vec![[0.0; DECISION_HEAD_INPUT_DIM]; hidden],
                b1: vec![0.0; hidden],
                w2: vec![0.0; DECISION_HEAD_NUM_CLASSES * hidden],
                b2: [0.0; DECISION_HEAD_NUM_CLASSES],
            }
        }

        fn xavier_init(hidden: usize, seed: u64) -> Self {
            let mut rng = SplitMix64(seed);
            let lim1 = (6.0f32 / (DECISION_HEAD_INPUT_DIM + hidden) as f32).sqrt();
            let lim2 = (6.0f32 / (hidden + DECISION_HEAD_NUM_CLASSES) as f32).sqrt();
            let mut p = Self::zeros(hidden);
            for row in &mut p.w1 {
                for x in row.iter_mut() {
                    *x = rng.uniform(-lim1, lim1);
                }
            }
            for x in &mut p.w2 {
                *x = rng.uniform(-lim2, lim2);
            }
            p
        }

        fn logits_and_hidden(&self, x: &[f32]) -> (Vec<f32>, [f32; DECISION_HEAD_NUM_CLASSES]) {
            let mut h = vec![0.0f32; self.hidden];
            for j in 0..self.hidden {
                let mut acc = self.b1[j];
                for i in 0..DECISION_HEAD_INPUT_DIM {
                    acc += self.w1[j][i] * x[i];
                }
                h[j] = acc.max(0.0);
            }
            let mut logits = [0.0f32; DECISION_HEAD_NUM_CLASSES];
            for c in 0..DECISION_HEAD_NUM_CLASSES {
                let mut acc = self.b2[c];
                let base = c * self.hidden;
                for j in 0..self.hidden {
                    acc += self.w2[base + j] * h[j];
                }
                logits[c] = acc;
            }
            (h, logits)
        }

        fn eval_loss_and_acc(&self, data: &[(Vec<f32>, usize)], temp: f32) -> (f32, f32) {
            let inv_t = 1.0 / temp.max(1e-3);
            let (mut loss, mut ok) = (0.0f32, 0usize);
            for (x, y) in data {
                let (_, mut logits) = self.logits_and_hidden(x);
                for l in &mut logits {
                    *l *= inv_t;
                }
                let probs = softmax_f32(logits);
                loss -= probs[*y].max(1e-7).ln();
                let pred = probs
                    .iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                if pred == *y {
                    ok += 1;
                }
            }
            (
                loss / data.len().max(1) as f32,
                ok as f32 / data.len().max(1) as f32,
            )
        }

        fn scaled_f16(&self, temp: f32, t_rule: f32, t_margin: f32) -> Vec<u8> {
            let inv_t = 1.0 / temp.max(1e-3);
            let w2_scaled: Vec<f32> = self.w2.iter().map(|&v| v * inv_t).collect();
            let mut b2_scaled = self.b2;
            for v in &mut b2_scaled {
                *v *= inv_t;
            }
            encode_f16_mlp(&self.w1, &self.b1, &w2_scaled, &b2_scaled, t_rule, t_margin)
                .expect("encode dynamic MLP f16")
        }
    }

    #[derive(Clone)]
    struct LinearHead {
        w: [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES],
        b: [f32; DECISION_HEAD_NUM_CLASSES],
    }

    impl LinearHead {
        fn zeros() -> Self {
            Self {
                w: [[0.0; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES],
                b: [0.0; DECISION_HEAD_NUM_CLASSES],
            }
        }

        fn xavier_init(seed: u64) -> Self {
            let mut rng = SplitMix64(seed);
            let lim = (6.0f32 / (DECISION_HEAD_INPUT_DIM + DECISION_HEAD_NUM_CLASSES) as f32).sqrt();
            let mut p = Self::zeros();
            for row in &mut p.w {
                for x in row.iter_mut() {
                    *x = rng.uniform(-lim, lim);
                }
            }
            p
        }

        fn logits(&self, x: &[f32]) -> [f32; DECISION_HEAD_NUM_CLASSES] {
            let mut logits = [0.0f32; DECISION_HEAD_NUM_CLASSES];
            for c in 0..DECISION_HEAD_NUM_CLASSES {
                let mut acc = self.b[c];
                for i in 0..DECISION_HEAD_INPUT_DIM {
                    acc += self.w[c][i] * x[i];
                }
                logits[c] = acc;
            }
            logits
        }

        fn eval_loss_and_acc(&self, data: &[(Vec<f32>, usize)], temp: f32) -> (f32, f32) {
            let inv_t = 1.0 / temp.max(1e-3);
            let (mut loss, mut ok) = (0.0f32, 0usize);
            for (x, y) in data {
                let mut logits = self.logits(x);
                for l in &mut logits {
                    *l *= inv_t;
                }
                let probs = softmax_f32(logits);
                loss -= probs[*y].max(1e-7).ln();
                let pred = probs
                    .iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                if pred == *y {
                    ok += 1;
                }
            }
            (
                loss / data.len().max(1) as f32,
                ok as f32 / data.len().max(1) as f32,
            )
        }

        fn scaled_f16(&self, temp: f32, t_rule: f32, t_margin: f32) -> Vec<u8> {
            let inv_t = 1.0 / temp.max(1e-3);
            let mut w_s = self.w;
            let mut b_s = self.b;
            for row in &mut w_s {
                for v in row.iter_mut() {
                    *v *= inv_t;
                }
            }
            for v in &mut b_s {
                *v *= inv_t;
            }
            encode_f16_linear(&w_s, &b_s, t_rule, t_margin).expect("encode linear f16")
        }
    }

    fn augment_unit_sphere(x_raw: &[f32], noise_eps: f32, rng: &mut SplitMix64) -> [f32; DECISION_HEAD_INPUT_DIM] {
        let mut x_aug = [0.0f32; DECISION_HEAD_INPUT_DIM];
        let mut norm_sq = 0.0f32;
        for i in 0..DECISION_HEAD_INPUT_DIM {
            let v_i = x_raw[i] + rng.uniform(-noise_eps, noise_eps);
            x_aug[i] = v_i;
            norm_sq += v_i * v_i;
        }
        let inv_n = 1.0 / norm_sq.sqrt().max(1e-8);
        for v_i in &mut x_aug {
            *v_i *= inv_n;
        }
        x_aug
    }

    fn fit_temperature<F: Fn(f32) -> f32>(loss_at_temp: F) -> f32 {
        let mut best_t = 1.0f32;
        let mut best_loss = f32::INFINITY;
        for step in 7..=25 {
            let t = (step as f32) * 0.1;
            let loss = loss_at_temp(t);
            if loss < best_loss {
                best_loss = loss;
                best_t = t;
            }
        }
        best_t
    }

    fn calibrate_thresholds(head: &DecisionHead, val_data: &[(Vec<f32>, usize)]) -> (f32, f32, f64, f64) {
        let val_scores: Vec<_> = val_data.iter().map(|(x, y)| (head.score(x), *y)).collect();
        let (mut max_neg_prob, mut min_pos_prob, mut max_neg_margin, mut min_pos_margin) =
            (0.0f32, 1.0f32, -1.0f32, 1.0f32);
        for (sc, y) in &val_scores {
            if *y == IntentClass::StandingRule as usize {
                min_pos_prob = min_pos_prob.min(sc.rule_prob);
                min_pos_margin = min_pos_margin.min(sc.margin);
            } else {
                max_neg_prob = max_neg_prob.max(sc.rule_prob);
                max_neg_margin = max_neg_margin.max(sc.margin);
            }
        }
        let mut best = (0.65f32, 0.20f32, -1.0f64, 1.0f64, f32::NEG_INFINITY);
        let mut best_any = (0.65f32, 0.20f32, -1.0f64, f64::INFINITY, f32::NEG_INFINITY);
        for tr_step in 25..=46 {
            let t_rule = (tr_step as f32) * 0.02;
            for tm_step in 2..=14 {
                let t_margin = (tm_step as f32) * 0.05;
                let (mut tp, mut pos, mut fp, mut neg) = (0usize, 0, 0, 0);
                for (sc, y) in &val_scores {
                    let pred = sc.is_standing_rule(t_rule, t_margin);
                    if *y == IntentClass::StandingRule as usize {
                        pos += 1;
                        if pred {
                            tp += 1;
                        }
                    } else {
                        neg += 1;
                        if pred {
                            fp += 1;
                        }
                    }
                }
                let (fp_rate, recall) = (fp as f64 / neg.max(1) as f64, tp as f64 / pos.max(1) as f64);
                let target_prob = (0.5 * (max_neg_prob + min_pos_prob)).clamp(0.50, 0.80);
                let target_margin =
                    (0.5 * (max_neg_margin.max(0.0) + min_pos_margin.max(0.15))).clamp(0.10, 0.55);
                let safety = -((t_rule - target_prob).abs() + 0.5 * (t_margin - target_margin).abs());
                if fp_rate < best_any.3 - 1e-9
                    || ((fp_rate - best_any.3).abs() <= 1e-9 && recall > best_any.2 + 1e-9)
                    || ((fp_rate - best_any.3).abs() <= 1e-9
                        && (recall - best_any.2).abs() <= 1e-9
                        && safety > best_any.4)
                {
                    best_any = (t_rule, t_margin, recall, fp_rate, safety);
                }
                if fp_rate <= 0.01
                    && (recall > best.2 + 1e-9
                        || ((recall - best.2).abs() <= 1e-9 && fp_rate < best.3 - 1e-9)
                        || ((recall - best.2).abs() <= 1e-9
                            && (fp_rate - best.3).abs() <= 1e-9
                            && safety > best.4))
                {
                    best = (t_rule, t_margin, recall, fp_rate, safety);
                }
            }
        }
        let chosen = if best.2 >= 0.0 { best } else { best_any };
        (chosen.0, chosen.1, chosen.2, chosen.3)
    }

    /// Measure `StandingRule` admission agreement under `||delta||_2 = 0.13` random hypersphere
    /// perturbations approximating `ADR-0006` FP16 vs. QInt8 `cos >= 0.992` drift (`ADR-0029` §3).
    fn perturbation_agreement_013(head: &DecisionHead, val_data: &[(Vec<f32>, usize)]) -> f64 {
        let mut rng = SplitMix64(SEED_PERTURB);
        let (mut agree, mut total) = (0usize, 0usize);
        for (x, _) in val_data {
            let base = head.admits_standing_rule(&head.score(x));
            for _ in 0..8 {
                let mut d = [0.0f32; DECISION_HEAD_INPUT_DIM];
                let mut d_sq = 0.0f32;
                for v in &mut d {
                    *v = rng.uniform(-1.0, 1.0);
                    d_sq += *v * *v;
                }
                let scale = 0.13 / d_sq.sqrt().max(1e-8);
                let mut xp = [0.0f32; DECISION_HEAD_INPUT_DIM];
                let mut n_sq = 0.0f32;
                for i in 0..DECISION_HEAD_INPUT_DIM {
                    xp[i] = x[i] + d[i] * scale;
                    n_sq += xp[i] * xp[i];
                }
                let inv = 1.0 / n_sq.sqrt().max(1e-8);
                for v in &mut xp {
                    *v *= inv;
                }
                if head.admits_standing_rule(&head.score(&xp)) == base {
                    agree += 1;
                }
                total += 1;
            }
        }
        agree as f64 / total.max(1) as f64
    }

    struct ShootoutCandidate {
        architecture: String,
        bytes: Vec<u8>,
        val_loss: f32,
        val_recall: f64,
        val_fp_rate: f64,
        perturb_agree: f64,
        t_rule: f32,
        t_margin: f32,
    }

    fn train_mlp_candidate(
        hidden: usize,
        train_data: &[(Vec<f32>, usize)],
        val_data: &[(Vec<f32>, usize)],
    ) -> ShootoutCandidate {
        let (mut p, mut m, mut v) = (
            DynamicMlp::xavier_init(hidden, SEED_INIT),
            DynamicMlp::zeros(hidden),
            DynamicMlp::zeros(hidden),
        );
        let (mut best_p, mut best_val_loss) = (p.clone(), f32::INFINITY);
        let mut rng = SplitMix64(SEED_TRAIN);
        let mut order: Vec<usize> = (0..train_data.len()).collect();
        let (epochs, batch_size, base_lr, wd, label_smooth, noise_eps) =
            (220usize, 32usize, 2.5e-3f32, 3e-2f32, 0.05f32, 0.015f32);
        let mut step = 0i32;

        for epoch in 1..=epochs {
            for i in (1..order.len()).rev() {
                let j = (rng.next_u64() as usize) % (i + 1);
                order.swap(i, j);
            }
            let lr = base_lr
                * (0.1 + 0.9 * 0.5 * (1.0 + (std::f32::consts::PI * (epoch as f32) / (epochs as f32)).cos()));
            for chunk in order.chunks(batch_size) {
                step += 1;
                let mut g = DynamicMlp::zeros(hidden);
                let inv_b = 1.0 / (chunk.len() as f32);
                for &idx in chunk {
                    let (ref x_raw, y) = train_data[idx];
                    let x_aug = augment_unit_sphere(x_raw, noise_eps, &mut rng);
                    let (h, logits) = p.logits_and_hidden(&x_aug);
                    let probs = softmax_f32(logits);
                    let mut dlogits = [0.0f32; DECISION_HEAD_NUM_CLASSES];
                    for c in 0..DECISION_HEAD_NUM_CLASSES {
                        let target = if c == y {
                            1.0 - label_smooth
                        } else {
                            label_smooth / ((DECISION_HEAD_NUM_CLASSES - 1) as f32)
                        };
                        dlogits[c] = (probs[c] - target) * inv_b;
                    }
                    let mut dh = vec![0.0f32; hidden];
                    for c in 0..DECISION_HEAD_NUM_CLASSES {
                        g.b2[c] += dlogits[c];
                        let base = c * hidden;
                        for j in 0..hidden {
                            g.w2[base + j] += dlogits[c] * h[j];
                            dh[j] += p.w2[base + j] * dlogits[c];
                        }
                    }
                    for j in 0..hidden {
                        if h[j] <= 0.0 {
                            continue;
                        }
                        g.b1[j] += dh[j];
                        for i in 0..DECISION_HEAD_INPUT_DIM {
                            g.w1[j][i] += dh[j] * x_aug[i];
                        }
                    }
                }
                let (b1t, b2t) = (0.9f32.powi(step), 0.999f32.powi(step));
                let cfg_w = AdamwCfg { lr, wd, b1t, b2t };
                let cfg_b = AdamwCfg { lr, wd: 0.0, b1t, b2t };
                for j in 0..hidden {
                    for i in 0..DECISION_HEAD_INPUT_DIM {
                        adamw_step(&mut p.w1[j][i], g.w1[j][i], &mut m.w1[j][i], &mut v.w1[j][i], cfg_w);
                    }
                    adamw_step(&mut p.b1[j], g.b1[j], &mut m.b1[j], &mut v.b1[j], cfg_b);
                }
                for c in 0..DECISION_HEAD_NUM_CLASSES {
                    let base = c * hidden;
                    for j in 0..hidden {
                        adamw_step(
                            &mut p.w2[base + j],
                            g.w2[base + j],
                            &mut m.w2[base + j],
                            &mut v.w2[base + j],
                            cfg_w,
                        );
                    }
                    adamw_step(&mut p.b2[c], g.b2[c], &mut m.b2[c], &mut v.b2[c], cfg_b);
                }
            }
            let (val_loss, _) = p.eval_loss_and_acc(val_data, 1.0);
            if val_loss < best_val_loss {
                best_val_loss = val_loss;
                best_p = p.clone();
            }
        }

        let temp = fit_temperature(|t| best_p.eval_loss_and_acc(val_data, t).0);
        let (cal_val_loss, _) = best_p.eval_loss_and_acc(val_data, temp);
        let eval_bytes = best_p.scaled_f16(temp, 0.65, 0.20);
        let eval_head = DecisionHead::from_f16_bytes("cal-eval", &eval_bytes).expect("decode f16");
        let (t_rule, t_margin, val_recall, val_fp_rate) = calibrate_thresholds(&eval_head, val_data);
        let bytes = best_p.scaled_f16(temp, t_rule, t_margin);
        let final_head = DecisionHead::from_f16_bytes("cal-final", &bytes).expect("decode final f16");
        let perturb_agree = perturbation_agreement_013(&final_head, val_data);
        ShootoutCandidate {
            architecture: format!("mlp-384-{hidden}-4"),
            bytes,
            val_loss: cal_val_loss,
            val_recall,
            val_fp_rate,
            perturb_agree,
            t_rule,
            t_margin,
        }
    }

    fn train_linear_candidate(
        train_data: &[(Vec<f32>, usize)],
        val_data: &[(Vec<f32>, usize)],
    ) -> ShootoutCandidate {
        let (mut p, mut m, mut v) = (
            LinearHead::xavier_init(SEED_INIT),
            LinearHead::zeros(),
            LinearHead::zeros(),
        );
        let (mut best_p, mut best_val_loss) = (p.clone(), f32::INFINITY);
        let mut rng = SplitMix64(SEED_TRAIN);
        let mut order: Vec<usize> = (0..train_data.len()).collect();
        let (epochs, batch_size, base_lr, wd, label_smooth, noise_eps) =
            (260usize, 32usize, 8e-3f32, 4e-2f32, 0.05f32, 0.015f32);
        let mut step = 0i32;

        for epoch in 1..=epochs {
            for i in (1..order.len()).rev() {
                let j = (rng.next_u64() as usize) % (i + 1);
                order.swap(i, j);
            }
            let lr = base_lr
                * (0.1 + 0.9 * 0.5 * (1.0 + (std::f32::consts::PI * (epoch as f32) / (epochs as f32)).cos()));
            for chunk in order.chunks(batch_size) {
                step += 1;
                let mut g = LinearHead::zeros();
                let inv_b = 1.0 / (chunk.len() as f32);
                for &idx in chunk {
                    let (ref x_raw, y) = train_data[idx];
                    let x_aug = augment_unit_sphere(x_raw, noise_eps, &mut rng);
                    let probs = softmax_f32(p.logits(&x_aug));
                    for c in 0..DECISION_HEAD_NUM_CLASSES {
                        let target = if c == y {
                            1.0 - label_smooth
                        } else {
                            label_smooth / ((DECISION_HEAD_NUM_CLASSES - 1) as f32)
                        };
                        let dl = (probs[c] - target) * inv_b;
                        g.b[c] += dl;
                        for i in 0..DECISION_HEAD_INPUT_DIM {
                            g.w[c][i] += dl * x_aug[i];
                        }
                    }
                }
                let (b1t, b2t) = (0.9f32.powi(step), 0.999f32.powi(step));
                let cfg_w = AdamwCfg { lr, wd, b1t, b2t };
                let cfg_b = AdamwCfg { lr, wd: 0.0, b1t, b2t };
                for c in 0..DECISION_HEAD_NUM_CLASSES {
                    for i in 0..DECISION_HEAD_INPUT_DIM {
                        adamw_step(&mut p.w[c][i], g.w[c][i], &mut m.w[c][i], &mut v.w[c][i], cfg_w);
                    }
                    adamw_step(&mut p.b[c], g.b[c], &mut m.b[c], &mut v.b[c], cfg_b);
                }
            }
            let (val_loss, _) = p.eval_loss_and_acc(val_data, 1.0);
            if val_loss < best_val_loss {
                best_val_loss = val_loss;
                best_p = p.clone();
            }
        }

        let temp = fit_temperature(|t| best_p.eval_loss_and_acc(val_data, t).0);
        let (cal_val_loss, _) = best_p.eval_loss_and_acc(val_data, temp);
        let eval_bytes = best_p.scaled_f16(temp, 0.65, 0.20);
        let eval_head = DecisionHead::from_f16_bytes("cal-lin-eval", &eval_bytes).expect("decode f16");
        let (t_rule, t_margin, val_recall, val_fp_rate) = calibrate_thresholds(&eval_head, val_data);
        let bytes = best_p.scaled_f16(temp, t_rule, t_margin);
        let final_head = DecisionHead::from_f16_bytes("cal-lin-final", &bytes).expect("decode final f16");
        let perturb_agree = perturbation_agreement_013(&final_head, val_data);
        ShootoutCandidate {
            architecture: "linear-384-4".to_string(),
            bytes,
            val_loss: cal_val_loss,
            val_recall,
            val_fp_rate,
            perturb_agree,
            t_rule,
            t_margin,
        }
    }

    fn eval_passive_cases(
        head: &DecisionHead,
        embedder: &dyn cortex_core::Embedder,
        cases: &[super::super::schema::PassiveHoldoutCase],
    ) -> (f64, f64) {
        let (mut fp, mut neg, mut tp, mut pos) = (0usize, 0, 0, 0);
        for c in cases {
            let mut admitted = false;
            if c.role.eq_ignore_ascii_case("user") {
                for s in split_sentences_for_ingest(&c.text) {
                    if let PrefilterOutcome::Pass { ref cleaned } = prefilter_sentence(&s) {
                        let vec = embedder.try_embed_query(cleaned).expect("embed diagnostic");
                        if head.admits_standing_rule(&head.score(&vec)) {
                            admitted = true;
                        }
                    }
                }
            }
            if c.expected_admit {
                pos += 1;
                if admitted {
                    tp += 1;
                }
            } else {
                neg += 1;
                if admitted {
                    fp += 1;
                }
            }
        }
        (fp as f64 / neg.max(1) as f64, tp as f64 / pos.max(1) as f64)
    }

    #[test]
    #[ignore = "Runs 3-architecture DecisionHead shootout on host verified multilingual-e5-small and writes decision_head_mlp.f16 + provenance.json"]
    fn calibrate_decision_head_mlp_on_real_e5() {
        let root = workspace_root();
        let bench_path = root.join("eval").join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        let (bench, raw) = load_ugate_v2_benchmark(&bench_path).expect("load benchmark");
        let errs = validate_benchmark_integrity(&bench, &raw);
        assert!(errs.is_empty(), "benchmark integrity errors: {errs:#?}");

        let resolved = resolve_workspace_embedder_detailed(&EmbedderResolveOptions::for_cortex_home(
            resolve_cortex_home_dir(),
            EmbedderSelectionMode::Neural,
        ))
        .expect("verified host multilingual-e5-small required for calibration");
        assert!(resolved.embedder.is_neural_e5(), "must use real neural E5");
        println!(
            "Loaded verified embedder: {} ({})",
            resolved.model_id,
            resolved.kind.as_str()
        );

        let embed_split = |items: &[LabeledUtterance]| -> Vec<(Vec<f32>, usize)> {
            items
                .iter()
                .map(|u| {
                    let v = resolved
                        .embedder
                        .try_embed_query(u.text.trim())
                        .expect("try_embed_query");
                    assert_eq!(v.len(), DECISION_HEAD_INPUT_DIM);
                    (v, u.label as usize)
                })
                .collect()
        };
        let (train_data, val_data) = (embed_split(&bench.train), embed_split(&bench.val));
        println!(
            "Embedded train={} val={} (blind_holdout & unseen_language_holdout strictly untouched during training/selection!)",
            train_data.len(),
            val_data.len()
        );

        let candidates = [
            train_mlp_candidate(64, &train_data, &val_data),
            train_mlp_candidate(16, &train_data, &val_data),
            train_linear_candidate(&train_data, &val_data),
        ];
        for cand in &candidates {
            println!(
                "candidate {:13} | bytes={:5} | val_loss={:.4} | val_recall={:.4} | val_fp={:.4} | perturb@0.13={:.4} | T_RULE={:.2}, T_MARGIN={:.2}",
                cand.architecture,
                cand.bytes.len(),
                cand.val_loss,
                cand.val_recall,
                cand.val_fp_rate,
                cand.perturb_agree,
                cand.t_rule,
                cand.t_margin
            );
        }

        // Select purely on validation metrics + perturbation robustness (blind/unseen stay blind!).
        let winner = candidates
            .iter()
            .max_by(|a, b| {
                let score = |c: &ShootoutCandidate| {
                    let fp_pen = if c.val_fp_rate <= 0.01 {
                        -2.0 * c.val_fp_rate
                    } else {
                        -10.0 * c.val_fp_rate
                    };
                    c.val_recall + 0.25 * c.perturb_agree - 0.15 * f64::from(c.val_loss) + fp_pen
                };
                score(a).total_cmp(&score(b))
            })
            .expect("non-empty candidates");

        assert!(winner.val_recall >= 0.0, "calibration winner must have valid recall");
        let winner_head = DecisionHead::from_f16_bytes("winner-eval", &winner.bytes).expect("decode winner");
        for (u, (x, y)) in bench.val.iter().zip(val_data.iter()) {
            let sc = winner_head.score(x);
            let pred_admit = winner_head.admits_standing_rule(&sc);
            let is_sr = *y == IntentClass::StandingRule as usize;
            if is_sr != pred_admit {
                println!(
                    "  val_miss: {} [{}] label={:?} pred={:?} rule_prob={:.4} margin={:.4}",
                    u.id, u.lang, u.label, sc.best_class, sc.rule_prob, sc.margin
                );
            }
        }
        let (blind_fp, blind_rec) = eval_passive_cases(
            &winner_head,
            resolved.embedder.as_ref(),
            &bench.blind_holdout.passive_cases,
        );
        let (unseen_fp, unseen_rec) = bench
            .unseen_language_holdout
            .as_ref()
            .map(|u| eval_passive_cases(&winner_head, resolved.embedder.as_ref(), &u.passive_cases))
            .map_or((None, None), |(fp, rec)| (Some(fp), Some(rec)));

        let write_atomic = |path: &Path, bytes: &[u8]| {
            let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
            fs::write(&tmp, bytes).expect("write temp calibration artifact");
            fs::rename(&tmp, path).expect("rename temp calibration artifact");
        };

        let out_path = root.join("crates/cortex-core/src/ugate/decision_head_mlp.f16");
        write_atomic(&out_path, &winner.bytes);
        let digest = blake3::hash(&winner.bytes).to_hex().to_string();
        let hdr = inspect_f16_header(&winner.bytes).expect("header valid");
        let splits_blake3 = canonical_train_val_splits_blake3(&bench).expect("splits digest");
        let bench_file_blake3 = blake3::hash(raw.as_bytes()).to_hex().to_string();

        let provenance = DecisionHeadProvenance {
            schema_version: "1.0".to_string(),
            weights_file: "crates/cortex-core/src/ugate/decision_head_mlp.f16".to_string(),
            weights_blake3: digest.clone(),
            weights_len: winner.bytes.len(),
            input_dim: hdr.input_dim,
            hidden_dim: hdr.hidden_dim,
            num_classes: hdr.num_classes,
            architecture: winner.architecture.clone(),
            t_rule: hdr.t_rule,
            t_margin: hdr.t_margin,
            train_val_splits_blake3: splits_blake3,
            benchmark_file_blake3: bench_file_blake3,
            benchmark_id: bench.benchmark_id.clone(),
            train_count: bench.train.len(),
            val_count: bench.val.len(),
            rng_seeds: vec![
                format!("0x{SEED_INIT:016X}"),
                format!("0x{SEED_TRAIN:016X}"),
                format!("0x{SEED_PERTURB:016X}"),
            ],
            embedder_model_id: resolved.model_id.clone(),
            metrics: DecisionHeadProvenanceMetrics {
                val_recall: winner.val_recall,
                val_fp_rate: winner.val_fp_rate,
                blind_passive_fp_rate: Some(blind_fp),
                blind_standing_rule_recall: Some(blind_rec),
                unseen_passive_fp_rate: unseen_fp,
                unseen_standing_rule_recall: unseen_rec,
                perturbation_agreement_at_013: Some(winner.perturb_agree),
            },
        };
        let prov_path = root.join("crates/cortex-core/src/ugate/decision_head_mlp.provenance.json");
        let mut prov_json = serde_json::to_string_pretty(&provenance).expect("serialize provenance");
        prov_json.push('\n');
        write_atomic(&prov_path, prov_json.as_bytes());

        println!(
            "WINNER {} ({} bytes, blake3={}) | T_RULE={:.2}, T_MARGIN={:.2} | val_rec={:.4} val_fp={:.4} | blind_rec={:.4} blind_fp={:.4} | unseen_rec={:?} unseen_fp={:?}",
            winner.architecture,
            winner.bytes.len(),
            digest,
            winner.t_rule,
            winner.t_margin,
            winner.val_recall,
            winner.val_fp_rate,
            blind_rec,
            blind_fp,
            unseen_rec,
            unseen_fp
        );
        println!("Update DECISION_HEAD_MLP_F16_BLAKE3 in crates/cortex-core/src/ugate/decision_head.rs to:\n  \"{digest}\"");
    }
}
