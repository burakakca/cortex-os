//! Multi-architecture real-`multilingual-e5-small` `DecisionHead` calibrator and shootout
//! (`384 -> 64 -> 4` vs. `384 -> 16 -> 4` vs. regularized `384 -> 4` linear with temperature
//! scaling and `||delta||_2 = 0.13` perturbation robustness), writing `decision_head_mlp.f16`
//! and atomic `decision_head_mlp.provenance.json` (`ADR-0029` §2–§3).

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use super::super::precision::evaluate_corroboration_precision_suite;
    use super::super::schema::{
        DEFAULT_UGATE_V2_BENCHMARK_FILENAME, DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME,
        DecisionHeadProvenance, DecisionHeadProvenanceMetrics, LabeledUtterance,
        NegativeCorroborationKind, canonical_train_val_splits_blake3,
        load_corroboration_precision_benchmark, load_ugate_v2_benchmark,
        validate_benchmark_integrity, validate_corroboration_precision_integrity,
    };
    use crate::commands::common::resolve_cortex_home_dir;
    use crate::neural_embed::{
        EmbedderResolveOptions, EmbedderSelectionMode, resolve_workspace_embedder_detailed,
    };
    use cortex_core::db::shadow_ops::{decode_embedding_q8, encode_embedding_q8};
    use cortex_core::tensor::cosine_similarity;
    use cortex_core::ugate::decision_head::{encode_f16_linear, encode_f16_mlp, inspect_f16_header};
    use cortex_core::ugate::sanitize_ugate_display_text;
    use cortex_core::{
        DECISION_HEAD_INPUT_DIM, DECISION_HEAD_NUM_CLASSES, DecisionHead, IntentClass,
        PrefilterOutcome, prefilter_sentence, split_sentences_for_ingest,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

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

    #[derive(Debug, Clone)]
    struct CosineSample {
        id: String,
        lang: String,
        cos_f32: f32,
        cos_q8: f32,
    }

    #[derive(Debug, Clone, Copy)]
    struct CosineSummaryStats {
        count: usize,
        min: f32,
        p05: f32,
        p25: f32,
        p50: f32,
        p75: f32,
        p95: f32,
        max: f32,
        max_q8_abs_delta: f32,
    }

    fn quantile_f32(sorted: &[f32], q: f64) -> f32 {
        if sorted.is_empty() {
            return 0.0;
        }
        let idx = (((sorted.len() - 1) as f64) * q.clamp(0.0, 1.0)).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    fn summarize_cosine_samples(samples: &[CosineSample]) -> CosineSummaryStats {
        if samples.is_empty() {
            return CosineSummaryStats {
                count: 0,
                min: 0.0,
                p05: 0.0,
                p25: 0.0,
                p50: 0.0,
                p75: 0.0,
                p95: 0.0,
                max: 0.0,
                max_q8_abs_delta: 0.0,
            };
        }
        let mut vals: Vec<f32> = samples.iter().map(|s| s.cos_q8).collect();
        vals.sort_by(f32::total_cmp);
        let max_q8_abs_delta = samples
            .iter()
            .map(|s| (s.cos_f32 - s.cos_q8).abs())
            .fold(0.0f32, f32::max);
        CosineSummaryStats {
            count: vals.len(),
            min: vals[0],
            p05: quantile_f32(&vals, 0.05),
            p25: quantile_f32(&vals, 0.25),
            p50: quantile_f32(&vals, 0.50),
            p75: quantile_f32(&vals, 0.75),
            p95: quantile_f32(&vals, 0.95),
            max: vals[vals.len() - 1],
            max_q8_abs_delta,
        }
    }

    /// Build a 31-bin histogram over `cos_q8`: bin `0` is `< 0.70`, bins `1..=29` are `[0.70, 0.71)`
    /// through `[0.98, 0.99)`, and bin `30` is `[0.99, 1.00]` (clamping `>= 1.00` into bin `30`).
    /// Uses a `5e-7` cosine tolerance (`> f32::EPSILON`, `<< 0.0001`) so exact two-decimal `f32`
    /// literals like `0.70`, `0.71`, and `0.90` land in their nominal bins.
    fn build_cosine_histogram_bins(samples: &[CosineSample]) -> [usize; 31] {
        let mut bins = [0usize; 31];
        for s in samples {
            let v = f64::from(s.cos_q8);
            if !v.is_finite() || v < 0.70 - 5e-7 {
                bins[0] += 1;
            } else {
                let offset = (((v - 0.70) * 100.0) + 5e-5).floor() as isize;
                bins[1 + offset.clamp(0, 29) as usize] += 1;
            }
        }
        bins
    }

    /// Recommend `tau = max_100pct_positive_recall_tau - 0.01` (using Q8 query<->query cosines),
    /// returning `None` if no positive samples exist.
    fn recommend_tau_with_margin(positive_samples: &[CosineSample]) -> Option<f32> {
        let min_pos = positive_samples
            .iter()
            .map(|s| s.cos_q8)
            .filter(|v| v.is_finite())
            .min_by(f32::total_cmp)?;
        Some((min_pos - 0.01).clamp(0.0, 1.0))
    }

    fn print_histogram_block(label: &str, samples: &[CosineSample]) {
        let st = summarize_cosine_samples(samples);
        println!(
            "\n=== {label} (n={}) | min={:.4} p05={:.4} p25={:.4} p50={:.4} p75={:.4} p95={:.4} max={:.4} | max|f32-q8|={:.5} ===",
            st.count, st.min, st.p05, st.p25, st.p50, st.p75, st.p95, st.max, st.max_q8_abs_delta
        );
        let bins = build_cosine_histogram_bins(samples);
        if bins[0] > 0 {
            println!("  <0.70        : {:3} {}", bins[0], "#".repeat(bins[0]));
        }
        for b in 0..30 {
            let cnt = bins[1 + b];
            if cnt > 0 {
                let lo = 0.70 + (b as f64) * 0.01;
                let hi = lo + 0.01;
                let close = if b == 29 { ']' } else { ')' };
                println!(
                    "  [{lo:.2}, {hi:.2}{close} : {:3} {}",
                    cnt,
                    "#".repeat(cnt)
                );
            }
        }
    }

    #[derive(Debug, Clone, PartialEq)]
    struct ThresholdSweepMetrics {
        pos_hit: usize,
        pos_total: usize,
        topic_hit: usize,
        topic_total: usize,
        worst_lang: String,
        worst_hits: usize,
        worst_tot: usize,
        meets_dual: bool,
    }

    fn compute_threshold_sweep_metrics(
        tau: f32,
        positive_all: &[CosineSample],
        topic_samples: &[CosineSample],
    ) -> ThresholdSweepMetrics {
        let pos_hit = positive_all.iter().filter(|s| s.cos_q8 >= tau).count();
        let topic_hit = topic_samples.iter().filter(|s| s.cos_q8 >= tau).count();
        let mut per_lang: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for s in topic_samples {
            let e = per_lang.entry(s.lang.as_str()).or_insert((0, 0));
            e.1 += 1;
            if s.cos_q8 >= tau {
                e.0 += 1;
            }
        }
        let (worst_lang, worst_hits, worst_tot) = per_lang
            .iter()
            .max_by(|(_, (h1, t1)), (_, (h2, t2))| {
                let r1 = *h1 as f64 / (*t1).max(1) as f64;
                let r2 = *h2 as f64 / (*t2).max(1) as f64;
                r1.total_cmp(&r2).then_with(|| h1.cmp(h2))
            })
            .map_or(("-", 0, 0), |(l, (h, t))| (*l, *h, *t));
        // Exact integer bounds: overall TopicNeighbour FP <= 5% (`<= 1/20`) and worst language <= 1/8.
        let overall_ok =
            topic_samples.is_empty() || topic_hit.saturating_mul(20) <= topic_samples.len();
        let per_lang_ok = worst_tot == 0 || worst_hits.saturating_mul(8) <= worst_tot;
        let meets_dual = pos_hit == positive_all.len() && overall_ok && per_lang_ok;
        ThresholdSweepMetrics {
            pos_hit,
            pos_total: positive_all.len(),
            topic_hit,
            topic_total: topic_samples.len(),
            worst_lang: worst_lang.to_string(),
            worst_hits,
            worst_tot,
            meets_dual,
        }
    }

    fn print_threshold_sweep_row(
        tau: f32,
        positive_all: &[CosineSample],
        topic_samples: &[CosineSample],
    ) {
        let m = compute_threshold_sweep_metrics(tau, positive_all, topic_samples);
        let pos_pct = (m.pos_hit as f64 / m.pos_total.max(1) as f64) * 100.0;
        let topic_pct = (m.topic_hit as f64 / m.topic_total.max(1) as f64) * 100.0;
        println!(
            "  {tau:.4} | {:2}/{:2} ({pos_pct:6.2}%) | {:2}/{:2} ({topic_pct:6.2}%)   | {}:{}/{}        | {}",
            m.pos_hit,
            m.pos_total,
            m.topic_hit,
            m.topic_total,
            m.worst_lang,
            m.worst_hits,
            m.worst_tot,
            if m.meets_dual { "YES" } else { "no" }
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn cosine_histogram_and_tau_margin_helpers_handle_boundaries() {
        let pos = vec![
            CosineSample {
                id: "P1".to_string(),
                lang: "en".to_string(),
                cos_f32: 0.941,
                cos_q8: 0.940,
            },
            CosineSample {
                id: "P2".to_string(),
                lang: "tr".to_string(),
                cos_f32: 0.912,
                cos_q8: 0.910,
            },
        ];
        let neg = vec![
            CosineSample {
                id: "N1".to_string(),
                lang: "en".to_string(),
                cos_f32: 0.65,
                cos_q8: 0.65,
            },
            CosineSample {
                id: "N2".to_string(),
                lang: "de".to_string(),
                cos_f32: 0.71,
                cos_q8: 0.71,
            },
            CosineSample {
                id: "N3".to_string(),
                lang: "fr".to_string(),
                cos_f32: 0.90,
                cos_q8: 0.90,
            },
            CosineSample {
                id: "N4".to_string(),
                lang: "th".to_string(),
                cos_f32: 0.999,
                cos_q8: 1.000,
            },
        ];
        let st = summarize_cosine_samples(&pos);
        assert_eq!(st.count, 2);
        assert!((st.min - 0.910).abs() < 1e-6);
        assert!((st.max - 0.940).abs() < 1e-6);
        assert!((st.max_q8_abs_delta - 0.002).abs() < 1e-5);
        assert!((recommend_tau_with_margin(&pos).unwrap() - 0.900).abs() < 1e-6);
        assert_eq!(recommend_tau_with_margin(&[]), None);

        let bins = build_cosine_histogram_bins(&neg);
        assert_eq!(bins[0], 1, "below 0.70 goes in bin 0");
        assert_eq!(bins[2], 1, "exact 0.71 goes in [0.71, 0.72) (bin 2)");
        assert_eq!(bins[21], 1, "exact 0.90 goes in [0.90, 0.91) (bin 21)");
        assert_eq!(bins[30], 1, "1.00 clamps into final bin 30");
        assert_eq!(bins.iter().sum::<usize>(), 4);

        // Every exact two-decimal f32 bin edge `0.70..=0.99` lands in its nominal bin.
        for pct in 70..=99 {
            let val = (pct as f32) / 100.0;
            let b = build_cosine_histogram_bins(&[CosineSample {
                id: format!("E-{pct}"),
                lang: "en".to_string(),
                cos_f32: val,
                cos_q8: val,
            }]);
            assert_eq!(
                b[1 + (pct - 70)],
                1,
                "exact {val} must land in bin {}",
                1 + (pct - 70)
            );
        }
        let sub_edge = build_cosine_histogram_bins(&[
            CosineSample {
                id: "S1".to_string(),
                lang: "en".to_string(),
                cos_f32: 0.6999,
                cos_q8: 0.6999,
            },
            CosineSample {
                id: "S2".to_string(),
                lang: "en".to_string(),
                cos_f32: 0.7099,
                cos_q8: 0.7099,
            },
        ]);
        assert_eq!(sub_edge[0], 1);
        assert_eq!(sub_edge[1], 1);

        // Rate-based worst-language selection (`1/6 = 16.7%` beats `2/20 = 10%`) and exact
        // integer dual-target gates (`<= 5%` overall AND `<= 1/8` worst language).
        let mut uneven_topics = Vec::new();
        for i in 0..6 {
            uneven_topics.push(CosineSample {
                id: format!("TH-{i}"),
                lang: "th".to_string(),
                cos_f32: if i == 0 { 0.92 } else { 0.80 },
                cos_q8: if i == 0 { 0.92 } else { 0.80 },
            });
        }
        for i in 0..20 {
            uneven_topics.push(CosineSample {
                id: format!("EN-{i}"),
                lang: "en".to_string(),
                cos_f32: if i < 2 { 0.92 } else { 0.80 },
                cos_q8: if i < 2 { 0.92 } else { 0.80 },
            });
        }
        let m_uneven = compute_threshold_sweep_metrics(0.90, &pos, &uneven_topics);
        assert_eq!(m_uneven.worst_lang, "th");
        assert_eq!((m_uneven.worst_hits, m_uneven.worst_tot), (1, 6));
        assert!(!m_uneven.meets_dual, "1/6 > 1/8 and 3/26 > 5% must fail dual target");

        // Exact 5% overall (1/20) and <= 1/8 worst language (1/8) passes; 2/20 or 2/8 fails.
        let mut boundary_topics = Vec::new();
        for i in 0..8 {
            boundary_topics.push(CosineSample {
                id: format!("KO-{i}"),
                lang: "ko".to_string(),
                cos_f32: if i == 0 { 0.91 } else if i == 1 { 0.89 } else { 0.80 },
                cos_q8: if i == 0 { 0.91 } else if i == 1 { 0.89 } else { 0.80 },
            });
        }
        for i in 0..12 {
            boundary_topics.push(CosineSample {
                id: format!("JA-{i}"),
                lang: "ja".to_string(),
                cos_f32: 0.80,
                cos_q8: 0.80,
            });
        }
        let m_pass = compute_threshold_sweep_metrics(0.90, &pos, &boundary_topics);
        assert_eq!((m_pass.topic_hit, m_pass.topic_total), (1, 20));
        assert_eq!((m_pass.worst_hits, m_pass.worst_tot), (1, 8));
        assert!(m_pass.meets_dual, "exact 1/20 (5%) and 1/8 must pass dual target");

        let m_fail = compute_threshold_sweep_metrics(0.88, &pos, &boundary_topics);
        assert_eq!((m_fail.topic_hit, m_fail.topic_total), (2, 20));
        assert_eq!((m_fail.worst_hits, m_fail.worst_tot), (2, 8));
        assert!(!m_fail.meets_dual, "2/20 (10%) and 2/8 must fail dual target");
    }

    #[test]
    #[ignore = "Runs host verified multilingual-e5-small query<->query cosine histogram dump over eval/ugate_v2_corroboration_precision.json"]
    fn dump_shadow_corroboration_e5_query_query_histograms() {
        let root = workspace_root();
        let main_path = root.join("eval").join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        let prec_path = root
            .join("eval")
            .join(DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME);
        let (main_bench, _) = load_ugate_v2_benchmark(&main_path).expect("load main benchmark");
        let (prec_bench, prec_raw) =
            load_corroboration_precision_benchmark(&prec_path).expect("load precision benchmark");
        let errs =
            validate_corroboration_precision_integrity(&prec_bench, &prec_raw, Some(&main_bench));
        assert!(errs.is_empty(), "precision integrity errors: {errs:#?}");

        let resolved = resolve_workspace_embedder_detailed(&EmbedderResolveOptions::for_cortex_home(
            resolve_cortex_home_dir(),
            EmbedderSelectionMode::Neural,
        ))
        .expect("verified host multilingual-e5-small required for histogram dump");
        assert!(resolved.embedder.is_neural_e5(), "must use real neural E5");
        let head = DecisionHead::default();
        println!(
            "Loaded verified embedder: {} ({}) | head={} (t_rule={:.2}, t_margin={:.2})",
            resolved.model_id,
            resolved.kind.as_str(),
            head.version(),
            head.t_rule(),
            head.t_margin()
        );

        let mut admitted_sentences = 0usize;
        let mut total_sentences = 0usize;
        let mut embed_pair = |id: &str, lang: &str, t1: &str, t2: &str| -> CosineSample {
            let clean = |txt: &str| -> String {
                match prefilter_sentence(txt) {
                    PrefilterOutcome::Pass { cleaned } => cleaned,
                    other => panic!("scenario {id} dropped by prefilter: {other:?}"),
                }
            };
            // Match production `ingest.rs`: DecisionHead scores `cleaned`, while shadow buffer
            // vectors embed `raw_display` whenever it differs from `cleaned`.
            let c1 = clean(t1);
            let c2 = clean(t2);
            let d1 = sanitize_ugate_display_text(t1);
            let d2 = sanitize_ugate_display_text(t2);
            let v1_head = resolved
                .embedder
                .try_embed_query(&c1)
                .expect("try_embed_query first_text cleaned");
            let v2_head = resolved
                .embedder
                .try_embed_query(&c2)
                .expect("try_embed_query second_text cleaned");
            total_sentences += 2;
            if head.admits_standing_rule(&head.score(&v1_head)) {
                admitted_sentences += 1;
            } else {
                println!("  [DecisionHead miss] {id} ({lang}) first_text: {c1}");
            }
            if head.admits_standing_rule(&head.score(&v2_head)) {
                admitted_sentences += 1;
            } else {
                println!("  [DecisionHead miss] {id} ({lang}) second_text: {c2}");
            }
            let v1 = if d1 != c1 && !d1.is_empty() {
                resolved
                    .embedder
                    .try_embed_query(&d1)
                    .expect("try_embed_query first_text raw_display")
            } else {
                v1_head
            };
            let v2 = if d2 != c2 && !d2.is_empty() {
                resolved
                    .embedder
                    .try_embed_query(&d2)
                    .expect("try_embed_query second_text raw_display")
            } else {
                v2_head
            };
            let cos_f32 = cosine_similarity(&v1, &v2);
            let q8_bytes = encode_embedding_q8(&v1).expect("encode q8");
            let v1_q8 = decode_embedding_q8(&q8_bytes, v1.len()).expect("decode q8");
            let cos_q8 = cosine_similarity(&v2, &v1_q8);
            CosineSample {
                id: id.to_string(),
                lang: lang.to_string(),
                cos_f32,
                cos_q8,
            }
        };

        let mut positive_all = Vec::new();
        for p in &prec_bench.positive_scenarios {
            positive_all.push(embed_pair(&p.id, &p.lang, &p.first_text, &p.second_text));
        }
        for c in &main_bench.blind_holdout.corroboration_scenarios {
            positive_all.push(embed_pair(&c.id, &c.lang, &c.first_text, &c.second_text));
        }

        let mut neg_by_kind: BTreeMap<NegativeCorroborationKind, Vec<CosineSample>> =
            BTreeMap::new();
        for n in &prec_bench.negative_scenarios {
            let sample = embed_pair(&n.id, &n.lang, &n.first_text, &n.second_text);
            neg_by_kind.entry(n.kind).or_default().push(sample);
        }

        println!(
            "\nDecisionHead standing-rule admission: {admitted_sentences}/{total_sentences} ({:.2}%)",
            (admitted_sentences as f64 / total_sentences.max(1) as f64) * 100.0
        );
        print_histogram_block("Positive Paraphrases (precision + blind holdout)", &positive_all);
        for kind in NegativeCorroborationKind::ALL {
            if let Some(samples) = neg_by_kind.get(&kind) {
                print_histogram_block(kind.as_str(), samples);
            }
        }

        let topic_samples = neg_by_kind
            .get(&NegativeCorroborationKind::TopicNeighbour)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        println!("\n=== Query<->Query Q8 Cosine Threshold Sweep ===");
        println!("  tau    | pos_recall      | topic_fp_overall | worst_lang_fp | meets_dual_target");
        for pct in 85..=96 {
            print_threshold_sweep_row((pct as f32) / 100.0, &positive_all, topic_samples);
        }

        if let Some(rec_tau) = recommend_tau_with_margin(&positive_all) {
            println!(
                "\nRecommended tau (min_positive_q8 - 0.01 safety margin): {rec_tau:.4}"
            );
            print_threshold_sweep_row(rec_tau, &positive_all, topic_samples);
        }

        let mut lowest_pos = positive_all.clone();
        lowest_pos.sort_by(|a, b| a.cos_q8.total_cmp(&b.cos_q8));
        println!("\nLowest 5 Positive pairs (q8 cosine):");
        for s in lowest_pos.iter().take(5) {
            println!(
                "  {} [{}] cos_q8={:.4} cos_f32={:.4}",
                s.id, s.lang, s.cos_q8, s.cos_f32
            );
        }

        let mut highest_topic = topic_samples.to_vec();
        highest_topic.sort_by(|a, b| b.cos_q8.total_cmp(&a.cos_q8));
        println!("\nHighest 10 TopicNeighbour pairs (q8 cosine):");
        for s in highest_topic.iter().take(10) {
            println!(
                "  {} [{}] cos_q8={:.4} cos_f32={:.4}",
                s.id, s.lang, s.cos_q8, s.cos_f32
            );
        }

        let prec_blake3 = blake3::hash(prec_raw.as_bytes()).to_hex().to_string();
        let report = evaluate_corroboration_precision_suite(
            &prec_bench,
            &prec_blake3,
            Arc::clone(&resolved.embedder),
            None,
        )
        .expect("run end-to-end report-only precision suite on real E5");
        println!(
            "\nEnd-to-end report-only CorroborationPrecisionReport (current threshold):\n{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    }
}
