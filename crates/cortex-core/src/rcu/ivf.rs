//! Deterministic BLAKE3-seeded Spherical K-Means++ IVF-Flat index for `ActiveSnapshot` (`>= 10k` nodes).
//!
//! Guarantees `Deprecated-Leakage == 0.00` by enforcing `snap.is_slot_active(slot)`, `namespace`,
//! `is_live_recallable()`, and `sensitivity.is_allowed_for_egress(effective_egress)` on every
//! probed posting slot, and always scanning exact `snap.delta.iter_active()` (`<= 1024`) with UID
//! deduplication.

#![forbid(unsafe_code)]

use crate::rcu::topk::{CandidateNodeRef, WorstFirstCandidate, push_bounded, sanitize_score};
use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::schema::EpistemicStatus;
use crate::tensor::cosine_similarity;
use rayon::prelude::*;
use std::collections::{BinaryHeap, HashMap, HashSet};

/// Node count threshold at which `ActiveSnapshot::build` automatically constructs an [`IvfIndex`].
pub const IVF_ACTIVATION_THRESHOLD: usize = 10_000;

const DEFAULT_LLOYD_ITERATIONS: usize = 8;
const PARALLEL_BUILD_THRESHOLD: usize = 4_096;

/// Flat inverted-file (IVF-Flat) cosine index with L2-normalized spherical centroids and sorted
/// `u32` slot posting lists.
#[derive(Debug, Clone)]
pub struct IvfIndex {
    pub dim: usize,
    pub n_clusters: usize,
    pub default_nprobe: usize,
    pub centroids: Box<[f32]>,
    pub postings: Box<[Box<[u32]>]>,
}

struct Blake3Rng {
    reader: blake3::OutputReader,
}

impl Blake3Rng {
    fn from_params(dim: usize, node_count: usize, n_clusters: usize) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cortex-os:ivf-spherical-kmeans++:v1");
        hasher.update(&(dim as u64).to_le_bytes());
        hasher.update(&(node_count as u64).to_le_bytes());
        hasher.update(&(n_clusters as u64).to_le_bytes());
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.reader.fill(&mut buf);
        u64::from_le_bytes(buf)
    }

    #[inline]
    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        (self.next_u64() % (upper_exclusive as u64)) as usize
    }

    #[inline]
    fn next_unit_f64(&mut self) -> f64 {
        // 53-bit uniform float in [0.0, 1.0)
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

#[inline]
fn dot_product(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc += x * y;
    }
    acc
}

#[inline]
fn normalize_slice_in_place(v: &mut [f32]) -> bool {
    let norm_sq: f32 = v.iter().map(|&x| x * x).sum();
    if norm_sq <= 1e-12 || !norm_sq.is_finite() {
        return false;
    }
    let inv = 1.0 / norm_sq.sqrt();
    for x in v.iter_mut() {
        *x *= inv;
    }
    true
}

fn prepare_normalized_vectors(vectors: &[f32], dim: usize, node_count: usize) -> Vec<f32> {
    let total = node_count * dim;
    let mut norm = vectors[..total].to_vec();
    if node_count >= PARALLEL_BUILD_THRESHOLD {
        norm.par_chunks_mut(dim).for_each(|row| {
            let _ = normalize_slice_in_place(row);
        });
    } else {
        for row in norm.chunks_exact_mut(dim) {
            let _ = normalize_slice_in_place(row);
        }
    }
    norm
}

#[inline]
fn best_centroid_for_vector(vec: &[f32], centroids: &[f32], dim: usize, k: usize) -> u32 {
    let mut best_c = 0usize;
    let mut best_sim = f32::NEG_INFINITY;
    for c in 0..k {
        let centroid = &centroids[c * dim..(c + 1) * dim];
        let sim = dot_product(vec, centroid);
        if sim > best_sim {
            best_sim = sim;
            best_c = c;
        }
    }
    best_c as u32
}

fn assign_all_vectors(norm_vecs: &[f32], centroids: &[f32], dim: usize, k: usize) -> Vec<u32> {
    let node_count = norm_vecs.len() / dim;
    if node_count >= PARALLEL_BUILD_THRESHOLD {
        norm_vecs
            .par_chunks_exact(dim)
            .map(|row| best_centroid_for_vector(row, centroids, dim, k))
            .collect()
    } else {
        norm_vecs
            .chunks_exact(dim)
            .map(|row| best_centroid_for_vector(row, centroids, dim, k))
            .collect()
    }
}

impl IvfIndex {
    /// Build a deterministic spherical k-means++ IVF-Flat index using the default scaling schedule:
    /// `k = clamp(round(sqrt(N)), 64, 1024)`, `default_nprobe = clamp(k / 16, 8, 32)`, `8` Lloyd
    /// iterations.
    pub fn build(vectors: &[f32], dim: usize, node_count: usize) -> Self {
        if node_count == 0 || dim == 0 || vectors.len() < node_count.saturating_mul(dim) {
            return Self::empty(dim);
        }
        let k_raw = (node_count as f64).sqrt().round().clamp(64.0, 1024.0) as usize;
        let k = k_raw.min(node_count).max(1);
        let nprobe = (k / 16).clamp(8, 32).min(k);
        Self::build_with_params(
            vectors,
            dim,
            node_count,
            k,
            nprobe,
            DEFAULT_LLOYD_ITERATIONS,
        )
    }

    /// Build a deterministic spherical k-means++ IVF-Flat index with explicit cluster/probe/iteration
    /// parameters (suitable for fast unit tests on `200..2000` nodes as well as custom tuning).
    pub fn build_with_params(
        vectors: &[f32],
        dim: usize,
        node_count: usize,
        n_clusters: usize,
        default_nprobe: usize,
        iterations: usize,
    ) -> Self {
        if node_count == 0
            || dim == 0
            || n_clusters == 0
            || vectors.len() < node_count.saturating_mul(dim)
        {
            return Self::empty(dim);
        }

        let k = n_clusters.min(node_count).max(1);
        let nprobe = default_nprobe.clamp(1, k);
        let norm_vecs = prepare_normalized_vectors(vectors, dim, node_count);
        let mut rng = Blake3Rng::from_params(dim, node_count, k);

        // Step 1: Deterministic spherical k-means++ centroid seeding.
        let mut centroids = vec![0.0f32; k * dim];
        let mut chosen = vec![false; node_count];
        let first_idx = rng.next_usize(node_count);
        chosen[first_idx] = true;
        centroids[0..dim].copy_from_slice(&norm_vecs[first_idx * dim..(first_idx + 1) * dim]);

        let mut min_dist = vec![f32::INFINITY; node_count];
        for c in 1..k {
            let prev = &centroids[(c - 1) * dim..c * dim];
            if node_count >= PARALLEL_BUILD_THRESHOLD {
                min_dist
                    .par_iter_mut()
                    .enumerate()
                    .for_each(|(i, dist)| {
                        let row = &norm_vecs[i * dim..(i + 1) * dim];
                        let d = (1.0 - dot_product(row, prev)).max(0.0);
                        if d < *dist {
                            *dist = d;
                        }
                    });
            } else {
                for (i, dist) in min_dist.iter_mut().enumerate() {
                    let row = &norm_vecs[i * dim..(i + 1) * dim];
                    let d = (1.0 - dot_product(row, prev)).max(0.0);
                    if d < *dist {
                        *dist = d;
                    }
                }
            }

            let total_weight: f64 = min_dist
                .iter()
                .enumerate()
                .filter(|&(i, _)| !chosen[i])
                .map(|(_, &d)| d as f64)
                .sum();

            let next_idx = if total_weight > 0.0 && total_weight.is_finite() {
                let target = rng.next_unit_f64() * total_weight;
                let mut cumulative = 0.0f64;
                let mut picked = None;
                for (i, &d) in min_dist.iter().enumerate() {
                    if chosen[i] {
                        continue;
                    }
                    cumulative += d as f64;
                    if cumulative >= target {
                        picked = Some(i);
                        break;
                    }
                }
                picked.unwrap_or_else(|| {
                    chosen
                        .iter()
                        .position(|&used| !used)
                        .unwrap_or(0)
                })
            } else {
                let start = rng.next_usize(node_count);
                (0..node_count)
                    .map(|off| (start + off) % node_count)
                    .find(|&i| !chosen[i])
                    .unwrap_or(0)
            };

            chosen[next_idx] = true;
            centroids[c * dim..(c + 1) * dim]
                .copy_from_slice(&norm_vecs[next_idx * dim..(next_idx + 1) * dim]);
        }

        // Step 2: Spherical Lloyd iterations.
        let mut sums = vec![0.0f32; k * dim];
        let mut counts = vec![0u32; k];
        for _ in 0..iterations {
            let assignments = assign_all_vectors(&norm_vecs, &centroids, dim, k);
            sums.fill(0.0);
            counts.fill(0);

            for (i, &cluster_u32) in assignments.iter().enumerate() {
                let c = cluster_u32 as usize;
                counts[c] += 1;
                let row = &norm_vecs[i * dim..(i + 1) * dim];
                let dst = &mut sums[c * dim..(c + 1) * dim];
                for (acc, &val) in dst.iter_mut().zip(row.iter()) {
                    *acc += val;
                }
            }

            for c in 0..k {
                if counts[c] > 0 {
                    let dst = &mut sums[c * dim..(c + 1) * dim];
                    if normalize_slice_in_place(dst) {
                        centroids[c * dim..(c + 1) * dim].copy_from_slice(dst);
                    }
                }
            }
        }

        // Step 3: Final posting-list assignment against final L2-normalized centroids.
        let final_assignments = assign_all_vectors(&norm_vecs, &centroids, dim, k);
        let mut bucket_counts = vec![0usize; k];
        for &c in &final_assignments {
            bucket_counts[c as usize] += 1;
        }
        let mut buckets: Vec<Vec<u32>> = bucket_counts
            .into_iter()
            .map(Vec::with_capacity)
            .collect();
        for (slot, &c) in final_assignments.iter().enumerate() {
            buckets[c as usize].push(slot as u32);
        }
        let postings: Box<[Box<[u32]>]> = buckets
            .into_iter()
            .map(Vec::into_boxed_slice)
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Self {
            dim,
            n_clusters: k,
            default_nprobe: nprobe,
            centroids: centroids.into_boxed_slice(),
            postings,
        }
    }

    pub fn empty(dim: usize) -> Self {
        Self {
            dim,
            n_clusters: 0,
            default_nprobe: 0,
            centroids: Vec::new().into_boxed_slice(),
            postings: Vec::new().into_boxed_slice(),
        }
    }
}

/// Lock-free IVF-Flat top-K cosine search over `ActiveSnapshot` + exact `DeltaOverlay` scan.
///
/// Guarantees `Deprecated-Leakage == 0.00` by checking `snap.is_slot_active(slot)`, `namespace`,
/// `is_live_recallable()`, and `sensitivity.is_allowed_for_egress(effective_egress)` on every
/// probed posting slot, and always scanning all active `DeltaOverlay` entries with UID dedup.
#[allow(clippy::too_many_arguments)]
pub fn search_ivf_cosine_top_k_with_floor(
    snap: &ActiveSnapshot,
    ivf: &IvfIndex,
    query_vec: &[f32],
    namespace: &str,
    effective_egress: &str,
    top_k: usize,
    min_score: f32,
    nprobe_opt: Option<usize>,
) -> Vec<(IndexedNode, f32)> {
    search_ivf_cosine_top_k_with_floor_and_epistemic(
        snap,
        ivf,
        query_vec,
        namespace,
        effective_egress,
        None,
        top_k,
        min_score,
        nprobe_opt,
    )
}

/// Lock-free IVF-Flat top-K cosine search over `ActiveSnapshot` + exact `DeltaOverlay` scan,
/// optionally restricted to a single recall-eligible [`EpistemicStatus`] class so neither
/// `HUMAN_VERIFIED` nor `CONSTITUTIONAL` nodes can starve the other inside the top-K heap.
#[allow(clippy::too_many_arguments)]
pub(crate) fn search_ivf_cosine_top_k_with_floor_and_epistemic(
    snap: &ActiveSnapshot,
    ivf: &IvfIndex,
    query_vec: &[f32],
    namespace: &str,
    effective_egress: &str,
    epistemic_filter: Option<EpistemicStatus>,
    top_k: usize,
    min_score: f32,
    nprobe_opt: Option<usize>,
) -> Vec<(IndexedNode, f32)> {
    search_ivf_cosine_top_k_with_floor_and_epistemic_and_type(
        snap,
        ivf,
        query_vec,
        namespace,
        effective_egress,
        epistemic_filter,
        crate::rcu::topk::NodeTypeFilter::All,
        top_k,
        min_score,
        nprobe_opt,
    )
}

/// Lock-free IVF-Flat top-K cosine search over `ActiveSnapshot` + exact `DeltaOverlay` scan,
/// optionally restricted by [`EpistemicStatus`] and [`crate::rcu::topk::NodeTypeFilter`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn search_ivf_cosine_top_k_with_floor_and_epistemic_and_type(
    snap: &ActiveSnapshot,
    ivf: &IvfIndex,
    query_vec: &[f32],
    namespace: &str,
    effective_egress: &str,
    epistemic_filter: Option<EpistemicStatus>,
    type_filter: crate::rcu::topk::NodeTypeFilter,
    top_k: usize,
    min_score: f32,
    nprobe_opt: Option<usize>,
) -> Vec<(IndexedNode, f32)> {
    if top_k == 0
        || query_vec.len() != snap.dim
        || ivf.dim != snap.dim
        || epistemic_filter.is_some_and(|e| !e.is_recall_eligible())
    {
        return Vec::new();
    }

    let delta_entries = snap.delta.iter_active();
    let mut seen_delta_uids: HashSet<&str> = HashSet::with_capacity(delta_entries.len());
    let mut delta_latest_by_uid: HashMap<&str, (&IndexedNode, f32)> =
        HashMap::with_capacity(delta_entries.len());

    // Walk newest delta entries first and mask every namespace-matching UID so a newer delta
    // update (sensitivity downgrade, epistemic transition, or type change) never falls through
    // to a stale base slot.
    for entry in delta_entries.iter().rev() {
        let node = &entry.node;
        if node.namespace != namespace {
            continue;
        }
        if !seen_delta_uids.insert(node.uid.as_str()) {
            continue;
        }
        if node.is_live_recallable()
            && epistemic_filter.is_none_or(|e| node.epistemic_status == e)
            && type_filter.matches(node.node_type)
            && node.sensitivity.is_allowed_for_egress(effective_egress)
            && entry.vector.len() == snap.dim
        {
            let sim = sanitize_score(cosine_similarity(query_vec, &entry.vector));
            delta_latest_by_uid.insert(node.uid.as_str(), (node, sim));
        }
    }

    let mut heap: BinaryHeap<WorstFirstCandidate<'_>> =
        BinaryHeap::with_capacity(top_k.min(256) + 1);

    for (&uid, &(node, sim)) in &delta_latest_by_uid {
        if sim >= min_score {
            push_bounded(
                &mut heap,
                top_k,
                WorstFirstCandidate {
                    score: sim,
                    valid_from_key: crate::util::parse_canonical_utc_sort_key(&node.valid_from),
                    wal_seq: node.wal_seq,
                    uid,
                    node_ref: CandidateNodeRef::DeltaNode(node),
                },
            );
        }
    }

    let is_filtered = epistemic_filter.is_some()
        || type_filter != crate::rcu::topk::NodeTypeFilter::All;
    let rule_like_ns_base_total = (epistemic_filter == Some(EpistemicStatus::HumanVerified)
        && type_filter == crate::rcu::topk::NodeTypeFilter::RuleLike)
        .then(|| snap.rule_like_ns_counts.get(namespace).copied().unwrap_or(0));
    let target_hits = match rule_like_ns_base_total {
        Some(ns_base) => top_k.min(ns_base.saturating_add(delta_latest_by_uid.len())),
        None => top_k,
    };

    if ivf.n_clusters > 0 && rule_like_ns_base_total != Some(0) {
        let nprobe = nprobe_opt
            .unwrap_or(ivf.default_nprobe)
            .clamp(1, ivf.n_clusters);

        let mut centroid_scores: Vec<(usize, f32)> = Vec::with_capacity(ivf.n_clusters);
        for c in 0..ivf.n_clusters {
            let centroid = &ivf.centroids[c * ivf.dim..(c + 1) * ivf.dim];
            let score = sanitize_score(cosine_similarity(query_vec, centroid));
            centroid_scores.push((c, score));
        }

        if !is_filtered && nprobe < centroid_scores.len() {
            centroid_scores.select_nth_unstable_by(nprobe - 1, |a, b| {
                b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0))
            });
            centroid_scores.truncate(nprobe);
        }
        centroid_scores.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let mut matched_clusters = 0usize;
        let mut visited_ns_rule_like_slots = 0usize;
        for &(cluster_id, _) in &centroid_scores {
            let mut cluster_had_match = false;
            for &slot_u32 in &ivf.postings[cluster_id] {
                let slot = slot_u32 as usize;
                let node = &snap.nodes[slot];
                if rule_like_ns_base_total.is_some()
                    && node.namespace == namespace
                    && node.epistemic_status == EpistemicStatus::HumanVerified
                    && crate::rcu::topk::NodeTypeFilter::RuleLike.matches(node.node_type)
                {
                    visited_ns_rule_like_slots += 1;
                }
                if !snap.is_slot_active(slot) {
                    continue;
                }
                if node.namespace == namespace
                    && node.is_live_recallable()
                    && epistemic_filter.is_none_or(|e| node.epistemic_status == e)
                    && type_filter.matches(node.node_type)
                    && node.sensitivity.is_allowed_for_egress(effective_egress)
                    && !seen_delta_uids.contains(node.uid.as_str())
                {
                    cluster_had_match = true;
                    let vec_slice = &snap.vectors[slot * snap.dim..(slot + 1) * snap.dim];
                    let sim = sanitize_score(cosine_similarity(query_vec, vec_slice));
                    if sim >= min_score {
                        push_bounded(
                            &mut heap,
                            top_k,
                            WorstFirstCandidate {
                                score: sim,
                                valid_from_key: crate::util::parse_canonical_utc_sort_key(
                                    &node.valid_from,
                                ),
                                wal_seq: node.wal_seq,
                                uid: node.uid.as_str(),
                                node_ref: CandidateNodeRef::BaseSlot(slot),
                            },
                        );
                    }
                }
            }
            if rule_like_ns_base_total.is_some_and(|total| visited_ns_rule_like_slots >= total) {
                break;
            }
            if is_filtered {
                if cluster_had_match {
                    matched_clusters += 1;
                }
                if matched_clusters >= nprobe && heap.len() >= target_hits {
                    break;
                }
            }
        }
    }

    let mut winners = heap.into_vec();
    winners.sort();

    winners
        .into_iter()
        .map(|w| (w.node_ref.resolve(snap).clone(), w.score))
        .collect()
}
