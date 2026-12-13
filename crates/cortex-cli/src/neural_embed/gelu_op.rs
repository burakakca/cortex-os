//! Rayon-parallel pure-Rust `f32` exact `gelu_erf` custom operator for macOS `candle-core`.
//!
//! Uses Abramowitz & Stegun 7.1.26 (`|err| < 1.5e-7` on `erf`) to preserve `< 1e-6` parity
//! with `Tensor::gelu_erf()` while parallelizing across CPU cores on long sequences.

#![forbid(unsafe_code)]

use candle_core::{CpuStorage, CustomOp1, DType, Layout, Shape, Tensor};
use rayon::prelude::*;

const PARALLEL_THRESHOLD_ELEMS: usize = 4096;
const CHUNK_SIZE_ELEMS: usize = 4096;

#[inline]
pub(crate) fn fast_erf_f32(x: f32) -> f32 {
    let sign = if x < 0.0 { -1.0f32 } else { 1.0f32 };
    let ax = x.abs();
    let t = 1.0f32 / (1.0f32 + 0.3275911f32 * ax);
    let poly = (((((1.061_405_4_f32 * t) - 1.453_152_1_f32) * t + 1.421_413_8_f32) * t
        - 0.284_496_74_f32)
        * t
        + 0.254_829_6_f32)
        * t;
    let y = 1.0f32 - poly * (-ax * ax).exp();
    sign * y
}

#[inline]
pub(crate) fn fast_gelu_erf_f32(x: f32) -> f32 {
    0.5f32 * x * (1.0f32 + fast_erf_f32(x * std::f32::consts::FRAC_1_SQRT_2))
}

struct FastGeluErfOp;

impl CustomOp1 for FastGeluErfOp {
    fn name(&self) -> &'static str {
        "cortex-fast-gelu-erf"
    }

    fn cpu_fwd(&self, storage: &CpuStorage, layout: &Layout) -> candle_core::Result<(CpuStorage, Shape)> {
        let CpuStorage::F32(src) = storage else {
            candle_core::bail!("FastGeluErfOp supports F32 CPU tensors only");
        };
        let Some((start, end)) = layout.contiguous_offsets() else {
            candle_core::bail!("FastGeluErfOp requires a contiguous CPU F32 tensor");
        };
        let shape = layout.shape().clone();
        let elem_count = shape.elem_count();
        let mut out = vec![0.0f32; elem_count];
        let slice = &src[start..end];
        if elem_count >= PARALLEL_THRESHOLD_ELEMS {
            out.par_chunks_mut(CHUNK_SIZE_ELEMS)
                .zip(slice.par_chunks(CHUNK_SIZE_ELEMS))
                .for_each(|(dst_chunk, src_chunk)| {
                    for (d, &s) in dst_chunk.iter_mut().zip(src_chunk.iter()) {
                        *d = fast_gelu_erf_f32(s);
                    }
                });
        } else {
            for (d, &s) in out.iter_mut().zip(slice.iter()) {
                *d = fast_gelu_erf_f32(s);
            }
        }
        Ok((CpuStorage::F32(out), shape))
    }
}

/// Apply Rayon-parallel exact `f32` `gelu_erf` on contiguous CPU `F32` tensors, falling back to
/// `Tensor::gelu_erf()` for any other layout, dtype, or device.
pub(crate) fn apply_fast_gelu_erf(xs: &Tensor) -> candle_core::Result<Tensor> {
    if xs.is_contiguous() && xs.dtype() == DType::F32 && xs.device().is_cpu() {
        xs.apply_op1_no_bwd(&FastGeluErfOp)
    } else {
        xs.gelu_erf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use candle_core::Device;

    #[test]
    fn fast_gelu_erf_matches_candle_reference_within_1e_6() {
        let vals: Vec<f32> = (-2000..=2000).map(|i| (i as f32) * 0.005).collect();
        let t = Tensor::from_vec(vals, (1, 1, 4001), &Device::Cpu).unwrap();
        let ref_out = t.gelu_erf().unwrap().flatten_all().unwrap().to_vec1::<f32>().unwrap();
        let fast_out = apply_fast_gelu_erf(&t)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        let max_diff = ref_out
            .iter()
            .zip(fast_out.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(
            max_diff < 1e-6,
            "expected fast_gelu_erf max_abs_diff < 1e-6, got {max_diff}"
        );
    }

    #[test]
    fn fast_gelu_erf_parallel_path_matches_reference() {
        let vals: Vec<f32> = (0..16384).map(|i| ((i % 401) as f32 - 200.0) * 0.04).collect();
        let t = Tensor::from_vec(vals, (1, 16, 1024), &Device::Cpu).unwrap();
        let ref_out = t.gelu_erf().unwrap().flatten_all().unwrap().to_vec1::<f32>().unwrap();
        let fast_out = apply_fast_gelu_erf(&t)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        let max_diff = ref_out
            .iter()
            .zip(fast_out.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(
            max_diff < 1e-6,
            "expected parallel fast_gelu_erf max_abs_diff < 1e-6, got {max_diff}"
        );
    }
}
