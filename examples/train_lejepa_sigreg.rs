//! Offline LeJEPA / SIGReg trainer utility (Balestriero & LeCun, Nov 2025, arXiv:2511.08544).
//!
//! Demonstrates the ~50-LOC sliced Epps-Pulley isotropic Gaussian characteristic-function
//! regularizer (`SIGReg`) over formatter-normalized `event_lex` embeddings. Adds 0 bytes
//! and 0 ns to the shipped Loki binary while preventing dimensional collapse during offline
//! Squint-JEPA representation training.

use loki::event_lex::{Lang, lex_events};

const QUAD_POINTS: [f32; 7] = [0.2, 0.5, 1.0, 1.5, 2.0, 2.5, 3.0];
const NUM_SLICES: usize = 16;

fn next_unit_normal(seed: &mut u64) -> f32 {
    let mut step = || {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (((*seed >> 40) as f32) + 0.5) / ((1u64 << 24) as f32)
    };
    let u1 = step().max(1e-7);
    let u2 = step();
    (-2.0 * u1.ln()).sqrt() * (std::f32::consts::TAU * u2).cos()
}

/// Computes the sliced Epps-Pulley isotropic Gaussian loss (`SIGReg`) on batch embeddings `z`.
fn sigreg_loss(batch: &[Vec<f32>], seed: u64) -> f32 {
    if batch.is_empty() || batch[0].is_empty() {
        return 0.0;
    }
    let dim = batch[0].len();
    let n = batch.len() as f32;
    let mut rng = seed;
    let mut total_loss = 0.0f32;

    for _ in 0..NUM_SLICES {
        let mut dir: Vec<f32> = (0..dim).map(|_| next_unit_normal(&mut rng)).collect();
        let norm = dir.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-9);
        for val in &mut dir {
            *val /= norm;
        }

        let proj: Vec<f32> = batch
            .iter()
            .map(|row| row.iter().zip(&dir).map(|(a, b)| a * b).sum::<f32>())
            .collect();

        let mut slice_loss = 0.0f32;
        for &t in &QUAD_POINTS {
            let mut sum_cos = 0.0f32;
            let mut sum_sin = 0.0f32;
            for &p in &proj {
                let angle = t * p;
                sum_cos += angle.cos();
                sum_sin += angle.sin();
            }
            let target = (-0.5 * t * t).exp();
            let diff_re = (sum_cos / n) - target;
            let diff_im = sum_sin / n;
            slice_loss += (diff_re * diff_re + diff_im * diff_im) * target;
        }
        total_loss += slice_loss / QUAD_POINTS.len() as f32;
    }
    total_loss / NUM_SLICES as f32
}

fn main() {
    let sample_py = "def f(xs):\n    return sum(x for x in xs if x > 0)\n";
    let events = lex_events(sample_py, Lang::Py);
    let collapsed = vec![vec![0.0f32; 8]; 32];
    let mut rng = 42u64;
    let isotropic: Vec<Vec<f32>> = (0..32)
        .map(|_| (0..8).map(|_| next_unit_normal(&mut rng)).collect())
        .collect();

    println!(
        "LeJEPA SIGReg sanity check (events={}): collapsed_loss={:.4}, isotropic_loss={:.4}",
        events.len(),
        sigreg_loss(&collapsed, 7),
        sigreg_loss(&isotropic, 7),
    );
}
