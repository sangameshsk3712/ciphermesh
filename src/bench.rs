use crate::crypto::MasterKey;
use crate::embeddings::{analyze_drift, compute_embedding};
use crate::redaction::redact_pii;
use serde::Serialize;
use std::time::Instant;

#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkReport {
    pub iterations: usize,
    pub drift_threshold: f32,
    pub total_ms: f64,
    pub captures_per_sec: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub avg_redaction_ms: f64,
    pub avg_embedding_ms: f64,
    pub avg_encryption_ms: f64,
    pub deduplicated_count: usize,
    pub indexed_count: usize,
    pub dedup_ratio_pct: f64,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn run_capture_benchmark(iterations: usize, drift_threshold: f32) -> BenchmarkReport {
    let samples = [
        "Fixed deadlock in rust-daemon/src/ipc/socket.rs where tokio::sync::MutexGuard was held across await. Replaced with RwLock.",
        "Submitted KYC using PAN ABCDE1234F and Aadhaar 4829 3104 9921. OTP 492817 received; card 4532 0151 1283 0366 charged.",
        "Benchmarked sqlite-vec on 50,000 int8 embeddings locally. Exact scan took 6.8ms p95 with 19MB database footprint.",
        "Fixed deadlock in rust-daemon/src/ipc/socket.rs where tokio::sync::MutexGuard was held across await. Replaced with RwLock.",
    ];

    let key = MasterKey::generate();
    let mut existing: Vec<(String, Vec<f32>)> = Vec::new();
    let mut total_durations = Vec::with_capacity(iterations);
    let (mut redact_sum, mut embed_sum, mut encrypt_sum) = (0.0f64, 0.0f64, 0.0f64);
    let (mut deduped, mut indexed) = (0usize, 0usize);

    let suite_start = Instant::now();
    for i in 0..iterations {
        let text = samples[i % samples.len()];
        let t0 = Instant::now();

        let tr = Instant::now();
        let red = redact_pii(text);
        redact_sum += tr.elapsed().as_secs_f64() * 1000.0;

        let te = Instant::now();
        let emb = compute_embedding(&red.redacted_text);
        let drift = analyze_drift(&emb, &existing, drift_threshold);
        embed_sum += te.elapsed().as_secs_f64() * 1000.0;

        if drift.is_duplicate {
            deduped += 1;
        } else {
            let tc = Instant::now();
            let _ = key.encrypt(&red.redacted_text);
            encrypt_sum += tc.elapsed().as_secs_f64() * 1000.0;
            if existing.len() < 64 {
                existing.push((format!("bench_{i}"), emb));
            }
            indexed += 1;
        }

        total_durations.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let total_ms = suite_start.elapsed().as_secs_f64() * 1000.0;
    total_durations.sort_by(|a, b| a.total_cmp(b));
    let n = iterations.max(1) as f64;

    BenchmarkReport {
        iterations,
        drift_threshold,
        total_ms,
        captures_per_sec: if total_ms > 0.0 {
            n / (total_ms / 1000.0)
        } else {
            0.0
        },
        p50_ms: percentile(&total_durations, 0.50),
        p95_ms: percentile(&total_durations, 0.95),
        p99_ms: percentile(&total_durations, 0.99),
        avg_redaction_ms: redact_sum / n,
        avg_embedding_ms: embed_sum / n,
        avg_encryption_ms: if indexed > 0 {
            encrypt_sum / indexed as f64
        } else {
            0.0
        },
        deduplicated_count: deduped,
        indexed_count: indexed,
        dedup_ratio_pct: (deduped as f64 / n) * 100.0,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VectorSearchBenchReport {
    pub node_count: usize,
    pub queries: usize,
    pub vector_dim: usize,
    pub approx_ram_mb: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub meets_15ms_target: bool,
}

/// Measures exact cosine-scan latency across 100,000+ 64-dim normalized vectors.
pub fn run_vector_search_benchmark(node_count: usize, queries: usize) -> VectorSearchBenchReport {
    use crate::embeddings::{cosine_similarity, VECTOR_DIM};

    // Deterministic synthetic normalized vectors (flat memory layout like sqlite-vec SIMD scan)
    let mut matrix: Vec<Vec<f32>> = Vec::with_capacity(node_count);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..node_count {
        let mut row = Vec::with_capacity(VECTOR_DIM);
        let mut norm_sq = 0.0f32;
        for _ in 0..VECTOR_DIM {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let val = (((state >> 33) as f32) / (u32::MAX as f32)) * 2.0 - 1.0;
            norm_sq += val * val;
            row.push(val);
        }
        let inv = if norm_sq > 0.0 {
            1.0 / norm_sq.sqrt()
        } else {
            1.0
        };
        for v in &mut row {
            *v *= inv;
        }
        matrix.push(row);
    }

    let query = compute_embedding("tokio mutex deadlock ipc socket");
    let mut latencies = Vec::with_capacity(queries);
    for _ in 0..queries {
        let t0 = Instant::now();
        let mut best = 0.0f32;
        for row in &matrix {
            let s = cosine_similarity(&query, row);
            if s > best {
                best = s;
            }
        }
        std::hint::black_box(best);
        latencies.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    latencies.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile(&latencies, 0.50);
    let p95 = percentile(&latencies, 0.95);
    let p99 = percentile(&latencies, 0.99);
    let approx_ram_mb =
        (node_count * VECTOR_DIM * std::mem::size_of::<f32>()) as f64 / (1024.0 * 1024.0);

    VectorSearchBenchReport {
        node_count,
        queries,
        vector_dim: VECTOR_DIM,
        approx_ram_mb,
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
        meets_15ms_target: p95 < 15.0,
    }
}
