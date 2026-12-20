use serde::Serialize;
use std::collections::HashSet;

pub const VECTOR_DIM: usize = 64;

fn fnv1a_hash(input: &str) -> u32 {
    let mut h: u32 = 2_166_136_261;
    for b in input.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    h
}

pub fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '#' | '.' | '-') {
            cur.push(ch);
        } else if !cur.is_empty() {
            if cur.len() >= 2 && !cur.starts_with("redacted_") {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 2 && !cur.starts_with("redacted_") {
        out.push(cur);
    }
    out
}

/// Computes a normalized 64-dim dense hashed n-gram vector locally with zero cloud calls.
pub fn compute_embedding(text: &str) -> Vec<f32> {
    let mut vec = [0.0f32; VECTOR_DIM];
    let tokens = tokenize(text);

    for tok in &tokens {
        let w_key = format!("w:{tok}");
        let idx = (fnv1a_hash(&w_key) as usize) % VECTOR_DIM;
        let sign = if fnv1a_hash(&format!("{w_key}#s")) & 1 == 0 {
            1.0
        } else {
            -1.0
        };
        vec[idx] += sign;

        if tok.len() >= 4 {
            let bytes = tok.as_bytes();
            for win in bytes.windows(3) {
                if let Ok(gram) = std::str::from_utf8(win) {
                    let g_key = format!("g:{gram}");
                    let g_idx = (fnv1a_hash(&g_key) as usize) % VECTOR_DIM;
                    let g_sign = if fnv1a_hash(&format!("{g_key}#s")) & 1 == 0 {
                        0.35
                    } else {
                        -0.35
                    };
                    vec[g_idx] += g_sign;
                }
            }
        }
    }

    for pair in tokens.windows(2) {
        let b_key = format!("b:{}_{}", pair[0], pair[1]);
        let idx = (fnv1a_hash(&b_key) as usize) % VECTOR_DIM;
        let sign = if fnv1a_hash(&format!("{b_key}#s")) & 1 == 0 {
            0.85
        } else {
            -0.85
        };
        vec[idx] += sign;
    }

    let norm = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    let denom = if norm == 0.0 { 1.0 } else { norm };
    vec.iter().map(|v| v / denom).collect()
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len().min(b.len());
    if len == 0 {
        return 0.0;
    }
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for i in 0..len {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        dot / denom
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DriftResult {
    pub max_similarity: f32,
    pub drift_score: f32,
    pub closest_id: Option<String>,
    pub is_duplicate: bool,
}

pub fn analyze_drift(
    candidate: &[f32],
    existing: &[(String, Vec<f32>)],
    threshold: f32,
) -> DriftResult {
    let mut max_sim = 0.0f32;
    let mut closest_id: Option<String> = None;
    for (id, vec) in existing {
        let sim = cosine_similarity(candidate, vec);
        if sim > max_sim {
            max_sim = sim;
            closest_id = Some(id.clone());
        }
    }
    let drift = (1.0 - max_sim).max(0.0);
    DriftResult {
        max_similarity: max_sim,
        drift_score: drift,
        closest_id,
        is_duplicate: !existing.is_empty() && drift < threshold,
    }
}

pub fn create_summary(text: &str, max_chars: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let clipped: String = collapsed
        .chars()
        .take(max_chars.saturating_sub(3))
        .collect();
    format!("{}...", clipped.trim_end())
}

pub fn hybrid_score(query: &str, q_vec: &[f32], haystack: &str, rec_vec: &[f32]) -> f32 {
    let vec_sim = cosine_similarity(q_vec, rec_vec);
    let q_tokens: HashSet<String> = tokenize(query).into_iter().collect();
    let lower = haystack.to_ascii_lowercase();
    let hits = q_tokens
        .iter()
        .filter(|t| lower.contains(t.as_str()))
        .count();
    let lex = if q_tokens.is_empty() {
        0.0
    } else {
        hits as f32 / q_tokens.len() as f32
    };
    vec_sim * 0.55 + lex * 0.45
}
