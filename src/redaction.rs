use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionHit {
    pub kind: String,
    pub placeholder: String,
    pub count: usize,
    pub preview_masked: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionResult {
    pub redacted_text: String,
    pub hits: Vec<RedactionHit>,
    pub total_redactions: usize,
}

fn compile_cached(slot: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    slot.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

fn secret_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(
        &RE,
        r"\b(?:sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9a-zA-Z-]{12,})\b",
    )
}

fn password_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(
        &RE,
        r#"(?i)(password|passwd|pwd|secret|api[_-]?key|bearer)\s*([:=])\s*["']?([^\s"';,]{5,})["']?"#,
    )
}

fn card_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(&RE, r"\b(?:\d[ -]?){13,18}\d\b")
}

fn aadhaar_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(&RE, r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b")
}

fn pan_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(&RE, r"\b[A-Z]{5}\d{4}[A-Z]\b")
}

fn ssn_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(&RE, r"\b\d{3}-\d{2}-\d{4}\b")
}

fn otp_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(
        &RE,
        r"(?i)\b(otp|one[- ]time(?: password)?|verification code|2fa code|security code)(\s*(?:is|:|-)?\s*)(\d{4,8})\b",
    )
}

fn email_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(&RE, r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
}

fn phone_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    compile_cached(
        &RE,
        r"(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}|\+91[-.\s]?\d{5}[-.\s]?\d{5})\b",
    )
}

fn passes_luhn(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for d in digits.iter().rev() {
        let mut val = *d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn mask_preview(raw: &str) -> String {
    let s = raw.trim();
    if s.chars().count() <= 4 {
        return "****".to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let head: String = chars.iter().take(2).collect();
    let tail: String = chars.iter().skip(chars.len() - 2).collect();
    let stars = "*".repeat((chars.len() - 4).clamp(2, 6));
    format!("{head}{stars}{tail}")
}

fn record_hit(map: &mut HashMap<String, RedactionHit>, kind: &str, placeholder: &str, raw: &str) {
    if let Some(entry) = map.get_mut(kind) {
        entry.count += 1;
    } else {
        map.insert(
            kind.to_string(),
            RedactionHit {
                kind: kind.to_string(),
                placeholder: placeholder.to_string(),
                count: 1,
                preview_masked: mask_preview(raw),
            },
        );
    }
}

/// Strips secrets, credentials, payment cards (Luhn-checked), Aadhaar, PAN, OTPs, SSNs, emails, and phones.
/// Uses fallible regex compilation cached via std::sync::OnceLock with zero unwrap/expect/panic calls.
pub fn redact_pii(input: &str) -> RedactionResult {
    let mut out = input.to_string();
    let mut map: HashMap<String, RedactionHit> = HashMap::new();

    if let Some(re) = secret_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                record_hit(&mut map, "SECRET_KEY", "[REDACTED_SECRET_KEY]", &caps[0]);
                "[REDACTED_SECRET_KEY]"
            })
            .into_owned();
    }

    if let Some(re) = password_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                record_hit(&mut map, "PASSWORD", "[REDACTED_PASSWORD]", &caps[3]);
                format!("{}{}[REDACTED_PASSWORD]", &caps[1], &caps[2])
            })
            .into_owned();
    }

    if let Some(re) = card_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                let m = &caps[0];
                if passes_luhn(m) {
                    record_hit(&mut map, "CREDIT_CARD", "[REDACTED_CARD]", m);
                    "[REDACTED_CARD]".to_string()
                } else {
                    m.to_string()
                }
            })
            .into_owned();
    }

    if let Some(re) = aadhaar_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                let digits = caps[0].chars().filter(|c| c.is_ascii_digit()).count();
                if digits == 12 {
                    record_hit(&mut map, "AADHAAR", "[REDACTED_AADHAAR]", &caps[0]);
                    "[REDACTED_AADHAAR]".to_string()
                } else {
                    caps[0].to_string()
                }
            })
            .into_owned();
    }

    if let Some(re) = pan_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                record_hit(&mut map, "PAN", "[REDACTED_PAN]", &caps[0]);
                "[REDACTED_PAN]"
            })
            .into_owned();
    }

    if let Some(re) = ssn_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                record_hit(&mut map, "SSN", "[REDACTED_SSN]", &caps[0]);
                "[REDACTED_SSN]"
            })
            .into_owned();
    }

    if let Some(re) = otp_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                record_hit(&mut map, "OTP", "[REDACTED_OTP]", &caps[3]);
                format!("{}{}[REDACTED_OTP]", &caps[1], &caps[2])
            })
            .into_owned();
    }

    if let Some(re) = email_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                record_hit(&mut map, "EMAIL", "[REDACTED_EMAIL]", &caps[0]);
                "[REDACTED_EMAIL]"
            })
            .into_owned();
    }

    if let Some(re) = phone_re() {
        out = re
            .replace_all(&out, |caps: &regex::Captures| {
                let digits = caps[0].chars().filter(|c| c.is_ascii_digit()).count();
                if (10..=13).contains(&digits) {
                    record_hit(&mut map, "PHONE", "[REDACTED_PHONE]", &caps[0]);
                    "[REDACTED_PHONE]".to_string()
                } else {
                    caps[0].to_string()
                }
            })
            .into_owned();
    }

    let hits: Vec<RedactionHit> = map.into_values().collect();
    let total_redactions = hits.iter().map(|h| h.count).sum();

    RedactionResult {
        redacted_text: out,
        hits,
        total_redactions,
    }
}
