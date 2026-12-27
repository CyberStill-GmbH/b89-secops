//! Word-shingle similarity. Not text-v1. See ADR 0018.

use std::{collections::BTreeSet, fs, path::Path};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{fingerprint, Failure};

const SCHEME: &str = "shingle-v1";
const WIDTH: usize = 5;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_TEXT_CHARS: usize = 512_000;
const MAX_SHINGLES: usize = 4096;
const THRESHOLD_BP: i64 = 8000;

fn read_utf8(path: &Path) -> Result<String, Failure> {
    let metadata =
        fs::metadata(path).map_err(|_| Failure("unreadable_document"))?;
    if !metadata.is_file() {
        return Err(Failure("unreadable_document"));
    }
    let mut raw =
        fs::read(path).map_err(|_| Failure("unreadable_document"))?;
    if raw.len() as u64 > MAX_FILE_BYTES {
        return Err(Failure("limit_exceeded"));
    }
    if raw.starts_with(&[0xef, 0xbb, 0xbf]) {
        raw.drain(..3);
    }
    String::from_utf8(raw).map_err(|_| Failure("invalid_document"))
}

pub fn shingle_hashes(text: &str) -> Result<Vec<String>, Failure> {
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(Failure("limit_exceeded"));
    }
    let normalized = fingerprint::normalize_text(text);
    let words: Vec<&str> =
        normalized.split(' ').filter(|word| !word.is_empty()).collect();
    if words.len() < WIDTH {
        return Err(Failure("too_short"));
    }
    let mut hashes = BTreeSet::new();
    for window in words.windows(WIDTH) {
        let joined = window.join(" ");
        let mut hasher = Sha256::new();
        hasher.update(SCHEME.as_bytes());
        hasher.update([0]);
        hasher.update(joined.as_bytes());
        let mut hex = String::with_capacity(64);
        for byte in hasher.finalize() {
            hex.push_str(&format!("{byte:02x}"));
        }
        hashes.insert(hex);
        if hashes.len() > MAX_SHINGLES {
            return Err(Failure("limit_exceeded"));
        }
    }
    Ok(hashes.into_iter().collect())
}

pub fn signature_file(path: &Path) -> Result<Value, Failure> {
    let text = read_utf8(path)?;
    Ok(serde_json::json!({
        "scheme": SCHEME,
        "shingles": shingle_hashes(&text)?,
    }))
}

fn load_signature(raw: &[u8]) -> Result<Vec<String>, Failure> {
    let value: Value =
        serde_json::from_slice(raw).map_err(|_| Failure("invalid_catalog"))?;
    let object = value.as_object().ok_or(Failure("invalid_catalog"))?;
    if object.get("scheme").and_then(Value::as_str) != Some(SCHEME) {
        return Err(Failure("invalid_catalog"));
    }
    let shingles = object
        .get("shingles")
        .and_then(Value::as_array)
        .ok_or(Failure("invalid_catalog"))?;
    if shingles.is_empty() || shingles.len() > MAX_SHINGLES {
        return Err(Failure("invalid_catalog"));
    }
    let mut cleaned = BTreeSet::new();
    for item in shingles {
        let text = item.as_str().ok_or(Failure("invalid_catalog"))?;
        if text.len() != 64
            || !text.bytes().all(|byte| {
                byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
            })
        {
            return Err(Failure("invalid_catalog"));
        }
        cleaned.insert(text.to_string());
    }
    Ok(cleaned.into_iter().collect())
}

fn score_bp(left: &[String], right: &[String]) -> Result<i64, Failure> {
    let first: BTreeSet<&str> = left.iter().map(String::as_str).collect();
    let second: BTreeSet<&str> = right.iter().map(String::as_str).collect();
    let union = first.union(&second).count();
    if union == 0 {
        return Err(Failure("invalid_catalog"));
    }
    let intersection = first.intersection(&second).count();
    Ok((intersection as i64 * 10000) / union as i64)
}

pub fn compare_file(
    document: &Path,
    catalog: &Path,
    enabled: bool,
) -> Result<Value, Failure> {
    if !enabled {
        return Err(Failure("feature_disabled"));
    }
    let raw = fs::read(catalog).map_err(|_| Failure("invalid_catalog"))?;
    let signature = load_signature(&raw)?;
    let current = shingle_hashes(&read_utf8(document)?)?;
    let score = score_bp(&current, &signature)?;
    Ok(serde_json::json!({
        "status": "compared",
        "similar": score >= THRESHOLD_BP,
        "score_bp": score,
    }))
}
