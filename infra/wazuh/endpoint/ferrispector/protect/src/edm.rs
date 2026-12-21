//! Exact data match. Salted `edm-v1` hashes only. See ADR 0017.

use std::{collections::BTreeSet, fs, path::Path};

use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::{fingerprint, Failure};

const SCHEME: &str = "edm-v1";
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_TEXT_CHARS: usize = 512_000;
const MAX_HASHES: usize = 100_000;
const MIN_TOKEN: usize = 4;
const MAX_TOKEN: usize = 64;

pub struct Catalog {
    enabled: bool,
    salt: [u8; 32],
    hashes: BTreeSet<String>,
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

fn valid_hash(value: &str) -> bool {
    value.len() == SCHEME.len() + 1 + 64
        && value.starts_with("edm-v1:")
        && value[SCHEME.len() + 1..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub fn normalize_identifier(value: &str) -> String {
    let compatible: String = value.nfkc().collect();
    fingerprint::casefold(&compatible)
}

pub fn hash_identifier(
    salt: &[u8; 32],
    identifier: &str,
) -> Result<String, Failure> {
    let normalized = normalize_identifier(identifier);
    let length = normalized.chars().count();
    if !(MIN_TOKEN..=MAX_TOKEN).contains(&length) {
        return Err(Failure("invalid_identifier"));
    }
    let mut hasher = Sha256::new();
    hasher.update(SCHEME.as_bytes());
    hasher.update([0]);
    hasher.update(salt);
    hasher.update([0]);
    hasher.update(normalized.as_bytes());
    let mut hex = String::from("edm-v1:");
    for byte in hasher.finalize() {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

pub fn load_catalog(raw: &[u8]) -> Result<Catalog, Failure> {
    let value: Value =
        serde_json::from_slice(raw).map_err(|_| Failure("invalid_catalog"))?;
    let object = value.as_object().ok_or(Failure("invalid_catalog"))?;
    if object.get("scheme").and_then(Value::as_str) != Some(SCHEME) {
        return Err(Failure("invalid_catalog"));
    }
    let enabled = object
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or(Failure("invalid_catalog"))?;
    let salt_hex = object
        .get("salt")
        .and_then(Value::as_str)
        .ok_or(Failure("invalid_catalog"))?;
    let salt_bytes = hex_bytes(salt_hex).ok_or(Failure("invalid_catalog"))?;
    let salt: [u8; 32] =
        salt_bytes.try_into().map_err(|_| Failure("invalid_catalog"))?;
    let hashes = object
        .get("hashes")
        .and_then(Value::as_array)
        .ok_or(Failure("invalid_catalog"))?;
    if hashes.len() > MAX_HASHES {
        return Err(Failure("invalid_catalog"));
    }
    let mut cleaned = BTreeSet::new();
    for item in hashes {
        let text = item.as_str().ok_or(Failure("invalid_catalog"))?;
        if !valid_hash(text) {
            return Err(Failure("invalid_catalog"));
        }
        cleaned.insert(text.to_string());
    }
    Ok(Catalog { enabled, salt, hashes: cleaned })
}

fn candidates(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut token = String::new();
    for character in text.chars() {
        if character.is_alphanumeric() || character == '-' || character == '_'
        {
            token.push(character);
        } else if !token.is_empty() {
            found.push(
                token
                    .trim_matches(|item| item == '-' || item == '_')
                    .to_string(),
            );
            token.clear();
        }
    }
    if !token.is_empty() {
        found.push(
            token.trim_matches(|item| item == '-' || item == '_').to_string(),
        );
    }

    let mut run = String::new();
    let flush = |run: &mut String, found: &mut Vec<String>| {
        if run.is_empty() {
            return;
        }
        let digits: String =
            run.chars().filter(|character| *character != '-').collect();
        if !digits.is_empty()
            && digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            found.push(digits);
        }
        run.clear();
    };
    for character in text.chars() {
        if character.is_ascii_digit() || character == '-' {
            run.push(character);
        } else {
            flush(&mut run, &mut found);
        }
    }
    flush(&mut run, &mut found);
    found
}

pub fn match_text(text: &str, catalog: &Catalog) -> Result<Value, Failure> {
    if !catalog.enabled || catalog.hashes.is_empty() {
        return Ok(
            serde_json::json!({"status": "disabled", "match_count": 0, "matches": []}),
        );
    }
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(Failure("limit_exceeded"));
    }
    let mut hits = BTreeSet::new();
    for candidate in candidates(text) {
        let normalized = normalize_identifier(&candidate);
        let length = normalized.chars().count();
        if !(MIN_TOKEN..=MAX_TOKEN).contains(&length) {
            continue;
        }
        let digest = hash_identifier(&catalog.salt, &normalized)?;
        if catalog.hashes.contains(&digest) {
            hits.insert(digest);
        }
    }
    let matches: Vec<String> = hits.into_iter().collect();
    let status = if matches.is_empty() { "clean" } else { "matched" };
    Ok(serde_json::json!({
        "status": status,
        "match_count": matches.len(),
        "matches": matches,
    }))
}

fn read_limited(path: &Path) -> Result<Vec<u8>, Failure> {
    let metadata =
        fs::metadata(path).map_err(|_| Failure("unreadable_document"))?;
    if !metadata.is_file() {
        return Err(Failure("unreadable_document"));
    }
    let raw = fs::read(path).map_err(|_| Failure("unreadable_document"))?;
    if raw.len() as u64 > MAX_FILE_BYTES {
        return Err(Failure("limit_exceeded"));
    }
    Ok(raw)
}

pub fn match_file(
    document: &Path,
    catalog_path: &Path,
) -> Result<Value, Failure> {
    let catalog_raw =
        fs::read(catalog_path).map_err(|_| Failure("invalid_catalog"))?;
    let catalog = load_catalog(&catalog_raw)?;
    if !catalog.enabled || catalog.hashes.is_empty() {
        return Ok(
            serde_json::json!({"status": "disabled", "match_count": 0, "matches": []}),
        );
    }
    let mut raw = read_limited(document)?;
    if raw.starts_with(&[0xef, 0xbb, 0xbf]) {
        raw.drain(..3);
    }
    let text =
        std::str::from_utf8(&raw).map_err(|_| Failure("invalid_document"))?;
    match_text(text, &catalog)
}
