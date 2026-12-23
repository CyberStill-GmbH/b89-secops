//! Custodia de la identidad age del inquilino: dos partes, rotación con solape y recuperación auditada.
//!
//! Ninguna parte es una identidad age. Hace falta reconstruirla en memoria con las dos. El estado
//! de rotación y el registro de auditoría solo llevan destinatarios públicos, generaciones y hashes.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    str::FromStr,
};

use age::{secrecy::ExposeSecret, x25519};
use bech32::{FromBase32, ToBase32, Variant};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::{
    protect::{create_private, open_with, parse_recipient},
    Failure,
};

const STATE_SCHEMA: &str = "b89.rabbitdlp.key-state/1";
const SHARE_PREFIX: &str = "rabbitdlp-share-v1:";
const SECRET_HRP: &str = "age-secret-key-";

pub struct Ceremony {
    pub recipient: String,
    pub generation: u32,
}

pub struct Recovered {
    pub generation: u32,
    pub file_sha256: String,
}

struct Share {
    generation: u32,
    recipient: String,
    custodian: String,
    bytes: [u8; 32],
}

impl Drop for Share {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

struct State {
    phase: String,
    current_generation: u32,
    previous_generation: Option<u32>,
    current_recipient: String,
    previous_recipient: Option<String>,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Result<[u8; 32], Failure> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Failure("SHARE_INVALID"));
    }
    let mut out = [0u8; 32];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| Failure("SHARE_INVALID"))?;
        out[index] = u8::from_str_radix(pair, 16)
            .map_err(|_| Failure("SHARE_INVALID"))?;
    }
    Ok(out)
}

fn identity_secret(identity: &x25519::Identity) -> Result<[u8; 32], Failure> {
    let encoded = identity.to_string();
    let (hrp, data, _) = bech32::decode(encoded.expose_secret())
        .map_err(|_| Failure("IDENTITY_INVALID"))?;
    if !hrp.eq_ignore_ascii_case(SECRET_HRP) {
        return Err(Failure("IDENTITY_INVALID"));
    }
    let mut bytes = Vec::<u8>::from_base32(&data)
        .map_err(|_| Failure("IDENTITY_INVALID"))?;
    let secret: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Failure("IDENTITY_INVALID"))?;
    bytes.zeroize();
    Ok(secret)
}

fn identity_from_secret(
    secret: &[u8; 32],
) -> Result<x25519::Identity, Failure> {
    let encoded =
        bech32::encode(SECRET_HRP, secret.to_base32(), Variant::Bech32)
            .map_err(|_| Failure("IDENTITY_INVALID"))?;
    x25519::Identity::from_str(&encoded.to_uppercase())
        .map_err(|_| Failure("IDENTITY_INVALID"))
}

fn xor_split(secret: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), Failure> {
    let mask_identity = x25519::Identity::generate();
    let share_a = identity_secret(&mask_identity)?;
    let mut share_b = [0u8; 32];
    for index in 0..32 {
        share_b[index] = secret[index] ^ share_a[index];
    }
    Ok((share_a, share_b))
}

fn xor_join(share_a: &[u8; 32], share_b: &[u8; 32]) -> [u8; 32] {
    let mut secret = [0u8; 32];
    for index in 0..32 {
        secret[index] = share_a[index] ^ share_b[index];
    }
    secret
}

fn write_share(path: &Path, share: &Share) -> Result<(), Failure> {
    let mut file = create_private(path)?;
    writeln!(
        file,
        "# Parte de custodio RabbitDLP. No es una identidad age. Hace falta la otra parte.\n# generation: {}\n# recipient: {}\n# custodian: {}\n{SHARE_PREFIX}{}",
        share.generation,
        share.recipient,
        share.custodian,
        hex_encode(&share.bytes)
    )
    .and_then(|()| file.sync_all())
    .map_err(|_| Failure("OUTPUT_WRITE_FAILED"))
}

fn header_value<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let prefix = format!("# {name}: ");
    text.lines().map(str::trim).find_map(|line| line.strip_prefix(&prefix))
}

fn read_share(path: &Path) -> Result<Share, Failure> {
    let text =
        fs::read_to_string(path).map_err(|_| Failure("SHARE_INVALID"))?;
    if text.contains("AGE-SECRET-KEY") {
        return Err(Failure("SHARE_INVALID"));
    }
    let generation = header_value(&text, "generation")
        .and_then(|value| value.parse().ok())
        .ok_or(Failure("SHARE_INVALID"))?;
    let recipient = header_value(&text, "recipient")
        .ok_or(Failure("SHARE_INVALID"))?
        .to_owned();
    parse_recipient(&recipient).map_err(|_| Failure("SHARE_INVALID"))?;
    let custodian = header_value(&text, "custodian")
        .ok_or(Failure("SHARE_INVALID"))?
        .to_owned();
    if custodian != "A" && custodian != "B" {
        return Err(Failure("SHARE_INVALID"));
    }
    let payload = text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(SHARE_PREFIX))
        .and_then(|line| line.strip_prefix(SHARE_PREFIX))
        .ok_or(Failure("SHARE_INVALID"))?;
    Ok(Share { generation, recipient, custodian, bytes: hex_decode(payload)? })
}

fn reconstruct(
    share_a: &Path,
    share_b: &Path,
) -> Result<(x25519::Identity, u32, String), Failure> {
    if share_a == share_b {
        return Err(Failure("DUAL_CONTROL_REQUIRED"));
    }
    let first = read_share(share_a)?;
    let second = read_share(share_b)?;
    if first.generation != second.generation
        || first.recipient != second.recipient
    {
        return Err(Failure("SHARE_MISMATCH"));
    }
    if first.custodian == second.custodian {
        return Err(Failure("DUAL_CONTROL_REQUIRED"));
    }
    let mut secret = xor_join(&first.bytes, &second.bytes);
    let identity = identity_from_secret(&secret)?;
    secret.zeroize();
    if identity.to_public().to_string() != first.recipient {
        return Err(Failure("SHARE_MISMATCH"));
    }
    Ok((identity, first.generation, first.recipient.clone()))
}

fn write_state(path: &Path, state: &State) -> Result<(), Failure> {
    let mut encrypt = vec![state.current_recipient.clone()];
    if state.phase == "overlap" {
        if let Some(previous) = &state.previous_recipient {
            encrypt.insert(0, previous.clone());
        }
    }
    let body = json!({
        "schema": STATE_SCHEMA,
        "phase": state.phase,
        "current_generation": state.current_generation,
        "previous_generation": state.previous_generation,
        "current_recipient": state.current_recipient,
        "previous_recipient": state.previous_recipient,
        "encrypt_recipients": encrypt,
    });
    let text = serde_json::to_string_pretty(&body)
        .map_err(|_| Failure("OUTPUT_WRITE_FAILED"))?;
    if text.contains("AGE-SECRET-KEY") || text.contains(SHARE_PREFIX) {
        return Err(Failure("OUTPUT_WRITE_FAILED"));
    }
    fs::write(path, text + "\n").map_err(|_| Failure("OUTPUT_WRITE_FAILED"))
}

pub fn load_state(path: &Path) -> Result<Value, Failure> {
    let text =
        fs::read_to_string(path).map_err(|_| Failure("STATE_INVALID"))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|_| Failure("STATE_INVALID"))?;
    if value.get("schema").and_then(Value::as_str) != Some(STATE_SCHEMA) {
        return Err(Failure("STATE_INVALID"));
    }
    Ok(value)
}

fn parse_state(path: &Path) -> Result<State, Failure> {
    let value = load_state(path)?;
    let phase = value
        .get("phase")
        .and_then(Value::as_str)
        .ok_or(Failure("STATE_INVALID"))?
        .to_owned();
    if phase != "active" && phase != "overlap" {
        return Err(Failure("STATE_INVALID"));
    }
    let current_generation = value
        .get("current_generation")
        .and_then(Value::as_u64)
        .ok_or(Failure("STATE_INVALID"))? as u32;
    let previous_generation = value
        .get("previous_generation")
        .and_then(Value::as_u64)
        .map(|n| n as u32);
    let current_recipient = value
        .get("current_recipient")
        .and_then(Value::as_str)
        .ok_or(Failure("STATE_INVALID"))?
        .to_owned();
    parse_recipient(&current_recipient)
        .map_err(|_| Failure("STATE_INVALID"))?;
    let previous_recipient = value
        .get("previous_recipient")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(previous) = &previous_recipient {
        parse_recipient(previous).map_err(|_| Failure("STATE_INVALID"))?;
    }
    Ok(State {
        phase,
        current_generation,
        previous_generation,
        current_recipient,
        previous_recipient,
    })
}

pub fn encrypt_recipients(path: &Path) -> Result<Vec<String>, Failure> {
    let value = load_state(path)?;
    let list = value
        .get("encrypt_recipients")
        .and_then(Value::as_array)
        .ok_or(Failure("STATE_INVALID"))?;
    let mut recipients = Vec::new();
    for item in list {
        let recipient = item.as_str().ok_or(Failure("STATE_INVALID"))?;
        parse_recipient(recipient)?;
        recipients.push(recipient.to_owned());
    }
    if recipients.is_empty() {
        return Err(Failure("STATE_INVALID"));
    }
    Ok(recipients)
}

fn split_identity(
    generation: u32,
    share_a: &Path,
    share_b: &Path,
) -> Result<(String, Ceremony), Failure> {
    let identity = x25519::Identity::generate();
    let recipient = identity.to_public().to_string();
    let mut secret = identity_secret(&identity)?;
    let (bytes_a, bytes_b) = xor_split(&secret)?;
    secret.zeroize();
    write_share(
        share_a,
        &Share {
            generation,
            recipient: recipient.clone(),
            custodian: "A".into(),
            bytes: bytes_a,
        },
    )?;
    write_share(
        share_b,
        &Share {
            generation,
            recipient: recipient.clone(),
            custodian: "B".into(),
            bytes: bytes_b,
        },
    )?;
    Ok((recipient.clone(), Ceremony { recipient, generation }))
}

/// Genera la identidad en memoria, escribe dos partes y el estado público. No deja la clave completa.
pub fn ceremony(
    share_a: &Path,
    share_b: &Path,
    state_path: &Path,
) -> Result<Ceremony, Failure> {
    if share_a == share_b {
        return Err(Failure("DUAL_CONTROL_REQUIRED"));
    }
    let (recipient, done) = split_identity(1, share_a, share_b)?;
    write_state(
        state_path,
        &State {
            phase: "active".into(),
            current_generation: 1,
            previous_generation: None,
            current_recipient: recipient,
            previous_recipient: None,
        },
    )?;
    Ok(done)
}

/// Exige las dos partes vigentes, crea la generación siguiente y deja el cifrado en solape.
pub fn rotate(
    share_a: &Path,
    share_b: &Path,
    new_share_a: &Path,
    new_share_b: &Path,
    state_path: &Path,
) -> Result<Ceremony, Failure> {
    let state = parse_state(state_path)?;
    if state.phase != "active" {
        return Err(Failure("ROTATION_IN_PROGRESS"));
    }
    let (_identity, generation, recipient) = reconstruct(share_a, share_b)?;
    if generation != state.current_generation
        || recipient != state.current_recipient
    {
        return Err(Failure("SHARE_MISMATCH"));
    }
    let next = generation + 1;
    let (new_recipient, done) =
        split_identity(next, new_share_a, new_share_b)?;
    write_state(
        state_path,
        &State {
            phase: "overlap".into(),
            current_generation: next,
            previous_generation: Some(generation),
            current_recipient: new_recipient,
            previous_recipient: Some(recipient),
        },
    )?;
    Ok(done)
}

/// Cierra el solape: los archivos nuevos van solo al destinatario actual. Las partes anteriores
/// siguen haciendo falta para abrir los `.rabbit` cifrados antes de la rotación.
pub fn finish_rotation(
    share_a: &Path,
    share_b: &Path,
    state_path: &Path,
) -> Result<Ceremony, Failure> {
    let state = parse_state(state_path)?;
    if state.phase != "overlap" {
        return Err(Failure("ROTATION_NOT_ACTIVE"));
    }
    let (_identity, generation, recipient) = reconstruct(share_a, share_b)?;
    if generation != state.current_generation
        || recipient != state.current_recipient
    {
        return Err(Failure("SHARE_MISMATCH"));
    }
    write_state(
        state_path,
        &State {
            phase: "active".into(),
            current_generation: generation,
            previous_generation: state.previous_generation,
            current_recipient: recipient.clone(),
            previous_recipient: state.previous_recipient,
        },
    )?;
    Ok(Ceremony { recipient, generation })
}

fn file_sha256(path: &Path) -> Result<String, Failure> {
    let bytes = fs::read(path).map_err(|_| Failure("SOURCE_OPEN_FAILED"))?;
    Ok(hex_encode(&Sha256::digest(bytes)))
}

fn contains_secret(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("AGE-SECRET-KEY") || text.contains(SHARE_PREFIX)
}

pub fn append_audit(path: &Path, event: &Value) -> Result<(), Failure> {
    let line = event.to_string();
    if contains_secret(&line) {
        return Err(Failure("AUDIT_REJECTED"));
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| Failure("OUTPUT_WRITE_FAILED"))?;
    writeln!(file, "{line}").map_err(|_| Failure("OUTPUT_WRITE_FAILED"))
}

pub fn recovery_event(
    status: &str,
    reason: Option<&str>,
    generation: Option<u32>,
    file_sha256: Option<&str>,
    custodians: u8,
) -> Value {
    let mut event = json!({
        "integration": "b89_ferrispector",
        "event_type": "key_recovery",
        "recovery_status": status,
        "custodians": custodians,
    });
    if let Some(reason) = reason {
        event["reason"] = json!(reason);
    }
    if let Some(generation) = generation {
        event["generation"] = json!(generation);
    }
    if let Some(hash) = file_sha256 {
        event["file_sha256"] = json!(hash);
    }
    event
}

pub fn rotation_event(
    status: &str,
    generation: u32,
    recipients: &[String],
) -> Value {
    json!({
        "integration": "b89_ferrispector",
        "event_type": "key_rotation",
        "rotation_status": status,
        "generation": generation,
        "recipient_count": recipients.len(),
    })
}

/// Recupera un `.rabbit` solo con las dos partes. En solape prueba la generación actual y la anterior.
pub fn recover(
    input: &Path,
    output: &Path,
    share_a: Option<&Path>,
    share_b: Option<&Path>,
    prev_share_a: Option<&Path>,
    prev_share_b: Option<&Path>,
    state_path: Option<&Path>,
) -> Result<Recovered, Failure> {
    let (Some(share_a), Some(share_b)) = (share_a, share_b) else {
        return Err(Failure("DUAL_CONTROL_REQUIRED"));
    };
    if prev_share_a.is_some() != prev_share_b.is_some() {
        return Err(Failure("DUAL_CONTROL_REQUIRED"));
    }
    let (current, generation, recipient) = reconstruct(share_a, share_b)?;
    if let Some(state_path) = state_path {
        let state = parse_state(state_path)?;
        if recipient != state.current_recipient
            && Some(recipient.as_str()) != state.previous_recipient.as_deref()
        {
            return Err(Failure("SHARE_MISMATCH"));
        }
    }
    let hash = file_sha256(input)?;
    // Primero la generación presentada; si el archivo es anterior al solape, la previa.
    match open_with(input, &[current], output) {
        Ok(()) => return Ok(Recovered { generation, file_sha256: hash }),
        Err(failure) if prev_share_a.is_none() => return Err(failure),
        Err(_) => {}
    }
    let (previous, prev_generation, _) =
        reconstruct(prev_share_a.unwrap(), prev_share_b.unwrap())?;
    open_with(input, &[previous], output)?;
    Ok(Recovered { generation: prev_generation, file_sha256: hash })
}

pub fn recipients_json(state_path: &Path) -> Result<Value, Failure> {
    let recipients = encrypt_recipients(state_path)?;
    let state = parse_state(state_path)?;
    Ok(json!({
        "status": "ok",
        "phase": state.phase,
        "generation": state.current_generation,
        "encrypt_recipients": recipients,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protect::{keygen, protect_to};
    use std::path::PathBuf;

    fn share_paths(dir: &Path, generation: u32) -> (PathBuf, PathBuf) {
        (
            dir.join(format!("share-{generation}-A.txt")),
            dir.join(format!("share-{generation}-B.txt")),
        )
    }

    fn sha(data: &[u8]) -> String {
        hex_encode(&Sha256::digest(data))
    }

    fn scan_tree_for_secrets(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan_tree_for_secrets(&path);
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy();
            if name.starts_with("share-") {
                let text = fs::read_to_string(&path).unwrap();
                assert!(
                    !text.contains("AGE-SECRET-KEY"),
                    "{}",
                    path.display()
                );
                continue;
            }
            if name.ends_with(".rabbit")
                || name == "plain.txt"
                || name == "opened.txt"
            {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap_or_default();
            assert!(
                !contains_secret(&text),
                "secret material in {}",
                path.display()
            );
        }
    }

    #[test]
    fn single_share_cannot_decrypt() {
        let dir = tempfile::tempdir().unwrap();
        let (share_a, share_b) = share_paths(dir.path(), 1);
        let state = dir.path().join("state.json");
        let ceremony = ceremony(&share_a, &share_b, &state).unwrap();
        let plain = dir.path().join("plain.txt");
        fs::write(&plain, b"secreto").unwrap();
        protect_to(&plain, &[ceremony.recipient], &sha(b"secreto"), false)
            .unwrap();
        let sealed = dir.path().join("plain.txt.rabbit");
        let out = dir.path().join("opened.txt");
        assert_eq!(
            recover(
                &sealed,
                &out,
                Some(&share_a),
                None,
                None,
                None,
                Some(&state)
            )
            .err(),
            Some(Failure("DUAL_CONTROL_REQUIRED"))
        );
        assert_eq!(
            recover(
                &sealed,
                &out,
                None,
                Some(&share_b),
                None,
                None,
                Some(&state)
            )
            .err(),
            Some(Failure("DUAL_CONTROL_REQUIRED"))
        );
        assert!(!out.exists());
        recover(
            &sealed,
            &out,
            Some(&share_a),
            Some(&share_b),
            None,
            None,
            Some(&state),
        )
        .unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"secreto");
        scan_tree_for_secrets(dir.path());
    }

    #[test]
    fn rotation_overlap_keeps_old_files_readable() {
        let dir = tempfile::tempdir().unwrap();
        let (old_a, old_b) = share_paths(dir.path(), 1);
        let state = dir.path().join("state.json");
        ceremony(&old_a, &old_b, &state).unwrap();
        let old_plain = dir.path().join("old.txt");
        fs::write(&old_plain, b"antes").unwrap();
        let first = encrypt_recipients(&state).unwrap();
        protect_to(&old_plain, &first, &sha(b"antes"), false).unwrap();
        let old_sealed = dir.path().join("old.txt.rabbit");

        let (new_a, new_b) = share_paths(dir.path(), 2);
        rotate(&old_a, &old_b, &new_a, &new_b, &state).unwrap();
        let overlap = encrypt_recipients(&state).unwrap();
        assert_eq!(overlap.len(), 2);

        let new_plain = dir.path().join("new.txt");
        fs::write(&new_plain, b"despues").unwrap();
        protect_to(&new_plain, &overlap, &sha(b"despues"), false).unwrap();
        let new_sealed = dir.path().join("new.txt.rabbit");

        let opened_old = dir.path().join("old-opened.txt");
        recover(
            &old_sealed,
            &opened_old,
            Some(&new_a),
            Some(&new_b),
            Some(&old_a),
            Some(&old_b),
            Some(&state),
        )
        .unwrap();
        assert_eq!(fs::read(&opened_old).unwrap(), b"antes");

        let opened_new_current = dir.path().join("new-current.txt");
        recover(
            &new_sealed,
            &opened_new_current,
            Some(&new_a),
            Some(&new_b),
            None,
            None,
            Some(&state),
        )
        .unwrap();
        let opened_new_previous = dir.path().join("new-previous.txt");
        recover(
            &new_sealed,
            &opened_new_previous,
            Some(&old_a),
            Some(&old_b),
            None,
            None,
            Some(&state),
        )
        .unwrap();
        assert_eq!(fs::read(&opened_new_current).unwrap(), b"despues");
        assert_eq!(fs::read(&opened_new_previous).unwrap(), b"despues");

        finish_rotation(&new_a, &new_b, &state).unwrap();
        let after = encrypt_recipients(&state).unwrap();
        assert_eq!(after.len(), 1);
        let still_old = dir.path().join("old-after.txt");
        recover(
            &old_sealed,
            &still_old,
            Some(&old_a),
            Some(&old_b),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(fs::read(&still_old).unwrap(), b"antes");
        scan_tree_for_secrets(dir.path());
    }

    #[test]
    fn share_is_not_an_age_identity() {
        let dir = tempfile::tempdir().unwrap();
        let (share_a, share_b) = share_paths(dir.path(), 1);
        let state = dir.path().join("state.json");
        ceremony(&share_a, &share_b, &state).unwrap();
        let identity = dir.path().join("full.txt");
        keygen(&identity).unwrap();
        assert_eq!(
            crate::protect::load_identity(&share_a).err(),
            Some(Failure("IDENTITY_INVALID"))
        );
    }
}
