//! Ceremonia, solape y recuperación dual por la línea de órdenes. Ni stdout ni el registro
//! pueden llevar una identidad age ni una parte de custodio.

use std::{fs, process::Command};

use serde_json::Value;
use sha2::{Digest, Sha256};

fn tool() -> Command {
    let path = std::env::var("CARGO_BIN_EXE_rabbitdlp-protect")
        .expect("ruta de rabbitdlp-protect");
    Command::new(path)
}

fn run(args: &[&str]) -> std::process::Output {
    tool().args(args).output().unwrap()
}

fn json_stdout(output: &std::process::Output) -> Value {
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    assert!(
        !stdout.to_ascii_uppercase().contains("AGE-SECRET-KEY"),
        "{stdout}"
    );
    assert!(!stdout.contains("rabbitdlp-share-v1:"), "{stdout}");
    serde_json::from_str(stdout.trim()).unwrap()
}

fn sha256_file(path: &std::path::Path) -> String {
    let digest = Sha256::digest(fs::read(path).unwrap());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn assert_no_secret(path: &std::path::Path) {
    let text = fs::read_to_string(path).unwrap();
    assert!(
        !text.to_ascii_uppercase().contains("AGE-SECRET-KEY"),
        "{}",
        path.display()
    );
}

#[test]
fn overlap_decrypt_rotation_and_single_custodian_failure() {
    let dir = tempfile::tempdir().unwrap();
    let share_a = dir.path().join("share-a.txt");
    let share_b = dir.path().join("share-b.txt");
    let state = dir.path().join("state.json");
    let audit = dir.path().join("audit.jsonl");

    let created = run(&[
        "ceremony",
        "--share-a",
        share_a.to_str().unwrap(),
        "--share-b",
        share_b.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--audit",
        audit.to_str().unwrap(),
    ]);
    assert!(created.status.success(), "{created:?}");
    let created = json_stdout(&created);
    let recipient = created["recipient"].as_str().unwrap().to_owned();

    let old_plain = dir.path().join("old.txt");
    fs::write(&old_plain, b"antes-rotacion").unwrap();
    let old_hash = sha256_file(&old_plain);
    let protected = run(&[
        "protect",
        "--recipient",
        &recipient,
        "--expect-sha256",
        &old_hash,
        "--in",
        old_plain.to_str().unwrap(),
    ]);
    assert!(protected.status.success(), "{protected:?}");
    json_stdout(&protected);
    let old_sealed = dir.path().join("old.txt.rabbit");

    let denied = run(&[
        "recover",
        "--share-a",
        share_a.to_str().unwrap(),
        "--in",
        old_sealed.to_str().unwrap(),
        "--out",
        dir.path().join("denied.txt").to_str().unwrap(),
        "--audit",
        audit.to_str().unwrap(),
    ]);
    assert!(!denied.status.success());
    let denied_json = json_stdout(&denied);
    assert_eq!(denied_json["code"], "DUAL_CONTROL_REQUIRED");
    assert!(!dir.path().join("denied.txt").exists());

    let new_a = dir.path().join("share-2-a.txt");
    let new_b = dir.path().join("share-2-b.txt");
    let rotated = run(&[
        "rotate",
        "--share-a",
        share_a.to_str().unwrap(),
        "--share-b",
        share_b.to_str().unwrap(),
        "--new-share-a",
        new_a.to_str().unwrap(),
        "--new-share-b",
        new_b.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--audit",
        audit.to_str().unwrap(),
    ]);
    assert!(rotated.status.success(), "{rotated:?}");
    let rotated = json_stdout(&rotated);
    assert_eq!(rotated["phase"], "overlap");
    assert_eq!(rotated["encrypt_recipients"].as_array().unwrap().len(), 2);

    let new_plain = dir.path().join("new.txt");
    fs::write(&new_plain, b"durante-solape").unwrap();
    let new_hash = sha256_file(&new_plain);
    let protected_new = run(&[
        "protect",
        "--state",
        state.to_str().unwrap(),
        "--expect-sha256",
        &new_hash,
        "--in",
        new_plain.to_str().unwrap(),
    ]);
    assert!(protected_new.status.success(), "{protected_new:?}");
    json_stdout(&protected_new);
    let new_sealed = dir.path().join("new.txt.rabbit");

    let opened_old = dir.path().join("old-opened.txt");
    let recovered_old = run(&[
        "recover",
        "--share-a",
        new_a.to_str().unwrap(),
        "--share-b",
        new_b.to_str().unwrap(),
        "--prev-share-a",
        share_a.to_str().unwrap(),
        "--prev-share-b",
        share_b.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--in",
        old_sealed.to_str().unwrap(),
        "--out",
        opened_old.to_str().unwrap(),
        "--audit",
        audit.to_str().unwrap(),
    ]);
    assert!(recovered_old.status.success(), "{recovered_old:?}");
    json_stdout(&recovered_old);
    assert_eq!(fs::read(&opened_old).unwrap(), b"antes-rotacion");

    let opened_new = dir.path().join("new-opened.txt");
    let recovered_new = run(&[
        "recover",
        "--share-a",
        share_a.to_str().unwrap(),
        "--share-b",
        share_b.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--in",
        new_sealed.to_str().unwrap(),
        "--out",
        opened_new.to_str().unwrap(),
        "--audit",
        audit.to_str().unwrap(),
    ]);
    assert!(recovered_new.status.success(), "{recovered_new:?}");
    json_stdout(&recovered_new);
    assert_eq!(fs::read(&opened_new).unwrap(), b"durante-solape");

    let finished = run(&[
        "finish-rotation",
        "--share-a",
        new_a.to_str().unwrap(),
        "--share-b",
        new_b.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--audit",
        audit.to_str().unwrap(),
    ]);
    assert!(finished.status.success(), "{finished:?}");
    json_stdout(&finished);

    assert_no_secret(&state);
    assert_no_secret(&audit);
    let audit_text = fs::read_to_string(&audit).unwrap();
    assert!(audit_text.contains("\"recovery_status\":\"denied\""));
    assert!(audit_text.contains("\"recovery_status\":\"opened\""));
    assert!(audit_text.contains("\"rotation_status\":\"overlap\""));
    assert!(!audit_text.contains("rabbitdlp-share-v1:"));
}
