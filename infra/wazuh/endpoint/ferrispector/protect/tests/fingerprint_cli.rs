//! El subcomando no imprime rutas ni texto, y los códigos coinciden con los vectores.

use std::{fs, path::PathBuf, process::Command};

use serde_json::Value;

fn tool() -> Command {
    // El nombre conserva el guion: Cargo lo publica así en el entorno del test.
    let path = std::env::var("CARGO_BIN_EXE_rabbitdlp-protect")
        .expect("ruta de rabbitdlp-protect");
    Command::new(path)
}

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../document_fingerprint/vectors")
}

fn run(args: &[&str]) -> std::process::Output {
    tool().args(args).output().unwrap()
}

#[test]
fn fingerprint_prints_the_hash_and_hides_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let source = vectors().join("politica.pdf");
    let path = dir.path().join("NoDebeSalir.pdf");
    fs::copy(source, &path).unwrap();
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(vectors().join("manifest.json")).unwrap(),
    )
    .unwrap();
    let expected = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["file"] == "politica.pdf")
        .unwrap()["fingerprint"]
        .as_str()
        .unwrap();

    let output = run(&["fingerprint", "--in", path.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("NoDebeSalir"), "{stdout}");
    assert!(!stdout.contains("Política"), "{stdout}");
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(parsed["status"], "fingerprinted");
    assert_eq!(parsed["fingerprint"], expected);
}

#[test]
fn fingerprint_errors_use_the_python_codes_and_usage_stays_on_stderr() {
    let invalid = vectors().join("invalid.pdf");
    let output = run(&["fingerprint", "--in", invalid.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let parsed: Value =
        serde_json::from_str(&String::from_utf8(output.stdout).unwrap())
            .unwrap();
    assert_eq!(parsed["status"], "failed");
    assert_eq!(parsed["code"], "invalid_document");

    let output = run(&["fingerprint"]);
    assert!(!output.status.success());
    let parsed: Value =
        serde_json::from_str(&String::from_utf8(output.stdout).unwrap())
            .unwrap();
    assert_eq!(parsed["code"], "USAGE");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("fingerprint --in"));

    let output = run(&[
        "fingerprint",
        "--in",
        invalid.to_str().unwrap(),
        "--out",
        "otro",
    ]);
    assert!(!output.status.success());
    let parsed: Value =
        serde_json::from_str(&String::from_utf8(output.stdout).unwrap())
            .unwrap();
    assert_eq!(parsed["code"], "USAGE");
}
