//! Los comandos de ADR 0017-0019 no imprimen identificadores, texto ni rutas.

use std::{fs, process::Command};

use serde_json::Value;

fn tool() -> Command {
    let path = std::env::var("CARGO_BIN_EXE_rabbitdlp-protect")
        .expect("ruta de rabbitdlp-protect");
    Command::new(path)
}

fn run(args: &[&str]) -> std::process::Output {
    tool().args(args).output().unwrap()
}

fn parse(output: &std::process::Output) -> Value {
    serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim())
        .unwrap()
}

#[test]
fn edm_match_hides_the_identifier_and_stays_off_when_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let document = dir.path().join("cliente-secreto.txt");
    let catalog = dir.path().join("catalogo.json");
    fs::write(&document, "fila CUST-9f3a\n").unwrap();
    let disabled = serde_json::json!({
        "scheme": "edm-v1",
        "enabled": false,
        "salt": "11".repeat(32),
        "hashes": ["edm-v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
    });
    fs::write(&catalog, disabled.to_string()).unwrap();
    let output = run(&[
        "edm-match",
        "--in",
        document.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("CUST-9f3a"), "{stdout}");
    assert!(!stdout.contains("cliente-secreto"), "{stdout}");
    assert_eq!(parse_stdout(&stdout)["status"], "disabled");

    let enabled = serde_json::json!({
        "scheme": "edm-v1",
        "enabled": true,
        "salt": "11".repeat(32),
        "hashes": ["edm-v1:97ef577c06116f1258a4ea013f4481884979a69bc78ce4b8154c08c71d7b4145"],
    });
    fs::write(&catalog, enabled.to_string()).unwrap();
    let matched = run(&[
        "edm-match",
        "--in",
        document.to_str().unwrap(),
        "--catalog",
        catalog.to_str().unwrap(),
    ]);
    assert!(
        matched.status.success(),
        "{}",
        String::from_utf8_lossy(&matched.stdout)
    );
    let matched_out = String::from_utf8(matched.stdout).unwrap();
    assert!(!matched_out.contains("CUST-9f3a"), "{matched_out}");
    assert!(!matched_out.contains("cliente-secreto"), "{matched_out}");
    let body = parse_stdout(&matched_out);
    assert_eq!(body["status"], "matched");
    assert_eq!(body["matches"][0], "edm-v1:97ef577c06116f1258a4ea013f4481884979a69bc78ce4b8154c08c71d7b4145");
}

fn parse_stdout(stdout: &str) -> Value {
    serde_json::from_str(stdout.trim()).unwrap()
}

#[test]
fn shingle_compare_needs_enable_and_ocr_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let document = dir.path().join("nota.txt");
    let signature = dir.path().join("firma.json");
    let text = (0..60)
        .map(|index| format!("termino{index:03}"))
        .collect::<Vec<_>>()
        .join(" ");
    fs::write(&document, &text).unwrap();

    let built = run(&["shingle", "--in", document.to_str().unwrap()]);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stdout)
    );
    let stdout = String::from_utf8(built.stdout.clone()).unwrap();
    assert!(!stdout.contains("termino000"), "{stdout}");
    fs::write(&signature, &built.stdout).unwrap();

    let denied = run(&[
        "shingle-compare",
        "--in",
        document.to_str().unwrap(),
        "--catalog",
        signature.to_str().unwrap(),
    ]);
    assert!(!denied.status.success());
    assert_eq!(parse(&denied)["code"], "feature_disabled");

    let compared = run(&[
        "shingle-compare",
        "--in",
        document.to_str().unwrap(),
        "--catalog",
        signature.to_str().unwrap(),
        "--enable",
    ]);
    assert!(
        compared.status.success(),
        "{}",
        String::from_utf8_lossy(&compared.stdout)
    );
    let body = parse(&compared);
    assert_eq!(body["status"], "compared");
    assert_eq!(body["similar"], true);
    assert_eq!(body["score_bp"], 10000);
    let rendered = String::from_utf8(compared.stdout).unwrap();
    assert!(!rendered.contains("termino000"), "{rendered}");

    let scan = dir.path().join("scan.png");
    fs::write(&scan, b"\x89PNG\r\n\x1a\n").unwrap();
    let off = run(&["ocr", "--in", scan.to_str().unwrap()]);
    assert!(!off.status.success());
    assert_eq!(parse(&off)["code"], "ocr_disabled");
    let on = run(&["ocr", "--in", scan.to_str().unwrap(), "--enable"]);
    assert!(!on.status.success());
    let on_out = String::from_utf8(on.stdout).unwrap();
    assert!(!on_out.contains("scan.png"), "{on_out}");
    assert_eq!(parse_stdout(&on_out)["code"], "ocr_unavailable");
    assert!(parse_stdout(&on_out).get("text").is_none());
}
