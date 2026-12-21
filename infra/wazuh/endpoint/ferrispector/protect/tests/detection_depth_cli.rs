//! Los comandos de ADR 0017-0019 y 0046 no imprimen identificadores, texto ni rutas.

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
    let rules = dir.path().join("ocr.yar");
    fs::write(
        &rules,
        "rule B89_OCR_FIXTURE { strings: $mark = \"RABBITDLPOCRMARK\" ascii condition: $mark }\n",
    )
    .unwrap();
    let on = tool()
        .env("RABBITDLP_TESSERACT", dir.path().join("missing-tesseract"))
        .args([
            "ocr",
            "--in",
            scan.to_str().unwrap(),
            "--enable",
            "--rules",
            rules.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!on.status.success());
    let on_out = String::from_utf8(on.stdout).unwrap();
    assert!(!on_out.contains("scan.png"), "{on_out}");
    assert_eq!(parse_stdout(&on_out)["code"], "ocr_unavailable");
    assert!(parse_stdout(&on_out).get("text").is_none());
}

#[test]
fn ocr_scans_when_a_local_engine_is_present() {
    let dir = tempfile::tempdir().unwrap();
    let stub = if cfg!(windows) {
        dir.path().join("tesseract.bat")
    } else {
        dir.path().join("tesseract")
    };
    if cfg!(windows) {
        fs::write(&stub, "@echo off\r\necho RABBITDLPOCRMARK\r\n").unwrap();
    } else {
        fs::write(&stub, "#!/bin/sh\nprintf '%s\\n' 'RABBITDLPOCRMARK'\n")
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stub, fs::Permissions::from_mode(0o755))
                .unwrap();
        }
    }
    let scan = dir.path().join("cliente-secreto.png");
    fs::write(&scan, b"\x89PNG\r\n\x1a\n").unwrap();
    let rules = dir.path().join("ocr.yar");
    fs::write(
        &rules,
        "rule B89_OCR_FIXTURE { strings: $mark = \"RABBITDLPOCRMARK\" ascii condition: $mark }\n",
    )
    .unwrap();
    let yr = yr_binary();
    if yr.is_none() {
        eprintln!(
            "skip ocr_scans_when_a_local_engine_is_present: yr is not built"
        );
        return;
    }
    let output = tool()
        .env("RABBITDLP_TESSERACT", &stub)
        .args([
            "ocr",
            "--in",
            scan.to_str().unwrap(),
            "--enable",
            "--rules",
            rules.to_str().unwrap(),
            "--engine",
            yr.unwrap().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}");
    assert!(!stdout.contains("RABBITDLPOCRMARK"), "{stdout}");
    assert!(!stdout.contains("cliente-secreto"), "{stdout}");
    let body = parse_stdout(&stdout);
    assert_eq!(body["status"], "scanned");
    assert_eq!(body["matches"][0], "B89_OCR_FIXTURE");
    assert!(body.get("text").is_none());
}

#[test]
fn live_ocr_runs_only_when_tesseract_exists() {
    let tesseract = std::env::var_os("RABBITDLP_TESSERACT")
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_file())
        .or_else(|| which("tesseract"));
    if tesseract.is_none() {
        eprintln!("skip live_ocr_runs_only_when_tesseract_exists: tesseract is not installed");
        return;
    }
    let yr = yr_binary();
    if yr.is_none() {
        eprintln!(
            "skip live_ocr_runs_only_when_tesseract_exists: yr is not built"
        );
        return;
    }
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/dlp-corpus/ocr-scan.png");
    let rules = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/dlp-corpus/ocr-scan.yar");
    let output = tool()
        .env_remove("RABBITDLP_TESSERACT")
        .args([
            "ocr",
            "--in",
            fixture.to_str().unwrap(),
            "--enable",
            "--rules",
            rules.to_str().unwrap(),
            "--engine",
            yr.unwrap().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}");
    assert!(!stdout.contains("RABBITDLPOCRMARK"), "{stdout}");
    assert!(!stdout.contains("ocr-scan"), "{stdout}");
    let body = parse_stdout(&stdout);
    assert_eq!(body["status"], "scanned");
    assert_eq!(body["matches"][0], "B89_OCR_FIXTURE");
}

fn yr_binary() -> Option<std::path::PathBuf> {
    for key in ["RABBITDLP_YR", "B89_YR", "RABBITDLP_FORK_YR"] {
        if let Ok(value) = std::env::var(key) {
            let path = std::path::PathBuf::from(value);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let built = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/release/yr");
    if built.is_file() {
        return Some(built);
    }
    which("yr")
}

fn which(name: &str) -> Option<std::path::PathBuf> {
    let file =
        if cfg!(windows) { format!("{name}.exe") } else { name.to_string() };
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(&file);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
