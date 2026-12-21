//! OCR opcional con un binario local de Tesseract. Apagado salvo `--enable`.
//!
//! Si el motor no está, se rechaza con `ocr_unavailable` y no se finge un
//! escaneo. El texto reconocido se pasa a `yr` y no sale en el JSON. Ver ADR 0046.

use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Value};

use crate::Failure;

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TEXT_CHARS: usize = 512_000;
const MAX_PDF_PAGES: u32 = 5;
const OCR_TIMEOUT: Duration = Duration::from_secs(30);
const SCAN_TIMEOUT: Duration = Duration::from_secs(30);

pub fn recognize(
    input: &Path,
    enabled: bool,
    rules: Option<&Path>,
    engine: Option<&Path>,
) -> Result<Value, Failure> {
    if !enabled {
        return Err(Failure("ocr_disabled"));
    }
    let rules = rules.ok_or(Failure("USAGE"))?;
    if !input.is_file() {
        return Err(Failure("unreadable_document"));
    }
    let metadata =
        fs::metadata(input).map_err(|_| Failure("unreadable_document"))?;
    if metadata.len() > MAX_FILE_BYTES {
        return Err(Failure("limit_exceeded"));
    }
    if !rules.is_file() {
        return Err(Failure("invalid_rules"));
    }

    // Sin Tesseract no hay lectura. Un binario ausente no puede parecer un archivo limpio.
    let tesseract = locate_tesseract().ok_or(Failure("ocr_unavailable"))?;
    let text = extract_text(input, &tesseract)?;
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(Failure("limit_exceeded"));
    }

    let yr = locate_engine(engine).ok_or(Failure("scan_unavailable"))?;
    scan_text(&yr, rules, &text)
}

fn extract_text(input: &Path, tesseract: &Path) -> Result<String, Failure> {
    if is_pdf(input)? {
        extract_pdf(input, tesseract)
    } else {
        ocr_image(tesseract, input)
    }
}

fn is_pdf(input: &Path) -> Result<bool, Failure> {
    let mut magic = [0u8; 5];
    let mut file =
        fs::File::open(input).map_err(|_| Failure("unreadable_document"))?;
    let read =
        file.read(&mut magic).map_err(|_| Failure("unreadable_document"))?;
    Ok(read >= 5 && magic == *b"%PDF-")
}

fn extract_pdf(input: &Path, tesseract: &Path) -> Result<String, Failure> {
    // Tesseract no rasteriza PDF. Sin pdftoppm el PDF escaneado queda sin leer.
    let pdftoppm =
        locate_named("pdftoppm", None).ok_or(Failure("ocr_unavailable"))?;
    let work = WorkDir::create()?;
    let prefix = work.path.join("page");
    let status = run_status(
        Command::new(&pdftoppm)
            .arg("-png")
            .arg("-r")
            .arg("200")
            .arg("-f")
            .arg("1")
            .arg("-l")
            .arg(MAX_PDF_PAGES.to_string())
            .arg(input)
            .arg(&prefix),
        OCR_TIMEOUT,
        Failure("ocr_failed"),
    )?;
    if !status {
        return Err(Failure("ocr_failed"));
    }
    let mut pages: Vec<PathBuf> = fs::read_dir(&work.path)
        .map_err(|_| Failure("ocr_failed"))?
        .filter_map(|entry| entry.ok().map(|item| item.path()))
        .filter(|path| {
            path.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
        })
        .collect();
    pages.sort();
    if pages.is_empty() {
        return Err(Failure("ocr_failed"));
    }
    let mut text = String::new();
    for page in pages {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&ocr_image(tesseract, &page)?);
    }
    Ok(text)
}

fn ocr_image(tesseract: &Path, image: &Path) -> Result<String, Failure> {
    let output = run_stdout(
        Command::new(tesseract)
            .arg(image)
            .arg("stdout")
            .arg("-l")
            .arg("eng")
            .arg("--psm")
            .arg("6"),
        OCR_TIMEOUT,
        Failure("ocr_failed"),
        Failure("ocr_unavailable"),
    )?;
    String::from_utf8(output).map_err(|_| Failure("ocr_failed"))
}

fn scan_text(yr: &Path, rules: &Path, text: &str) -> Result<Value, Failure> {
    let work = WorkDir::create()?;
    let extracted = work.path.join("ocr.txt");
    fs::write(&extracted, text.as_bytes())
        .map_err(|_| Failure("scan_failed"))?;
    let output = run_stdout(
        Command::new(yr)
            .arg("scan")
            .arg("--output-format=ndjson")
            .arg(rules)
            .arg(&extracted),
        SCAN_TIMEOUT,
        Failure("scan_failed"),
        Failure("scan_unavailable"),
    )?;
    let stdout =
        String::from_utf8(output).map_err(|_| Failure("scan_failed"))?;
    let mut matches = Vec::new();
    for line in stdout.lines().filter(|line| !line.trim().is_empty()) {
        let value: Value =
            serde_json::from_str(line).map_err(|_| Failure("scan_failed"))?;
        if let Some(rules) = value.get("rules").and_then(Value::as_array) {
            for rule in rules {
                if let Some(identifier) =
                    rule.get("identifier").and_then(Value::as_str)
                {
                    if !matches.iter().any(|item| item == identifier) {
                        matches.push(identifier.to_string());
                    }
                }
            }
        }
    }
    matches.sort();
    let status = if matches.is_empty() { "clean" } else { "scanned" };
    Ok(json!({
        "status": status,
        "match_count": matches.len(),
        "matches": matches,
    }))
}

fn locate_tesseract() -> Option<PathBuf> {
    match env::var_os("RABBITDLP_TESSERACT") {
        Some(value) => {
            let path = PathBuf::from(value);
            is_executable(&path).then_some(path)
        }
        None => locate_named("tesseract", None),
    }
}

fn locate_engine(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return is_executable(path).then_some(path.to_path_buf());
    }
    for key in ["RABBITDLP_YR", "B89_YR", "RABBITDLP_FORK_YR"] {
        if let Some(value) = env::var_os(key) {
            let path = PathBuf::from(value);
            if is_executable(&path) {
                return Some(path);
            }
            return None;
        }
    }
    if let Ok(current) = env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name("yr"));
            if is_executable(&sibling) {
                return Some(sibling);
            }
        }
    }
    locate_named("yr", None)
}

fn locate_named(name: &str, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return is_executable(path).then_some(path.to_path_buf());
    }
    let file = exe_name(name);
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join(&file);
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn exe_name(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .map(|meta| meta.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn run_stdout(
    command: &mut Command,
    timeout: Duration,
    failed: Failure,
    missing: Failure,
) -> Result<Vec<u8>, Failure> {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| missing)?;
    let mut stdout = child.stdout.take().ok_or(failed)?;
    let reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout.read_to_end(&mut buffer);
        buffer
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(failed);
            }
            Ok(None) => thread::sleep(Duration::from_millis(40)),
            Err(_) => {
                let _ = child.kill();
                let _ = reader.join();
                return Err(failed);
            }
        }
    };
    let buffer = reader.join().map_err(|_| failed)?;
    if status.success() {
        Ok(buffer)
    } else {
        Err(failed)
    }
}

fn run_status(
    command: &mut Command,
    timeout: Duration,
    failed: Failure,
) -> Result<bool, Failure> {
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| Failure("ocr_unavailable"))?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.success()),
            Ok(None) if started.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed);
            }
            Ok(None) => thread::sleep(Duration::from_millis(40)),
            Err(_) => {
                let _ = child.kill();
                return Err(failed);
            }
        }
    }
}

struct WorkDir {
    path: PathBuf,
}

impl WorkDir {
    fn create() -> Result<Self, Failure> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        let path = env::temp_dir()
            .join(format!("rabbitdlp-ocr-{}-{stamp}", std::process::id()));
        fs::create_dir(&path).map_err(|_| Failure("ocr_failed"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { path })
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
