//! rabbitdlp-protect: cifra un archivo sensible para que sea ilegible fuera de la empresa.
//!
//! Lo invoca el agente RabbitDLP cuando detecta datos sensibles en un punto de salida. El equipo
//! solo conoce la clave pública: ni el usuario ni el agente pueden descifrar. La clave privada la
//! custodia la empresa. El formato es age v1 (X25519 + ChaCha20-Poly1305), así que un archivo
//! también se recupera con la herramienta estándar `age` aunque este programa no esté disponible.
//!
//! La salida es una línea JSON con códigos y hashes; nunca rutas, nombres ni contenido.

mod extract;
mod protect;

use std::{env, ffi::OsString, path::PathBuf, process::ExitCode};

use serde_json::{json, Value};

/// Código estable para el SIEM. No lleva detalles: un mensaje del sistema puede contener la ruta.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Failure(pub &'static str);

const USAGE: &str = "\
rabbitdlp-protect keygen --out CLAVE_PRIVADA
rabbitdlp-protect check --recipient age1...
rabbitdlp-protect protect --recipient age1... --expect-sha256 HASH [--wipe] --in ARCHIVO
rabbitdlp-protect open --identity CLAVE_PRIVADA --in ARCHIVO.rabbit --out DESTINO
rabbitdlp-protect extract-text --in ARCHIVO --out TEXTO";

#[derive(Default)]
struct Args {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    identity: Option<PathBuf>,
    recipient: Option<String>,
    expected: Option<String>,
    wipe: bool,
}

fn parse(mut raw: impl Iterator<Item = OsString>) -> Result<Args, Failure> {
    let mut args = Args::default();
    while let Some(flag) = raw.next() {
        if flag == "--wipe" {
            args.wipe = true;
            continue;
        }
        let value = raw.next().ok_or(Failure("USAGE"))?;
        let text = |value: OsString| value.into_string().map_err(|_| Failure("USAGE"));
        match flag.to_str() {
            Some("--in") => args.input = Some(value.into()),
            Some("--out") => args.output = Some(value.into()),
            Some("--identity") => args.identity = Some(value.into()),
            Some("--recipient") => args.recipient = Some(text(value)?),
            Some("--expect-sha256") => args.expected = Some(text(value)?),
            _ => return Err(Failure("USAGE")),
        }
    }
    Ok(args)
}

fn need<T>(value: Option<T>) -> Result<T, Failure> {
    value.ok_or(Failure("USAGE"))
}

fn run() -> Result<Value, Failure> {
    let mut raw = env::args_os().skip(1);
    let command = need(raw.next())?;
    let args = parse(raw)?;
    match command.to_str() {
        Some("keygen") => {
            let recipient = protect::keygen(&need(args.output)?)?;
            Ok(json!({ "status": "created", "recipient": recipient }))
        }
        Some("check") => {
            protect::parse_recipient(&need(args.recipient)?)?;
            Ok(json!({ "status": "ok" }))
        }
        Some("protect") => {
            let done = protect::protect(
                &need(args.input)?,
                &need(args.recipient)?,
                &need(args.expected)?,
                args.wipe,
            )?;
            Ok(json!({ "status": "encrypted", "code": done.code, "protected_sha256": done.sha256 }))
        }
        Some("open") => {
            protect::open(
                &need(args.input)?,
                &need(args.identity)?,
                &need(args.output)?,
            )?;
            Ok(json!({ "status": "opened" }))
        }
        Some("extract-text") => {
            let done = extract::extract(&need(args.input)?, &need(args.output)?)?;
            Ok(json!({ "status": "extracted", "truncated": done.truncated, "opaque": done.opaque }))
        }
        _ => Err(Failure("USAGE")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(Failure(code)) => {
            println!("{}", json!({ "status": "failed", "code": code }));
            if code == "USAGE" {
                eprintln!("{USAGE}");
            }
            ExitCode::FAILURE
        }
    }
}
