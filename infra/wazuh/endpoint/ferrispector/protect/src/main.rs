//! rabbitdlp-protect: cifra un archivo sensible para que sea ilegible fuera de la empresa.
//!
//! Lo invoca el agente RabbitDLP cuando detecta datos sensibles en un punto de salida. El equipo
//! solo conoce la clave pública: ni el usuario ni el agente pueden descifrar. La clave privada la
//! custodia la empresa. El formato es age v1 (X25519 + ChaCha20-Poly1305), así que un archivo
//! también se recupera con la herramienta estándar `age` aunque este programa no esté disponible.
//!
//! La salida es una línea JSON con códigos y hashes; nunca rutas, nombres ni contenido.
//!
//! `fingerprint` calcula la huella text-v1 de un PDF o DOCX. El agente la pide
//! cuando la política trae un catálogo `fingerprintsTextV1`.
//! `edm-match`, `shingle`, `shingle-compare` y `ocr` son los detectores de ADR 0017-0019 y 0046.
//! El agente no los llama. OCR sigue apagado salvo `--enable`.

mod edm;
mod extract;
mod fingerprint;
mod ocr;
mod protect;
mod shingle;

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
rabbitdlp-protect extract-text --in ARCHIVO --out TEXTO
rabbitdlp-protect fingerprint --in ARCHIVO
rabbitdlp-protect edm-match --in ARCHIVO --catalog CATALOGO
rabbitdlp-protect shingle --in ARCHIVO
rabbitdlp-protect shingle-compare --in ARCHIVO --catalog FIRMA --enable
rabbitdlp-protect ocr --in ARCHIVO [--enable] [--rules REGLAS] [--engine YR]";

#[derive(Default)]
struct Args {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    identity: Option<PathBuf>,
    recipient: Option<String>,
    expected: Option<String>,
    catalog: Option<PathBuf>,
    rules: Option<PathBuf>,
    engine: Option<PathBuf>,
    wipe: bool,
    enable: bool,
}

fn parse(mut raw: impl Iterator<Item = OsString>) -> Result<Args, Failure> {
    let mut args = Args::default();
    while let Some(flag) = raw.next() {
        if flag == "--wipe" {
            args.wipe = true;
            continue;
        }
        if flag == "--enable" {
            args.enable = true;
            continue;
        }
        let value = raw.next().ok_or(Failure("USAGE"))?;
        let text = |value: OsString| {
            value.into_string().map_err(|_| Failure("USAGE"))
        };
        match flag.to_str() {
            Some("--in") => args.input = Some(value.into()),
            Some("--out") => args.output = Some(value.into()),
            Some("--identity") => args.identity = Some(value.into()),
            Some("--recipient") => args.recipient = Some(text(value)?),
            Some("--expect-sha256") => args.expected = Some(text(value)?),
            Some("--catalog") => args.catalog = Some(value.into()),
            Some("--rules") => args.rules = Some(value.into()),
            Some("--engine") => args.engine = Some(value.into()),
            _ => return Err(Failure("USAGE")),
        }
    }
    Ok(args)
}

fn need<T>(value: Option<T>) -> Result<T, Failure> {
    value.ok_or(Failure("USAGE"))
}

fn reject_foreign(
    args: &Args,
    catalog: bool,
    enable: bool,
) -> Result<(), Failure> {
    if args.wipe
        || args.output.is_some()
        || args.identity.is_some()
        || args.recipient.is_some()
        || args.expected.is_some()
        || (!catalog && args.catalog.is_some())
        || (!enable && args.enable)
        || args.rules.is_some()
        || args.engine.is_some()
    {
        return Err(Failure("USAGE"));
    }
    Ok(())
}

fn reject_ocr(args: &Args) -> Result<(), Failure> {
    if args.wipe
        || args.output.is_some()
        || args.identity.is_some()
        || args.recipient.is_some()
        || args.expected.is_some()
        || args.catalog.is_some()
        || (!args.enable && (args.rules.is_some() || args.engine.is_some()))
        || (args.enable && args.rules.is_none())
    {
        return Err(Failure("USAGE"));
    }
    Ok(())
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
            Ok(
                json!({ "status": "encrypted", "code": done.code, "protected_sha256": done.sha256 }),
            )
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
            let done =
                extract::extract(&need(args.input)?, &need(args.output)?)?;
            Ok(
                json!({ "status": "extracted", "truncated": done.truncated, "opaque": done.opaque }),
            )
        }
        Some("fingerprint") => {
            // Solo --in. Una bandera de otro subcomando no puede cambiar la huella en silencio.
            if args.wipe
                || args.enable
                || args.output.is_some()
                || args.identity.is_some()
                || args.recipient.is_some()
                || args.expected.is_some()
                || args.catalog.is_some()
                || args.rules.is_some()
                || args.engine.is_some()
            {
                return Err(Failure("USAGE"));
            }
            let fingerprint =
                fingerprint::content_fingerprint(&need(args.input)?)?;
            Ok(
                json!({ "status": "fingerprinted", "fingerprint": fingerprint }),
            )
        }
        Some("edm-match") => {
            reject_foreign(&args, true, false)?;
            edm::match_file(&need(args.input)?, &need(args.catalog)?)
        }
        Some("shingle") => {
            reject_foreign(&args, false, false)?;
            shingle::signature_file(&need(args.input)?)
        }
        Some("shingle-compare") => {
            reject_foreign(&args, true, true)?;
            shingle::compare_file(
                &need(args.input)?,
                &need(args.catalog)?,
                args.enable,
            )
        }
        Some("ocr") => {
            reject_ocr(&args)?;
            ocr::recognize(
                &need(args.input)?,
                args.enable,
                args.rules.as_deref(),
                args.engine.as_deref(),
            )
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
