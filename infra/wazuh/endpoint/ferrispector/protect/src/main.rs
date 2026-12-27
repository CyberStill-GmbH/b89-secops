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
//!
//! `ceremony`, `rotate`, `finish-rotation` y `recover` son la custodia dual: dos partes, solape
//! de destinatarios y un registro sin material privado. `open --identity` sigue para el piloto.

mod edm;
mod extract;
mod fingerprint;
mod keys;
mod ocr;
mod protect;
mod shingle;

use std::{env, ffi::OsString, path::PathBuf, process::ExitCode};

use serde_json::{json, Value};

use keys::{append_audit, recovery_event, rotation_event};

/// Código estable para el SIEM. No lleva detalles: un mensaje del sistema puede contener la ruta.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Failure(pub &'static str);

const USAGE: &str = "\
rabbitdlp-protect keygen --out CLAVE_PRIVADA
rabbitdlp-protect check --recipient age1...
rabbitdlp-protect protect --recipient age1... [--recipient age1...] [--state ESTADO] --expect-sha256 HASH [--wipe] --in ARCHIVO
rabbitdlp-protect open --identity CLAVE_PRIVADA --in ARCHIVO.rabbit --out DESTINO
rabbitdlp-protect extract-text --in ARCHIVO --out TEXTO
rabbitdlp-protect fingerprint --in ARCHIVO
rabbitdlp-protect edm-match --in ARCHIVO --catalog CATALOGO
rabbitdlp-protect shingle --in ARCHIVO
rabbitdlp-protect shingle-compare --in ARCHIVO --catalog FIRMA --enable
rabbitdlp-protect ocr --in ARCHIVO [--enable] [--rules REGLAS] [--engine YR]
rabbitdlp-protect ceremony --share-a PARTE_A --share-b PARTE_B --state ESTADO [--audit REGISTRO]
rabbitdlp-protect rotate --share-a PARTE_A --share-b PARTE_B --new-share-a NUEVA_A --new-share-b NUEVA_B --state ESTADO [--audit REGISTRO]
rabbitdlp-protect finish-rotation --share-a PARTE_A --share-b PARTE_B --state ESTADO [--audit REGISTRO]
rabbitdlp-protect recipients --state ESTADO
rabbitdlp-protect recover --share-a PARTE_A --share-b PARTE_B [--prev-share-a ANT_A --prev-share-b ANT_B] [--state ESTADO] --in ARCHIVO.rabbit --out DESTINO [--audit REGISTRO]";

#[derive(Default)]
struct Args {
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    identity: Option<PathBuf>,
    recipients: Vec<String>,
    expected: Option<String>,
    catalog: Option<PathBuf>,
    rules: Option<PathBuf>,
    engine: Option<PathBuf>,
    wipe: bool,
    enable: bool,
    share_a: Option<PathBuf>,
    share_b: Option<PathBuf>,
    new_share_a: Option<PathBuf>,
    new_share_b: Option<PathBuf>,
    prev_share_a: Option<PathBuf>,
    prev_share_b: Option<PathBuf>,
    state: Option<PathBuf>,
    audit: Option<PathBuf>,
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
            Some("--recipient") => args.recipients.push(text(value)?),
            Some("--expect-sha256") => args.expected = Some(text(value)?),
            Some("--catalog") => args.catalog = Some(value.into()),
            Some("--rules") => args.rules = Some(value.into()),
            Some("--engine") => args.engine = Some(value.into()),
            Some("--share-a") => args.share_a = Some(value.into()),
            Some("--share-b") => args.share_b = Some(value.into()),
            Some("--new-share-a") => args.new_share_a = Some(value.into()),
            Some("--new-share-b") => args.new_share_b = Some(value.into()),
            Some("--prev-share-a") => args.prev_share_a = Some(value.into()),
            Some("--prev-share-b") => args.prev_share_b = Some(value.into()),
            Some("--state") => args.state = Some(value.into()),
            Some("--audit") => args.audit = Some(value.into()),
            _ => return Err(Failure("USAGE")),
        }
    }
    Ok(args)
}

fn need<T>(value: Option<T>) -> Result<T, Failure> {
    value.ok_or(Failure("USAGE"))
}

fn extra_custody_flags(args: &Args) -> bool {
    args.share_a.is_some()
        || args.share_b.is_some()
        || args.new_share_a.is_some()
        || args.new_share_b.is_some()
        || args.prev_share_a.is_some()
        || args.prev_share_b.is_some()
        || args.state.is_some()
        || args.audit.is_some()
}

fn reject_foreign(
    args: &Args,
    catalog: bool,
    enable: bool,
) -> Result<(), Failure> {
    if args.wipe
        || args.output.is_some()
        || args.identity.is_some()
        || !args.recipients.is_empty()
        || args.expected.is_some()
        || (!catalog && args.catalog.is_some())
        || (!enable && args.enable)
        || args.rules.is_some()
        || args.engine.is_some()
        || extra_custody_flags(args)
    {
        return Err(Failure("USAGE"));
    }
    Ok(())
}

fn reject_ocr(args: &Args) -> Result<(), Failure> {
    if args.wipe
        || args.output.is_some()
        || args.identity.is_some()
        || !args.recipients.is_empty()
        || args.expected.is_some()
        || args.catalog.is_some()
        || (!args.enable && (args.rules.is_some() || args.engine.is_some()))
        || (args.enable && args.rules.is_none())
        || extra_custody_flags(args)
    {
        return Err(Failure("USAGE"));
    }
    Ok(())
}

fn audit(args: &Args, event: Value) -> Result<(), Failure> {
    if let Some(path) = &args.audit {
        append_audit(path, &event)?;
    }
    Ok(())
}

fn recipients_for_protect(args: &Args) -> Result<Vec<String>, Failure> {
    if let Some(state) = &args.state {
        let from_state = keys::encrypt_recipients(state)?;
        if !args.recipients.is_empty() && args.recipients != from_state {
            // El pin del agente puede ser uno solo; el estado de solape manda el conjunto público.
            if args.recipients.len() == 1
                && from_state.iter().any(|item| item == &args.recipients[0])
            {
                return Ok(from_state);
            }
            return Err(Failure("RECIPIENT_PIN_MISMATCH"));
        }
        return Ok(from_state);
    }
    if args.recipients.is_empty() {
        return Err(Failure("USAGE"));
    }
    Ok(args.recipients.clone())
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
            if args.recipients.is_empty() {
                return Err(Failure("USAGE"));
            }
            for recipient in &args.recipients {
                protect::parse_recipient(recipient)?;
            }
            Ok(json!({ "status": "ok" }))
        }
        Some("protect") => {
            let recipients = recipients_for_protect(&args)?;
            let done = protect::protect_to(
                &need(args.input)?,
                &recipients,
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
                || !args.recipients.is_empty()
                || args.expected.is_some()
                || args.catalog.is_some()
                || args.rules.is_some()
                || args.engine.is_some()
                || extra_custody_flags(&args)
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
        Some("ceremony") => {
            let done = keys::ceremony(
                &need(args.share_a.clone())?,
                &need(args.share_b.clone())?,
                &need(args.state.clone())?,
            )?;
            audit(
                &args,
                rotation_event(
                    "ceremony",
                    done.generation,
                    &[done.recipient.clone()],
                ),
            )?;
            Ok(json!({
                "status": "created",
                "recipient": done.recipient,
                "generation": done.generation,
                "custodians": 2
            }))
        }
        Some("rotate") => {
            let done = keys::rotate(
                &need(args.share_a.clone())?,
                &need(args.share_b.clone())?,
                &need(args.new_share_a.clone())?,
                &need(args.new_share_b.clone())?,
                &need(args.state.clone())?,
            )?;
            let recipients =
                keys::encrypt_recipients(&need(args.state.clone())?)?;
            audit(
                &args,
                rotation_event("overlap", done.generation, &recipients),
            )?;
            Ok(json!({
                "status": "rotated",
                "recipient": done.recipient,
                "generation": done.generation,
                "phase": "overlap",
                "encrypt_recipients": recipients
            }))
        }
        Some("finish-rotation") => {
            let done = keys::finish_rotation(
                &need(args.share_a.clone())?,
                &need(args.share_b.clone())?,
                &need(args.state.clone())?,
            )?;
            let recipients =
                keys::encrypt_recipients(&need(args.state.clone())?)?;
            audit(
                &args,
                rotation_event("completed", done.generation, &recipients),
            )?;
            Ok(json!({
                "status": "completed",
                "recipient": done.recipient,
                "generation": done.generation,
                "phase": "active"
            }))
        }
        Some("recipients") => keys::recipients_json(&need(args.state)?),
        Some("recover") => {
            let input = need(args.input.clone())?;
            let output = need(args.output.clone())?;
            let custodians =
                args.share_a.is_some() as u8 + args.share_b.is_some() as u8;
            match keys::recover(
                &input,
                &output,
                args.share_a.as_deref(),
                args.share_b.as_deref(),
                args.prev_share_a.as_deref(),
                args.prev_share_b.as_deref(),
                args.state.as_deref(),
            ) {
                Ok(done) => {
                    audit(
                        &args,
                        recovery_event(
                            "opened",
                            None,
                            Some(done.generation),
                            Some(&done.file_sha256),
                            2,
                        ),
                    )?;
                    Ok(json!({
                        "status": "opened",
                        "generation": done.generation,
                        "file_sha256": done.file_sha256
                    }))
                }
                Err(failure) => {
                    let _ = audit(
                        &args,
                        recovery_event(
                            "denied",
                            Some(failure.0),
                            None,
                            None,
                            custodians,
                        ),
                    );
                    Err(failure)
                }
            }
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
