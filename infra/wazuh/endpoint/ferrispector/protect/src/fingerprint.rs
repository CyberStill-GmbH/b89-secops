//! Huella text-v1 de un PDF o DOCX.
//!
//! Mismo algoritmo que `../document_fingerprint/fingerprint.py`: texto
//! en orden, NFKC, casefold, espacios colapsados y SHA-256. El agente lo
//! pide con `fingerprint --in` cuando la política trae `fingerprintsTextV1`
//! (Ferrispector `docs/dlp/adr/0010-text-v1-fingerprint.md`, `docs/dlp/adr/0016-text-v1-agent.md`).

use std::{
    fs::{self, File},
    io::{Cursor, Read},
    path::Path,
    sync::mpsc,
    thread,
    time::Duration,
};

use quick_xml::{
    events::Event,
    name::{Namespace, ResolveResult},
    reader::NsReader,
};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zip::{CompressionMethod, ZipArchive};

use crate::Failure;

const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_XML_BYTES: u64 = 2 * 1024 * 1024;
const MAX_PDF_PAGES: usize = 100;
const MAX_TEXT_CHARS: usize = 512_000;
const MAX_ZIP_ENTRIES: usize = 2_000;
const TIMEOUT: Duration = Duration::from_secs(10);
const SCHEME: &str = "text-v1";

const NS_STRICT: &[u8] =
    b"http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const NS_TRANSITIONAL: &[u8] =
    b"http://purl.oclc.org/ooxml/wordprocessingml/main";

/// Huella del archivo. A los 10 s devuelve `timed_out`; si el hilo falla, `extractor_failed`.
pub fn content_fingerprint(path: &Path) -> Result<String, Failure> {
    let path = path.to_path_buf();
    bounded(TIMEOUT, move || fingerprint_file(&path)).and_then(|result| result)
}

/// Huella de un texto ya extraído. `no_text` si al normalizar no queda nada.
pub fn fingerprint_text(text: &str) -> Result<String, Failure> {
    let normalized = normalize_text(text);
    if normalized.is_empty() {
        return Err(Failure("no_text"));
    }
    Ok(digest(&normalized))
}

fn fingerprint_file(path: &Path) -> Result<String, Failure> {
    let document = read_document(path)?;
    fingerprint_bytes(&document)
}

fn fingerprint_bytes(document: &[u8]) -> Result<String, Failure> {
    let text = if document.starts_with(b"%PDF-") {
        pdf_text(document)?
    } else if document.starts_with(b"PK\x03\x04") {
        docx_text(document)?
    } else {
        return Err(Failure("unsupported_format"));
    };
    accept_text(&text)
}

fn accept_text(text: &str) -> Result<String, Failure> {
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err(Failure("limit_exceeded"));
    }
    fingerprint_text(text)
}

fn read_document(path: &Path) -> Result<Vec<u8>, Failure> {
    // Igual que Python: un directorio no se abre, y el read tiene tope aunque el archivo crezca.
    let metadata =
        fs::metadata(path).map_err(|_| Failure("unreadable_document"))?;
    if !metadata.is_file() {
        return Err(Failure("unreadable_document"));
    }
    let file = File::open(path).map_err(|_| Failure("unreadable_document"))?;
    let mut document = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut document)
        .map_err(|_| Failure("unreadable_document"))?;
    if document.len() as u64 > MAX_FILE_BYTES {
        return Err(Failure("limit_exceeded"));
    }
    Ok(document)
}

/// Une las páginas como pypdf: un salto entre medias, y cada página suma `len + 1` al presupuesto.
fn join_pages<I, S>(pages: I) -> Result<String, Failure>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut joined = String::new();
    let mut chars = 0usize;
    let mut first = true;
    for page in pages {
        let page = page.as_ref();
        chars = chars.saturating_add(page.chars().count()).saturating_add(1);
        if chars > MAX_TEXT_CHARS {
            return Err(Failure("limit_exceeded"));
        }
        if !first {
            joined.push('\n');
        }
        first = false;
        joined.push_str(page);
    }
    Ok(joined)
}

fn pdf_text(data: &[u8]) -> Result<String, Failure> {
    let document = lopdf::Document::load_mem(data)
        .map_err(|_| Failure("invalid_document"))?;
    if document.is_encrypted() {
        return Err(Failure("encrypted_document"));
    }
    if document.get_pages().len() > MAX_PDF_PAGES {
        return Err(Failure("limit_exceeded"));
    }
    let pages = match pdf_extract::extract_text_from_mem_by_pages(data) {
        Ok(pages) => pages,
        Err(error) => {
            // lopdf ya filtró el cifrado. Si aún así el extractor pide clave, el código es el mismo.
            let message = error.to_string().to_ascii_lowercase();
            if message.contains("password") {
                return Err(Failure("encrypted_document"));
            }
            return Err(Failure("invalid_document"));
        }
    };
    // pdf-extract concatena las páginas. pypdf las une con '\n' y eso separa la última
    // palabra de una y la primera de la siguiente.
    join_pages(pages)
}

fn docx_text(document: &[u8]) -> Result<String, Failure> {
    let mut archive = ZipArchive::new(Cursor::new(document))
        .map_err(|_| Failure("invalid_document"))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(Failure("limit_exceeded"));
    }
    let mut bodies = Vec::new();
    let mut content_types = false;
    for index in 0..archive.len() {
        // by_index rechaza un ZIP con la bandera de cifrado antes de poder leer el nombre.
        // by_index_raw deja ver la cabecera, que es lo que mira Python en flag_bits.
        let entry = archive
            .by_index_raw(index)
            .map_err(|_| Failure("invalid_document"))?;
        let name = entry.name().map_err(|_| Failure("invalid_document"))?;
        if name == "[Content_Types].xml" {
            content_types = true;
        }
        if name == "word/document.xml" {
            bodies.push((
                index,
                entry.encrypted(),
                entry.compression(),
                entry.size(),
            ));
        }
    }
    if bodies.len() != 1 || !content_types {
        return Err(Failure("unsupported_format"));
    }
    let (index, encrypted, compression, size) = bodies[0];
    if encrypted {
        return Err(Failure("encrypted_document"));
    }
    if compression != CompressionMethod::Stored
        && compression != CompressionMethod::Deflated
    {
        return Err(Failure("unsupported_format"));
    }
    if size > MAX_XML_BYTES {
        return Err(Failure("limit_exceeded"));
    }
    let entry =
        archive.by_index(index).map_err(|_| Failure("invalid_document"))?;
    let mut markup = Vec::new();
    entry
        .take(MAX_XML_BYTES + 1)
        .read_to_end(&mut markup)
        .map_err(|_| Failure("invalid_document"))?;
    if markup.len() as u64 > MAX_XML_BYTES {
        return Err(Failure("limit_exceeded"));
    }
    docx_markup(&markup)
}

/// Recorre `word/document.xml` como `xml.etree`: solo el `.text` directo de `w:t`
/// (no la cola que queda tras un hijo) y un espacio por `w:p`, `w:tab`, `w:br` y `w:cr`.
fn docx_markup(markup: &[u8]) -> Result<String, Failure> {
    let mut reader = NsReader::from_reader(markup);
    reader.config_mut().trim_text(false);
    reader.config_mut().expand_empty_elements = false;
    let mut walk = DocxWalk::default();
    let mut buffer = Vec::new();
    loop {
        match reader.read_resolved_event_into(&mut buffer) {
            Ok((_, Event::Eof)) => break,
            Ok((resolved, event)) => walk.on_event(resolved, event)?,
            Err(_) => return Err(Failure("invalid_document")),
        }
        buffer.clear();
    }
    walk.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Document,
    Body,
    Text,
    Other,
}

struct Frame {
    kind: Kind,
    collecting: bool,
    buf: String,
}

impl Frame {
    fn new(kind: Kind) -> Self {
        Self { kind, collecting: kind == Kind::Text, buf: String::new() }
    }
}

#[derive(Default)]
struct DocxWalk {
    ns: Vec<u8>,
    saw_root: bool,
    saw_body: bool,
    stack: Vec<Frame>,
    out: String,
}

impl DocxWalk {
    fn on_event(
        &mut self,
        resolved: ResolveResult<'_>,
        event: Event<'_>,
    ) -> Result<(), Failure> {
        match event {
            Event::DocType(_) => return Err(Failure("invalid_document")),
            Event::Start(start) => {
                let local = start.local_name().as_ref().to_vec();
                let ns = owned_ns(resolved);
                self.on_element(ns.as_deref(), &local, false)?;
            }
            Event::Empty(start) => {
                let local = start.local_name().as_ref().to_vec();
                let ns = owned_ns(resolved);
                self.on_element(ns.as_deref(), &local, true)?;
            }
            Event::End(_) => self.on_end()?,
            Event::Text(text) => self.append_text(decode_bytes(&text)?),
            Event::CData(text) => self.append_text(decode_bytes(&text)?),
            Event::GeneralRef(entity) => {
                let text = match entity.resolve_char_ref() {
                    Ok(Some(character)) => character.to_string(),
                    Ok(None) | Err(_) => match &*entity {
                        b"amp" => "&".to_string(),
                        b"lt" => "<".to_string(),
                        b"gt" => ">".to_string(),
                        b"quot" => "\"".to_string(),
                        b"apos" => "'".to_string(),
                        _ => return Err(Failure("invalid_document")),
                    },
                };
                self.append_text(&text);
            }
            _ => {}
        }
        Ok(())
    }

    fn on_element(
        &mut self,
        ns: Option<&[u8]>,
        local: &[u8],
        empty: bool,
    ) -> Result<(), Failure> {
        // El `.text` de ElementTree se emite antes que los hijos.
        if let Some(text) = self.take_parent_text() {
            self.out.push_str(&text);
        }
        if !self.saw_root {
            if local != b"document" || !ns.is_some_and(word_namespace) {
                return Err(Failure("unsupported_format"));
            }
            self.saw_root = true;
            self.ns = ns.unwrap_or_default().to_vec();
            if !empty {
                self.stack.push(Frame::new(Kind::Document));
            }
            return Ok(());
        }
        let parent_is_document = self
            .stack
            .last()
            .is_some_and(|frame| frame.kind == Kind::Document);
        if parent_is_document
            && self.same_ns(ns)
            && local == b"body"
            && !self.saw_body
        {
            self.saw_body = true;
            if !empty {
                self.stack.push(Frame::new(Kind::Body));
            }
            return Ok(());
        }
        if self.in_body() {
            if self.same_ns(ns)
                && matches!(local, b"p" | b"tab" | b"br" | b"cr")
            {
                self.out.push(' ');
            }
            if !empty {
                let kind = if self.same_ns(ns) && local == b"t" {
                    Kind::Text
                } else {
                    Kind::Other
                };
                self.stack.push(Frame::new(kind));
            }
        } else if !empty {
            self.stack.push(Frame::new(Kind::Other));
        }
        Ok(())
    }

    fn on_end(&mut self) -> Result<(), Failure> {
        let frame = self.stack.pop().ok_or(Failure("invalid_document"))?;
        if frame.kind == Kind::Text && frame.collecting {
            self.out.push_str(&frame.buf);
        }
        Ok(())
    }

    fn append_text(&mut self, text: &str) {
        if let Some(frame) = self.stack.last_mut() {
            if frame.kind == Kind::Text && frame.collecting {
                frame.buf.push_str(text);
            }
        }
    }

    fn take_parent_text(&mut self) -> Option<String> {
        let parent = self.stack.last_mut()?;
        if parent.kind == Kind::Text && parent.collecting {
            parent.collecting = false;
            return Some(std::mem::take(&mut parent.buf));
        }
        None
    }

    fn in_body(&self) -> bool {
        self.stack.iter().any(|frame| frame.kind == Kind::Body)
    }

    fn same_ns(&self, ns: Option<&[u8]>) -> bool {
        ns == Some(self.ns.as_slice())
    }

    fn finish(self) -> Result<String, Failure> {
        if !self.saw_root || !self.saw_body || !self.stack.is_empty() {
            return Err(Failure("invalid_document"));
        }
        Ok(self.out)
    }
}

fn word_namespace(ns: &[u8]) -> bool {
    ns == NS_STRICT || ns == NS_TRANSITIONAL
}

fn owned_ns(resolved: ResolveResult<'_>) -> Option<Vec<u8>> {
    match resolved {
        ResolveResult::Bound(Namespace(value)) => Some(value.to_vec()),
        _ => None,
    }
}

fn decode_bytes(bytes: &[u8]) -> Result<&str, Failure> {
    std::str::from_utf8(bytes).map_err(|_| Failure("invalid_document"))
}

pub(crate) fn normalize_text(text: &str) -> String {
    let compatible: String = text.nfkc().collect();
    casefold(&compatible).split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn casefold(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for character in text.chars() {
        match CASEFOLD.binary_search_by_key(&(character as u32), |row| row.0) {
            Ok(index) => folded.push_str(CASEFOLD[index].1),
            Err(_) => folded.push(character),
        }
    }
    folded
}

fn digest(normalized: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SCHEME.as_bytes());
    hasher.update([0]);
    hasher.update(normalized.as_bytes());
    let mut hex = String::with_capacity(SCHEME.len() + 1 + 64);
    hex.push_str(SCHEME);
    hex.push(':');
    for byte in hasher.finalize() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0xf) as usize] as char);
    }
    hex
}

fn bounded<T: Send + 'static>(
    timeout: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let _ = send.send(work());
    });
    match receive.recv_timeout(timeout) {
        Ok(value) => Ok(value),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(Failure("timed_out")),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(Failure("extractor_failed"))
        }
    }
}

include!("casefold_table.rs");

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn vectors() -> (std::path::PathBuf, serde_json::Value) {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../document_fingerprint/vectors");
        let manifest = fs::read_to_string(root.join("manifest.json")).unwrap();
        (root, serde_json::from_str(&manifest).unwrap())
    }

    #[test]
    fn hash_is_scheme_nul_and_normalized_text() {
        let mut hasher = Sha256::new();
        hasher.update(b"text-v1\0a");
        let hex: String = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(fingerprint_text("a").unwrap(), format!("text-v1:{hex}"));
    }

    #[test]
    fn normalization_matches_python_casefold_and_nfkc() {
        let pairs = [
            ("Straße", "strasse"),
            ("\u{03a3}\u{03c2}", "\u{03c3}\u{03c3}"),
            ("\u{0130}", "i\u{0307}"),
            ("\u{fb01}le", "file"),
            ("POLI\u{0301}TICA", "pol\u{00ed}tica"),
            ("a\u{00a0}b", "a b"),
            ("a\u{0000}b", "a\u{0000}b"),
            ("\u{00b5}\u{212b}", "\u{03bc}\u{00e5}"),
        ];
        for (raw, canonical) in pairs {
            assert_eq!(
                fingerprint_text(raw).unwrap(),
                fingerprint_text(canonical).unwrap(),
                "{raw:?}"
            );
        }
        assert_eq!(fingerprint_text(" \n\t"), Err(Failure("no_text")));
    }

    #[test]
    fn casefold_table_is_sorted_and_covers_the_special_letters() {
        assert!(CASEFOLD.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(
            casefold("A\u{00df}\u{03c2}\u{0130}"),
            "ass\u{03c3}i\u{0307}"
        );
    }

    #[test]
    fn shared_vectors_match_the_python_manifest() {
        let (root, manifest) = vectors();
        let limits = &manifest["limits"];
        assert_eq!(limits["max_file_bytes"].as_u64().unwrap(), MAX_FILE_BYTES);
        assert_eq!(limits["max_xml_bytes"].as_u64().unwrap(), MAX_XML_BYTES);
        assert_eq!(
            limits["max_pdf_pages"].as_u64().unwrap(),
            MAX_PDF_PAGES as u64
        );
        assert_eq!(
            limits["max_text_chars"].as_u64().unwrap(),
            MAX_TEXT_CHARS as u64
        );
        assert_eq!(
            limits["max_zip_entries"].as_u64().unwrap(),
            MAX_ZIP_ENTRIES as u64
        );
        assert_eq!(
            limits["timeout_seconds"].as_u64().unwrap(),
            TIMEOUT.as_secs()
        );

        for case in manifest["text"].as_array().unwrap() {
            let result = fingerprint_text(case["text"].as_str().unwrap());
            expect(case, result);
        }
        for case in manifest["files"].as_array().unwrap() {
            let path = root.join(case["file"].as_str().unwrap());
            let result = fingerprint_file(&path);
            expect(case, result);
            if let Some(normalized) =
                case.get("normalized").and_then(|value| value.as_str())
            {
                assert_eq!(
                    fingerprint_file(&path).unwrap(),
                    fingerprint_text(normalized).unwrap(),
                    "{}",
                    case["name"]
                );
            }
        }
    }

    fn expect(case: &serde_json::Value, result: Result<String, Failure>) {
        let name = case["name"].as_str().unwrap();
        if let Some(fingerprint) =
            case.get("fingerprint").and_then(|value| value.as_str())
        {
            assert_eq!(result.unwrap(), fingerprint, "{name}");
        } else {
            assert_eq!(
                result.unwrap_err().0,
                case["error"].as_str().unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn pdf_and_docx_of_the_same_words_share_the_text_v1_value() {
        let (root, _) = vectors();
        let expected =
            fingerprint_text("política salarial revisión anual por área.")
                .unwrap();
        assert_eq!(
            fingerprint_file(&root.join("politica.pdf")).unwrap(),
            expected
        );
        assert_eq!(
            fingerprint_file(&root.join("politica.docx")).unwrap(),
            expected
        );
        assert_eq!(
            fingerprint_file(&root.join("tail.docx")).unwrap(),
            fingerprint_text("a").unwrap()
        );
        assert_eq!(
            fingerprint_file(&root.join("comment.docx")).unwrap(),
            fingerprint_text("ab").unwrap()
        );
        assert_eq!(
            content_fingerprint(&root.join("politica.pdf")).unwrap(),
            expected
        );
    }

    #[test]
    fn page_budget_counts_the_joining_newline() {
        let exact = "a".repeat(MAX_TEXT_CHARS);
        assert_eq!(
            join_pages([exact.as_str()]),
            Err(Failure("limit_exceeded"))
        );
        let kept = "a".repeat(MAX_TEXT_CHARS - 1);
        assert_eq!(join_pages([kept.as_str()]).unwrap(), kept);
        assert_eq!(join_pages(["Alpha", "Beta"]).unwrap(), "Alpha\nBeta");
    }

    #[test]
    fn extracted_text_over_the_character_limit_is_rejected() {
        let text = "a".repeat(MAX_TEXT_CHARS + 1);
        assert_eq!(accept_text(&text), Err(Failure("limit_exceeded")));
    }

    #[test]
    fn zip_entry_and_xml_limits_match_python() {
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for index in 0..=MAX_ZIP_ENTRIES {
            archive
                .start_file(
                    format!("{index}.txt"),
                    SimpleFileOptions::default(),
                )
                .unwrap();
            archive.write_all(b"a").unwrap();
        }
        let bytes = archive.finish().unwrap().into_inner();
        assert_eq!(fingerprint_bytes(&bytes), Err(Failure("limit_exceeded")));

        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file("[Content_Types].xml", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(b"<Types/>").unwrap();
        archive
            .start_file("word/document.xml", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(&vec![b'a'; MAX_XML_BYTES as usize + 1]).unwrap();
        let bytes = archive.finish().unwrap().into_inner();
        assert_eq!(fingerprint_bytes(&bytes), Err(Failure("limit_exceeded")));
    }

    #[test]
    fn file_limit_unreadability_and_bad_markup() {
        let dir = tempfile::tempdir().unwrap();
        let huge = dir.path().join("grande.pdf");
        File::create(&huge).unwrap().set_len(MAX_FILE_BYTES + 1).unwrap();
        assert_eq!(fingerprint_file(&huge), Err(Failure("limit_exceeded")));
        assert_eq!(
            fingerprint_file(&dir.path().join("ausente")),
            Err(Failure("unreadable_document"))
        );
        assert_eq!(
            fingerprint_file(dir.path()),
            Err(Failure("unreadable_document"))
        );

        let broken = docx_with("word/document.xml", b"no es xml");
        assert_eq!(
            fingerprint_bytes(&broken),
            Err(Failure("invalid_document"))
        );
        let header = docx_with(
            "word/document.xml",
            br#"<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>"#,
        );
        assert_eq!(
            fingerprint_bytes(&header),
            Err(Failure("unsupported_format"))
        );
    }

    fn docx_with(name: &str, body: &[u8]) -> Vec<u8> {
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file("[Content_Types].xml", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(b"<Types/>").unwrap();
        archive.start_file(name, SimpleFileOptions::default()).unwrap();
        archive.write_all(body).unwrap();
        archive.finish().unwrap().into_inner()
    }

    #[test]
    fn a_stuck_worker_times_out_and_a_panic_is_extractor_failed() {
        assert_eq!(
            bounded(Duration::from_millis(20), || {
                thread::sleep(Duration::from_millis(200));
            }),
            Err(Failure("timed_out"))
        );
        assert_eq!(
            bounded(Duration::from_secs(2), || -> () {
                panic!("extractor de prueba")
            }),
            Err(Failure("extractor_failed"))
        );
    }
}
