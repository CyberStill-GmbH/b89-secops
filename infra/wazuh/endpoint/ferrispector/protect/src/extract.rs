//! Texto de Word, Excel, PowerPoint, PDF y ZIP para que YARA-X pueda revisarlo: son archivos
//! comprimidos y las reglas no ven nada dentro. Lo que no se puede abrir (con contraseña, RAR, 7z) se
//! informa como opaco para que el agente avise. No cubre PDF escaneados.

use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Seek, Write},
    path::Path,
    sync::mpsc,
    thread,
    time::Duration,
};

use quick_xml::{events::Event, Reader};
use zip::{result::ZipError, ZipArchive};

use crate::Failure;

/// Tope de contenido descomprimido: un ZIP bomba no puede llenar el disco del equipo.
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 10_000;

/// Un PDF malicioso o enorme no puede detener al agente: se analiza en otro hilo y con límite.
const PDF_TIMEOUT: Duration = Duration::from_secs(30);

/// Un ZIP dentro de otro es la forma más simple de esconder algo: se abre hasta este nivel.
const MAX_DEPTH: usize = 3;

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub struct Extracted {
    /// Se llegó al tope o alguna entrada estaba dañada.
    pub truncated: bool,
    /// Alguna parte está cifrada o en un formato que no se puede abrir.
    pub opaque: bool,
}

const UNREADABLE_PDF: Failure = Failure("PDF_UNREADABLE");
const ENCRYPTED: Failure = Failure("DOCUMENT_ENCRYPTED");
const SOURCE: Failure = Failure("SOURCE_OPEN_FAILED");
const WRITE: Failure = Failure("OUTPUT_WRITE_FAILED");

fn is_foreign_archive(data: &[u8]) -> bool {
    data.starts_with(b"Rar!\x1a\x07") || data.starts_with(b"7z\xbc\xaf\x27\x1c")
}

fn contains(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|window| window == needle)
}

pub fn extract(input: &Path, output: &Path) -> Result<Extracted, Failure> {
    extract_limited(input, output, MAX_BYTES)
}

fn extract_limited(input: &Path, output: &Path, limit: u64) -> Result<Extracted, Failure> {
    let mut source = File::open(input).map_err(|_| SOURCE)?;
    let mut magic = Vec::new();
    (&source)
        .take(8)
        .read_to_end(&mut magic)
        .and_then(|_| source.rewind())
        .map_err(|_| SOURCE)?;
    if is_foreign_archive(&magic) {
        return Err(Failure("ARCHIVE_UNSUPPORTED"));
    }
    if magic.starts_with(b"\xd0\xcf\x11\xe0") {
        // Contenedor OLE: un Office con contraseña, o un .doc/.xls antiguo que YARA-X lee directo.
        let mut data = Vec::new();
        source
            .take(MAX_BYTES)
            .read_to_end(&mut data)
            .map_err(|_| SOURCE)?;
        let name: Vec<u8> = "EncryptedPackage"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        return Err(if contains(&data, &name) {
            ENCRYPTED
        } else {
            Failure("NOT_A_ZIP_DOCUMENT")
        });
    }
    if magic.starts_with(b"%PDF-") {
        if source.metadata().map_err(|_| SOURCE)?.len() > MAX_BYTES {
            return Err(Failure("PDF_TOO_LARGE"));
        }
        let mut data = Vec::new();
        source.read_to_end(&mut data).map_err(|_| SOURCE)?;
        let text = pdf_text(data)?;
        create(output)?
            .write_all(text.as_bytes())
            .map_err(|_| WRITE)?;
        return Ok(Extracted::default());
    }
    let mut archive =
        ZipArchive::new(BufReader::new(source)).map_err(|_| Failure("NOT_A_ZIP_DOCUMENT"))?;
    let mut out = BufWriter::new(create(output)?);
    let mut left = limit;
    let mut done = Extracted::default();
    read_zip(&mut archive, &mut out, &mut left, 1, &mut done)?;
    out.flush().map_err(|_| WRITE)?;
    Ok(done)
}

fn create(output: &Path) -> Result<File, Failure> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|_| WRITE)
}

fn pdf_text(data: Vec<u8>) -> Result<String, Failure> {
    let encrypted = contains(&data, b"/Encrypt");
    let (send, receive) = mpsc::channel();
    // Si el analizador falla con un panic, el canal se cierra y cuenta como ilegible. Si no termina,
    // el proceso sale igualmente al volver de main.
    thread::spawn(move || {
        let _ = send.send(pdf_extract::extract_text_from_mem(&data).ok());
    });
    let text = receive.recv_timeout(PDF_TIMEOUT).ok().flatten();
    text.ok_or(if encrypted { ENCRYPTED } else { UNREADABLE_PDF })
}

fn read_zip<R: Read + Seek, W: Write>(
    archive: &mut ZipArchive<R>,
    out: &mut W,
    left: &mut u64,
    depth: usize,
    done: &mut Extracted,
) -> Result<(), Failure> {
    let office = archive.index_for_name("[Content_Types].xml").is_some();
    done.truncated |= archive.len() > MAX_ENTRIES;
    for index in 0..archive.len().min(MAX_ENTRIES) {
        let entry = match archive.by_index(index) {
            Ok(entry) => entry,
            // Con contraseña o con una compresión que no se admite.
            Err(ZipError::UnsupportedArchive(_)) => {
                done.opaque = true;
                continue;
            }
            Err(_) => {
                done.truncated = true;
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        if office {
            match entry.name() {
                Ok(name) if name.ends_with(".xml") => {}
                Ok(_) => continue,
                // Un nombre ilegible en un documento de Office cuenta como revisión incompleta.
                Err(_) => {
                    done.truncated = true;
                    continue;
                }
            }
        }
        let mut limited = entry.take(*left);
        if office {
            let complete = xml_text(BufReader::new(&mut limited), out);
            done.truncated |= !matches!(complete, Ok(true));
            *left = limited.limit();
        } else {
            let mut data = Vec::new();
            done.truncated |= limited.read_to_end(&mut data).is_err();
            *left = limited.limit();
            if is_foreign_archive(&data) {
                done.opaque = true;
            } else if data.starts_with(b"PK\x03\x04") {
                match ZipArchive::new(Cursor::new(data.as_slice())) {
                    Ok(mut inner) if depth < MAX_DEPTH => {
                        read_zip(&mut inner, out, left, depth + 1, done)?;
                    }
                    Ok(_) => done.opaque = true,
                    Err(_) => done.truncated = true,
                }
            } else if data.starts_with(b"%PDF-") {
                match pdf_text(data) {
                    Ok(text) => out.write_all(text.as_bytes()).map_err(|_| WRITE)?,
                    Err(failure) if failure == ENCRYPTED => done.opaque = true,
                    Err(_) => done.truncated = true,
                }
            } else {
                out.write_all(&data).map_err(|_| WRITE)?;
            }
        }
        out.write_all(b"\n").map_err(|_| WRITE)?;
        if *left == 0 {
            done.truncated = true;
            break;
        }
    }
    Ok(())
}

/// Une los fragmentos de un mismo párrafo (Word parte una palabra en varios) y separa párrafos,
/// celdas y cadenas. Devuelve `false` si el XML está dañado o cortado.
fn xml_text(input: impl BufRead, out: &mut impl Write) -> io::Result<bool> {
    let mut reader = Reader::from_reader(input);
    let mut buffer = Vec::new();
    let mut inside = false;
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(tag)) => {
                inside = matches!(tag.local_name().as_ref(), b"t" | b"v" | b"instrText");
            }
            Ok(Event::End(tag)) => {
                inside = false;
                match tag.local_name().as_ref() {
                    b"p" | b"si" | b"row" | b"is" => out.write_all(b"\n")?,
                    b"c" | b"tc" => out.write_all(b"\t")?,
                    _ => {}
                }
            }
            Ok(Event::Empty(tag)) => match tag.local_name().as_ref() {
                b"br" | b"cr" => out.write_all(b"\n")?,
                b"tab" => out.write_all(b"\t")?,
                _ => {}
            },
            Ok(Event::Text(text)) if inside => out.write_all(&text)?,
            Ok(Event::CData(text)) if inside => out.write_all(&text)?,
            Ok(Event::GeneralRef(entity)) if inside => {
                if let Ok(Some(character)) = entity.resolve_char_ref() {
                    write!(out, "{character}")?;
                } else {
                    let plain: &[u8] = match &*entity {
                        b"amp" => b"&",
                        b"lt" => b"<",
                        b"gt" => b">",
                        b"quot" => b"\"",
                        b"apos" => b"'",
                        _ => b" ",
                    };
                    out.write_all(plain)?;
                }
            }
            Ok(Event::Eof) => return Ok(true),
            Ok(_) => {}
            Err(_) => return Ok(false),
        }
        buffer.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zip::write::SimpleFileOptions;

    fn run(entries: &[(&str, &str)], limit: u64) -> (String, bool) {
        let dir = tempfile::tempdir().unwrap();
        let (input, output) = (dir.path().join("in"), dir.path().join("out"));
        let mut archive = zip::ZipWriter::new(File::create(&input).unwrap());
        for (name, body) in entries {
            archive
                .start_file(*name, SimpleFileOptions::default())
                .unwrap();
            archive.write_all(body.as_bytes()).unwrap();
        }
        archive.finish().unwrap();
        let truncated = extract_limited(&input, &output, limit).unwrap().truncated;
        (fs::read_to_string(output).unwrap(), truncated)
    }

    #[test]
    fn joins_word_runs_and_decodes_entities() {
        let (text, truncated) = run(
            &[
                ("[Content_Types].xml", "<Types/>"),
                ("word/document.xml", "<w:document><w:p><w:r><w:t>pass</w:t></w:r><w:r><w:t>word=a&amp;b&#33;</w:t></w:r></w:p><w:p><w:r><w:t>otro</w:t></w:r></w:p></w:document>"),
            ],
            MAX_BYTES,
        );
        assert!(text.contains("password=a&b!\notro"), "{text:?}");
        assert!(!truncated);
    }

    #[test]
    fn reads_excel_strings_and_numbers() {
        let (text, _) = run(
            &[
                ("[Content_Types].xml", "<Types/>"),
                (
                    "xl/sharedStrings.xml",
                    "<sst><si><t>DNI</t></si><si><t>clave</t></si></sst>",
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    "<worksheet><row><c><v>12345678</v></c><c><v>9</v></c></row></worksheet>",
                ),
            ],
            MAX_BYTES,
        );
        assert!(text.contains("DNI\nclave\n"), "{text:?}");
        assert!(text.contains("12345678\t9\t"), "{text:?}");
    }

    #[test]
    fn plain_zip_is_dumped_and_bounded() {
        let (text, truncated) = run(&[("a/.env", "TOKEN=1")], MAX_BYTES);
        assert_eq!((text.as_str(), truncated), ("TOKEN=1\n", false));
        let (text, truncated) = run(&[("a", "0123456789"), ("b", "zz")], 4);
        assert_eq!((text.as_str(), truncated), ("0123\n", true));
    }

    fn zip_of(name: &str, body: &[u8]) -> Vec<u8> {
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file(name, SimpleFileOptions::default())
            .unwrap();
        archive.write_all(body).unwrap();
        archive.finish().unwrap().into_inner()
    }

    #[test]
    fn opens_nested_archives_and_reports_what_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("in");
        let mut turn = 0;
        let mut check = |data: &[u8]| {
            turn += 1;
            fs::write(&input, data).unwrap();
            let output = dir.path().join(format!("out{turn}"));
            let done = extract(&input, &output);
            (done, fs::read_to_string(output).unwrap_or_default())
        };
        let nested = zip_of("a.zip", &zip_of("b.zip", &zip_of("clave.txt", b"TOKEN=1")));
        let (done, text) = check(&nested);
        assert_eq!(done, Ok(Extracted::default()));
        assert!(text.contains("TOKEN=1"));
        assert!(check(&zip_of("c.zip", &nested)).0.unwrap().opaque);
        assert!(
            check(&zip_of("d.7z", b"7z\xbc\xaf\x27\x1cxx"))
                .0
                .unwrap()
                .opaque
        );

        // Bit 0 de las banderas, en la cabecera local y en el directorio central: con contraseña.
        let mut locked = zip_of("clave.txt", b"TOKEN=1");
        locked[6] |= 1;
        let central = locked.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        locked[central + 8] |= 1;
        let (done, text) = check(&locked);
        assert!(done.unwrap().opaque && !text.contains("TOKEN"));

        let unsupported = Err(Failure("ARCHIVE_UNSUPPORTED"));
        assert_eq!(check(b"Rar!\x1a\x07\x01\x00").0, unsupported);
        let mut office = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec();
        assert_eq!(check(&office).0, Err(Failure("NOT_A_ZIP_DOCUMENT")));
        office.extend("EncryptedPackage".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(check(&office).0, Err(ENCRYPTED));
        assert_eq!(check(b"%PDF-1.4 /Encrypt 9 0 R").0, Err(ENCRYPTED));
    }

    #[test]
    fn reads_pdf_text_and_survives_a_broken_one() {
        let dir = tempfile::tempdir().unwrap();
        let (input, output) = (dir.path().join("a.pdf"), dir.path().join("out"));
        let stream = "BT /F1 12 Tf 72 720 Td (clave: Sintetica123) Tj ET";
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_string(),
            format!("<< /Length {} >>\nstream\n{stream}\nendstream", stream.len()),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string(),
        ];
        let mut pdf = String::from("%PDF-1.4\n");
        let mut offsets = Vec::new();
        for (index, body) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf += &format!("{} 0 obj\n{body}\nendobj\n", index + 1);
        }
        let xref = pdf.len();
        pdf += "xref\n0 6\n0000000000 65535 f \n";
        for offset in offsets {
            pdf += &format!("{offset:010} 00000 n \n");
        }
        pdf += &format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        fs::write(&input, pdf).unwrap();
        extract(&input, &output).unwrap();
        assert!(fs::read_to_string(&output)
            .unwrap()
            .contains("clave: Sintetica123"));

        fs::write(&input, "%PDF-1.4 roto").unwrap();
        let broken = dir.path().join("out2");
        assert_eq!(extract(&input, &broken), Err(Failure("PDF_UNREADABLE")));
        assert!(!broken.exists());
    }
}
