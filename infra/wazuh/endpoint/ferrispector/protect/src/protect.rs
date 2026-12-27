//! Cifrado age y apertura con una o varias identidades. El solape de rotación usa varios destinatarios.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

use age::{secrecy::ExposeSecret, x25519, Decryptor, Encryptor};
use sha2::{Digest, Sha256};

use crate::Failure;

pub struct Protected {
    pub code: &'static str,
    pub sha256: String,
}

struct HashWriter<W> {
    inner: W,
    hash: Sha256,
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(data)?;
        self.hash.update(&data[..written]);
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn hex(hash: Sha256) -> String {
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Copia `reader` a `writer` y devuelve el SHA-256 de lo leído.
fn pump(mut reader: impl Read, mut writer: impl Write) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(hex(hash));
        }
        hash.update(&buffer[..count]);
        writer.write_all(&buffer[..count])?;
    }
}

/// Abre el original impidiendo que otro proceso lo modifique mientras se cifra. Si alguien todavía
/// lo está escribiendo (una copia en curso), falla con FILE_BUSY y el agente reintenta.
fn open_source(path: &Path, writable: bool) -> Result<File, Failure> {
    let mut options = OpenOptions::new();
    options.read(true).write(writable);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_DELETE: u32 = 4;
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE);
    }
    options.open(path).map_err(|error| match error.raw_os_error() {
        // ERROR_SHARING_VIOLATION y ERROR_LOCK_VIOLATION
        Some(32 | 33) if cfg!(windows) => Failure("FILE_BUSY"),
        _ if error.kind() == io::ErrorKind::NotFound => {
            Failure("FILE_VANISHED")
        }
        _ => Failure("SOURCE_OPEN_FAILED"),
    })
}

/// Sobrescribe el contenido antes de borrarlo. En memorias flash es un mejor esfuerzo: el
/// controlador puede conservar bloques antiguos, pero evita recuperarlo con un «undelete».
fn overwrite(file: &mut File) -> io::Result<()> {
    let mut left = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    let zeros = vec![0u8; 64 * 1024];
    while left > 0 {
        let count = left.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..count])?;
        left -= count as u64;
    }
    file.sync_all()
}

/// `claves.xlsx` → `claves.xlsx.rabbit`, o `claves.xlsx.2.rabbit` si ya existe. Nunca reemplaza.
fn publish(temporary: &Path, source: &Path) -> Result<PathBuf, Failure> {
    for attempt in 1..1000 {
        let mut name = source.as_os_str().to_owned();
        if attempt > 1 {
            name.push(format!(".{attempt}"));
        }
        name.push(".rabbit");
        let target = PathBuf::from(name);
        if target.symlink_metadata().is_ok() {
            continue;
        }
        fs::rename(temporary, &target)
            .map_err(|_| Failure("OUTPUT_RENAME_FAILED"))?;
        return Ok(target);
    }
    Err(Failure("OUTPUT_NAME_EXHAUSTED"))
}

pub fn parse_recipient(value: &str) -> Result<x25519::Recipient, Failure> {
    x25519::Recipient::from_str(value)
        .map_err(|_| Failure("RECIPIENT_INVALID"))
}

/// Cifra para uno o más destinatarios. En el solape de una rotación el archivo nuevo se abre
/// con cualquiera de las identidades vigentes; un solo destinatario sigue siendo el caso habitual.
pub fn protect_to(
    path: &Path,
    recipients: &[String],
    expected_sha256: &str,
    wipe: bool,
) -> Result<Protected, Failure> {
    if recipients.is_empty() {
        return Err(Failure("RECIPIENT_INVALID"));
    }
    let parsed: Result<Vec<_>, _> =
        recipients.iter().map(|value| parse_recipient(value)).collect();
    let parsed = parsed?;
    let info =
        path.symlink_metadata().map_err(|_| Failure("FILE_VANISHED"))?;
    if !info.is_file() {
        return Err(Failure("NOT_REGULAR_FILE"));
    }
    // Windows no deja escribir ni borrar un archivo de solo lectura.
    #[cfg(windows)]
    if info.permissions().readonly() {
        let mut permissions = info.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions)
            .map_err(|_| Failure("SOURCE_OPEN_FAILED"))?;
    }
    let mut source = open_source(path, wipe)?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let temporary = path
        .with_file_name(format!(".rabbitdlp-{}-{nanos}.tmp", process::id()));
    let published =
        encrypt_to(&mut source, &parsed, expected_sha256, &temporary)
            .and_then(|sha256| Ok((publish(&temporary, path)?, sha256)));
    let (target, sha256) = match published {
        Ok(done) => done,
        Err(failure) => {
            let _ = fs::remove_file(&temporary);
            return Err(failure);
        }
    };

    // Desde aquí la copia cifrada está completa y verificada. Si se empezó a sobrescribir el
    // original ya no se puede retroceder: la copia cifrada es la única buena y se conserva.
    let wiped = wipe && overwrite(&mut source).is_ok();
    drop(source);
    if fs::remove_file(path).is_err() {
        if !wipe {
            let _ = fs::remove_file(&target);
        }
        return Err(Failure("PLAINTEXT_NOT_REMOVED"));
    }
    let code =
        if wipe && !wiped { "ENCRYPTED_WIPE_FAILED" } else { "ENCRYPTED" };
    Ok(Protected { code, sha256 })
}

fn encrypt_to(
    source: &mut File,
    recipients: &[x25519::Recipient],
    expected_sha256: &str,
    temporary: &Path,
) -> Result<String, Failure> {
    const WRITE: Failure = Failure("OUTPUT_WRITE_FAILED");
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary)
        .map_err(|_| WRITE)?;
    // El servicio corre como root: sin esto, quien copió el archivo no podría ni borrarlo del USB.
    #[cfg(unix)]
    if let Ok(info) = source.metadata() {
        use std::os::unix::fs::{fchown, MetadataExt};
        let _ = fchown(&output, Some(info.uid()), Some(info.gid()));
        let _ = output.set_permissions(info.permissions());
    }
    let sink =
        HashWriter { inner: BufWriter::new(output), hash: Sha256::new() };
    let encryptor = Encryptor::with_recipients(
        recipients.iter().map(|recipient| recipient as &dyn age::Recipient),
    )
    .map_err(|_| Failure("RECIPIENT_INVALID"))?;
    let mut stream = encryptor.wrap_output(sink).map_err(|_| WRITE)?;
    let plain_sha256 = pump(&mut *source, &mut stream).map_err(|_| WRITE)?;
    let sink = stream.finish().map_err(|_| WRITE)?;
    let written = hex(sink.hash);
    let file = sink.inner.into_inner().map_err(|_| WRITE)?;
    file.sync_all().map_err(|_| WRITE)?;
    drop(file);

    // El archivo cambió desde que el agente lo revisó: no es el mismo contenido, se vuelve a revisar.
    if !plain_sha256.eq_ignore_ascii_case(expected_sha256) {
        return Err(Failure("FILE_CHANGED"));
    }
    let stored = File::open(temporary)
        .and_then(|file| pump(file, io::sink()))
        .map_err(|_| WRITE)?;
    if stored != written {
        return Err(Failure("OUTPUT_VERIFY_FAILED"));
    }
    Ok(written)
}

pub(crate) fn create_private(path: &Path) -> Result<File, Failure> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => Failure("OUTPUT_EXISTS"),
        _ => Failure("OUTPUT_WRITE_FAILED"),
    })
}

/// Genera el par de claves. El archivo es una identidad age estándar; devuelve la clave pública.
pub fn keygen(output: &Path) -> Result<String, Failure> {
    let identity = x25519::Identity::generate();
    let recipient = identity.to_public().to_string();
    let mut file = create_private(output)?;
    writeln!(
        file,
        "# Clave privada de recuperacion RabbitDLP. Guardala en la boveda, no en los equipos.\n# public key: {recipient}\n{}",
        identity.to_string().expose_secret()
    )
    .and_then(|()| file.sync_all())
    .map_err(|_| Failure("OUTPUT_WRITE_FAILED"))?;
    Ok(recipient)
}

pub fn load_identity(path: &Path) -> Result<x25519::Identity, Failure> {
    let text =
        fs::read_to_string(path).map_err(|_| Failure("IDENTITY_INVALID"))?;
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .and_then(|line| x25519::Identity::from_str(line).ok())
        .ok_or(Failure("IDENTITY_INVALID"))
}

pub fn open(
    path: &Path,
    identity: &Path,
    output: &Path,
) -> Result<(), Failure> {
    open_with(path, &[load_identity(identity)?], output)
}

/// Prueba cada identidad. En el solape de rotación basta con una de las vigentes.
pub fn open_with(
    path: &Path,
    identities: &[x25519::Identity],
    output: &Path,
) -> Result<(), Failure> {
    if identities.is_empty() {
        return Err(Failure("IDENTITY_INVALID"));
    }
    let source =
        File::open(path).map_err(|_| Failure("SOURCE_OPEN_FAILED"))?;
    let decryptor = Decryptor::new(BufReader::new(source))
        .map_err(|_| Failure("NOT_PROTECTED_FILE"))?;
    let reader = decryptor
        .decrypt(
            identities.iter().map(|identity| identity as &dyn age::Identity),
        )
        .map_err(|_| Failure("WRONG_KEY"))?;
    let mut file = create_private(output)?;
    // age autentica por bloques: un archivo manipulado falla aquí y no se deja una salida parcial.
    if pump(reader, &mut file).and_then(|_| file.sync_all()).is_err() {
        drop(file);
        let _ = fs::remove_file(output);
        return Err(Failure("DECRYPT_FAILED"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(data: &[u8]) -> String {
        hex(Sha256::new_with_prefix(data))
    }

    struct Setup {
        dir: tempfile::TempDir,
        key: PathBuf,
        recipient: String,
    }

    fn setup() -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("clave.txt");
        let recipient = keygen(&key).unwrap();
        Setup { dir, key, recipient }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "clave.txt")
            .collect();
        names.sort();
        names
    }

    #[test]
    fn encrypts_removes_plaintext_and_recovers() {
        for wipe in [false, true] {
            let s = setup();
            // Más de un bloque de age (64 KiB) y un nombre con espacios y tildes.
            let data = b"password=S1ntetica!\n".repeat(10_000);
            let path = s.dir.path().join("claves año 2026.txt");
            fs::write(&path, &data).unwrap();
            let done =
                protect_to(&path, &[s.recipient.clone()], &sha(&data), wipe)
                    .unwrap();
            assert_eq!(done.code, "ENCRYPTED");
            assert_eq!(names(s.dir.path()), ["claves año 2026.txt.rabbit"]);
            let sealed = s.dir.path().join("claves año 2026.txt.rabbit");
            let bytes = fs::read(&sealed).unwrap();
            assert_eq!(sha(&bytes), done.sha256);
            assert!(!bytes.windows(9).any(|w| w == b"S1ntetica"));
            let out = s.dir.path().join("out");
            open(&sealed, &s.key, &out).unwrap();
            assert_eq!(fs::read(out).unwrap(), data);
        }
    }

    #[test]
    fn changed_file_is_left_untouched() {
        let s = setup();
        let path = s.dir.path().join("a.txt");
        fs::write(&path, b"nuevo").unwrap();
        let failure =
            protect_to(&path, &[s.recipient.clone()], &sha(b"viejo"), true)
                .err();
        assert_eq!(failure, Some(Failure("FILE_CHANGED")));
        assert_eq!(names(s.dir.path()), ["a.txt"]);
        assert_eq!(fs::read(&path).unwrap(), b"nuevo");
    }

    #[test]
    fn never_replaces_a_previous_protected_copy() {
        let s = setup();
        let path = s.dir.path().join("a.txt");
        for _ in 0..2 {
            fs::write(&path, b"x").unwrap();
            protect_to(&path, &[s.recipient.clone()], &sha(b"x"), false)
                .unwrap();
        }
        assert_eq!(names(s.dir.path()), ["a.txt.2.rabbit", "a.txt.rabbit"]);
    }

    #[test]
    fn wrong_key_and_tampering_do_not_produce_output() {
        let s = setup();
        let path = s.dir.path().join("a.txt");
        fs::write(&path, b"secreto").unwrap();
        protect_to(&path, &[s.recipient.clone()], &sha(b"secreto"), false)
            .unwrap();
        let sealed = s.dir.path().join("a.txt.rabbit");
        let out = s.dir.path().join("out");
        let other = s.dir.path().join("otra.txt");
        keygen(&other).unwrap();
        assert_eq!(open(&sealed, &other, &out), Err(Failure("WRONG_KEY")));
        let mut bytes = fs::read(&sealed).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&sealed, bytes).unwrap();
        assert_eq!(
            open(&sealed, &s.key, &out),
            Err(Failure("DECRYPT_FAILED"))
        );
        assert!(!out.exists());
    }

    #[test]
    fn overlap_recipients_open_with_either_identity() {
        let s = setup();
        let other = s.dir.path().join("nueva.txt");
        let next = keygen(&other).unwrap();
        let path = s.dir.path().join("a.txt");
        fs::write(&path, b"secreto").unwrap();
        protect_to(
            &path,
            &[s.recipient.clone(), next],
            &sha(b"secreto"),
            false,
        )
        .unwrap();
        let sealed = s.dir.path().join("a.txt.rabbit");
        let first = s.dir.path().join("out-a");
        let second = s.dir.path().join("out-b");
        open(&sealed, &s.key, &first).unwrap();
        open(&sealed, &other, &second).unwrap();
        assert_eq!(fs::read(first).unwrap(), b"secreto");
        assert_eq!(fs::read(second).unwrap(), b"secreto");
    }

    #[test]
    fn invalid_recipient_never_touches_the_file() {
        let s = setup();
        let path = s.dir.path().join("a.txt");
        fs::write(&path, b"x").unwrap();
        let failure =
            protect_to(&path, &["age1noesunaclave".into()], &sha(b"x"), true)
                .err();
        assert_eq!(failure, Some(Failure("RECIPIENT_INVALID")));
        assert_eq!(fs::read(&path).unwrap(), b"x");
    }

    #[cfg(windows)]
    #[test]
    fn a_file_still_being_written_is_busy_and_read_only_is_handled() {
        let s = setup();
        let path = s.dir.path().join("a.txt");
        fs::write(&path, b"x").unwrap();
        let writer = OpenOptions::new().append(true).open(&path).unwrap();
        let failure =
            protect_to(&path, &[s.recipient.clone()], &sha(b"x"), false).err();
        assert_eq!(failure, Some(Failure("FILE_BUSY")));
        drop(writer);
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&path, permissions).unwrap();
        protect_to(&path, &[s.recipient.clone()], &sha(b"x"), true).unwrap();
        assert_eq!(names(s.dir.path()), ["a.txt.rabbit"]);
    }
}
