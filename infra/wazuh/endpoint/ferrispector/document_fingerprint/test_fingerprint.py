import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from xml.sax.saxutils import escape
from zipfile import ZIP_DEFLATED, ZipFile

from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

import fingerprint

PROGRAM = Path(fingerprint.__file__)
WORD_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
CONTENT_TYPES = """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Override PartName="/word/document.xml"
ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""


def make_pdf(path: Path, lines: list[str], *, password: str | None = None) -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({
            NameObject("/F1"): DictionaryObject({
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
                NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
            }),
        }),
    })
    text = b" ".join(b"(" + line.encode("cp1252") + b") Tj T*" for line in lines)
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 14 TL 54 720 Td " + text + b" ET")
    page.replace_contents(stream)
    if password:
        writer.encrypt(password)
    writer.write(path)


def make_docx(path: Path, paragraphs: list[list[str]]) -> None:
    def paragraph(runs: list[str]) -> str:
        text_runs = "".join(f'<w:r><w:t xml:space="preserve">{escape(run)}</w:t></w:r>' for run in runs)
        return f"<w:p>{text_runs}</w:p>"

    body = "".join(paragraph(runs) for runs in paragraphs)
    with ZipFile(path, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", CONTENT_TYPES)
        archive.writestr("word/document.xml", f'<w:document xmlns:w="{WORD_NS}"><w:body>{body}</w:body></w:document>')


class DocumentFingerprintTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def test_text_survives_conversion_and_renaming(self):
        pdf = self.directory / "politica.pdf"
        converted = self.directory / "otro-nombre.bin"
        make_pdf(pdf, ["Política   salarial", "Revisión anual por área."])
        make_docx(converted, [["POLI\u0301TICA ", "SALARIAL"], ["Revisión anual por área."]])

        result = fingerprint.content_fingerprint(pdf)
        self.assertRegex(result, r"^text-v1:[0-9a-f]{64}$")
        self.assertEqual(result, fingerprint.content_fingerprint(converted))
        self.assertNotEqual(pdf.read_bytes(), converted.read_bytes())

    def test_different_document_text_produces_a_distinct_fingerprint(self):
        first = self.directory / "primero.docx"
        second = self.directory / "segundo.docx"
        make_docx(first, [["Presupuesto del trimestre: 125."]])
        make_docx(second, [["Presupuesto del trimestre: 150."]])
        self.assertNotEqual(fingerprint.content_fingerprint(first), fingerprint.content_fingerprint(second))

    def test_pdf_without_text_reports_no_text(self):
        path = self.directory / "blanco.pdf"
        make_pdf(path, [])
        with self.assertRaisesRegex(fingerprint.Unfingerprintable, "^no_text$"):
            fingerprint.content_fingerprint(path)

    def test_encrypted_document_is_explicitly_unavailable(self):
        path = self.directory / "cifrado.pdf"
        make_pdf(path, ["Texto de prueba"], password="fixture")
        with self.assertRaisesRegex(fingerprint.Unfingerprintable, "^encrypted_document$"):
            fingerprint.content_fingerprint(path)

    def test_file_limit_is_applied_to_bytes(self):
        path = self.directory / "grande.pdf"
        with path.open("wb") as stream:
            stream.truncate(fingerprint.MAX_FILE_BYTES + 1)
        with self.assertRaisesRegex(fingerprint.Unfingerprintable, "^limit_exceeded$"):
            fingerprint.content_fingerprint(path)

    def test_expanded_docx_body_limit(self):
        path = self.directory / "grande.docx"
        make_docx(path, [["a" * fingerprint.MAX_XML_BYTES]])
        with self.assertRaisesRegex(fingerprint.Unfingerprintable, "^limit_exceeded$"):
            fingerprint.content_fingerprint(path)

    def test_unrelated_zip_is_unsupported(self):
        path = self.directory / "sobre.zip"
        with ZipFile(path, "w") as archive:
            archive.writestr("nota.txt", "Texto de prueba")
        with self.assertRaisesRegex(fingerprint.Unfingerprintable, "^unsupported_format$"):
            fingerprint.content_fingerprint(path)

    def test_command_emits_only_fingerprint_or_stable_error(self):
        path = self.directory / "archivo con espacios.pdf"
        make_pdf(path, ["Texto reservado ficticio"])
        result = self.run_command(path)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"fingerprint": fingerprint.content_fingerprint(path)})
        self.assertEqual(result.stderr, "")

        path.write_bytes(b"%PDF-malformado con texto ficticio")
        result = self.run_command(path)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout), {"error": "invalid_document"})
        self.assertEqual(result.stderr, "")

    def run_command(self, path: Path):
        return subprocess.run([sys.executable, str(PROGRAM), str(path)], capture_output=True, text=True, timeout=20)


if __name__ == "__main__":
    unittest.main()
