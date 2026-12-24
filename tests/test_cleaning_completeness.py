"""Every case hides a marker where a cleaner used to miss it. "Everything" must remove it or refuse."""
from __future__ import annotations

import struct
import wave
import zipfile
from pathlib import Path

import pytest

from databreaker.engine import clean_file, scan_file
from databreaker.models import CleanMode, NormalizationProfile

MARK = b"SECRET-OWNER-42"


def clean(path: Path, mode=CleanMode.EVERYTHING):
    result = clean_file(path, path.parent, mode, NormalizationProfile.GENERIC)
    return result, Path(result.output_path).read_bytes()


def box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + kind + body


def seg(marker: int, body: bytes) -> bytes:
    return bytes([0xFF, marker]) + struct.pack(">H", len(body) + 2) + body


SOS = seg(0xDA, b"\x01\x01\x00\x00\x3f\x00")
SCAN = b"\x11\xff\x00\x22\xff\xd0\x33"
EOI = b"\xff\xd9"


@pytest.mark.parametrize("mode", [CleanMode.SAFE, CleanMode.EVERYTHING])
@pytest.mark.parametrize(
    "body",
    [
        seg(0xFE, MARK) + SOS + SCAN + EOI,
        SOS + SCAN + EOI + b"\xff\xd8" + seg(0xE1, b"Exif\x00\x00" + MARK) + SOS + SCAN + EOI,
        SOS + SCAN + seg(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + MARK) + SOS + SCAN + EOI,
    ],
    ids=["comment", "appended-image", "metadata-between-scans"],
)
def test_jpeg_hiding_places(tmp_path: Path, body: bytes, mode: CleanMode):
    path = tmp_path / "a.jpg"
    path.write_bytes(b"\xff\xd8" + body)
    result, out = clean(path, mode)
    assert MARK not in out
    assert SOS + SCAN in out and out.endswith(EOI)
    assert result.original.identity.content_sha256 == result.sanitized.identity.content_sha256


def test_jpeg_unknown_app2_is_reported_and_removed(tmp_path: Path):
    path = tmp_path / "a.jpg"
    path.write_bytes(b"\xff\xd8" + seg(0xE2, b"VENDOR" + MARK) + SOS + SCAN + EOI)
    assert any("APP2" in f.raw_name for f in scan_file(path).findings)
    assert MARK not in clean(path)[1]


def test_svg_title_and_description(tmp_path: Path):
    path = tmp_path / "a.svg"
    path.write_bytes(b'<svg xmlns="http://www.w3.org/2000/svg"><title>' + MARK + b"</title><g><desc>" + MARK + b'</desc><path d="M0 0"/></g></svg>')
    result, out = clean(path)
    assert MARK not in out and b"M0 0" in out
    assert MARK in clean(path, CleanMode.SAFE)[1]


CORE = b'<c:coreProperties xmlns:c="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>' + MARK + b"</dc:creator></c:coreProperties>"
RELS = b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="t" Target="word/document.xml"/><Relationship Id="r2" Type="th" Target="docProps/thumbnail.jpeg"/></Relationships>'


def docx(path: Path, extra: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        z.writestr("_rels/.rels", RELS)
        z.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">Hello</w:document>')
        for name, data in extra.items():
            z.writestr(name, data)
    return path


def test_ooxml_hiding_places(tmp_path: Path):
    custom = b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"><property fmtid="x" pid="2" name="' + MARK + b'"><v>' + MARK + b"</v></property></Properties>"
    path = docx(tmp_path / "a.docx", {
        "docProps/custom.xml": custom,
        "docProps/thumbnail.jpeg": MARK,
        "package/services/metadata/core-properties/1.psmdcp": CORE,
        "DocProps/Core.xml": CORE,
    })
    result, _ = clean(path)
    with zipfile.ZipFile(result.output_path) as z:
        assert all(MARK not in z.read(n) for n in z.namelist())
        assert "docProps/thumbnail.jpeg" not in z.namelist()
        assert b"thumbnail" not in z.read("_rels/.rels") and b"word/document.xml" in z.read("_rels/.rels")
        assert b"Hello" in z.read("word/document.xml")
    assert result.validation_ok
    assert not any("Primary-content hash changed" in w for w in result.warnings)


def test_ooxml_malformed_properties_are_refused(tmp_path: Path):
    path = docx(tmp_path / "a.docx", {"docProps/core.xml": CORE[:-5]})
    for mode in CleanMode:
        with pytest.raises(ValueError, match="malformed"):
            clean(path, mode)
        assert not (tmp_path / "a.databreaker.docx").exists()


def test_ooxml_properties_bomb_is_refused(tmp_path: Path):
    path = docx(tmp_path / "a.docx", {"docProps/app.xml": b"<P>" + b"<a/>" * 1_000_000 + b"</P>"})
    with pytest.raises(ValueError, match="size limit"):
        scan_file(path)


def test_ooxml_safe_mode_removes_company_and_manager(tmp_path: Path):
    path = docx(tmp_path / "a.docx", {"docProps/app.xml": b"<P><Company>" + MARK + b"</Company><Manager>" + MARK + b"</Manager><Pages>3</Pages></P>"})
    result, _ = clean(path, CleanMode.SAFE)
    with zipfile.ZipFile(result.output_path) as z:
        assert MARK not in z.read("docProps/app.xml") and b">3<" in z.read("docProps/app.xml")


def test_ooxml_comment_authors_are_reported(tmp_path: Path):
    path = docx(tmp_path / "a.docx", {"word/people.xml": b"<p>" + MARK + b"</p>"})
    assert any(f.name == "Comment and revision authors" for f in scan_file(path).findings)


def test_pdf_author_is_removed(tmp_path: Path):
    from pypdf import PdfWriter
    path = tmp_path / "a.pdf"
    writer = PdfWriter()
    writer.add_blank_page(10, 10)
    writer.add_metadata({"/Author": MARK.decode(), "/Custom": MARK.decode()})
    writer.write(path)
    result, out = clean(path)
    assert MARK not in out and result.validation_ok


def wav(path: Path, extra: bytes) -> Path:
    with wave.open(str(path), "wb") as f:
        f.setnchannels(1); f.setsampwidth(2); f.setframerate(8000); f.writeframes(b"\x01\x02" * 50)
    data = path.read_bytes() + extra
    path.write_bytes(data[:4] + struct.pack("<I", len(data) - 8) + data[8:])
    return path


def test_wav_info_and_broadcast_chunks(tmp_path: Path):
    info = b"INFOIART" + struct.pack("<I", len(MARK) + 1) + MARK + b"\x00"
    path = wav(tmp_path / "a.wav", b"LIST" + struct.pack("<I", len(info)) + info + b"bext" + struct.pack("<I", len(MARK)) + MARK + b"\x00")
    assert len([f for f in scan_file(path).findings if f.source == "WAV chunk"]) == 2
    result, out = clean(path)
    assert MARK not in out and result.validation_ok
    with wave.open(result.output_path) as f:
        assert f.readframes(50) == b"\x01\x02" * 50


GPS = b"+37.3349-122.0090/"
MVHD = box(b"mvhd", bytes(12) + struct.pack(">II", 1000, 1000) + bytes(80))
KEYS = box(b"hdlr", bytes(8) + b"mdta" + bytes(13)) + box(b"keys", bytes(4) + struct.pack(">I", 1) + box(b"mdta", b"com.apple.quicktime.location.ISO6709")) + box(b"ilst", box(b"\0\0\0\1", box(b"data", struct.pack(">II", 1, 0) + GPS)))


@pytest.mark.parametrize("mode", [CleanMode.SAFE, CleanMode.EVERYTHING])
@pytest.mark.parametrize(
    "inner",
    [
        box(b"udta", box(b"\xa9xyz", struct.pack(">HH", len(GPS), 0x15C7) + GPS)),
        box(b"udta", box(b"loci", bytes(6) + GPS)),
        box(b"meta", KEYS),
        box(b"meta", bytes(4) + KEYS),
    ],
    ids=["android-xyz", "3gpp-loci", "iphone-keys", "iso-meta-keys"],
)
def test_video_location(tmp_path: Path, inner: bytes, mode: CleanMode):
    path = tmp_path / "a.mov"
    path.write_bytes(box(b"ftyp", b"qt  \0\0\0\0qt  ") + box(b"moov", MVHD + inner) + box(b"mdat", b"frame" * 20))
    result, out = clean(path, mode)
    assert GPS not in out and b"frame" * 20 in out and MVHD in out
    assert len(out) == path.stat().st_size, "offsets into the media data must not move"
    assert result.validation_ok
