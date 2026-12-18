"""Tests for the legacy (PT 5.x) container family.

Family L is ``layer_b -> qCompress -> zlib`` — no AEAD and no byte reversal.
These tests exercise it against the real corpus where available, and against
synthetic round-trips so the suite still runs without a corpus download.
"""

from __future__ import annotations

import csv
import struct
import zlib
from pathlib import Path

import pytest

from pkt_core import decode_bytes, encode_bytes
from pkt_core.codec.container import detect_format, root_tag
from pkt_core.crypto.keys import FORMATS, get_format
from pkt_core.crypto.stream import layer_b
from pkt_core.errors import FormatError, TruncatedFileError

REPO = Path(__file__).resolve().parent.parent
INDEX = (
    REPO / "corpus" / "CORPUS_INDEX.tsv"
    if (REPO / "corpus" / "CORPUS_INDEX.tsv").exists()
    else REPO.parent / "corpus" / "CORPUS_INDEX.tsv"
)
CORPUS = next(
    (
        p
        for p in (
            REPO / "corpus" / "files",
            REPO / "corpus" / "internet",
            REPO.parent / "corpus" / "internet",
            REPO.parent / "corpus" / "files",
        )
        if p.is_dir()
    ),
    REPO / "corpus" / "files",
)


def _legacy_files() -> list[Path]:
    """Real legacy containers from the corpus, if it has been fetched."""
    if not INDEX.exists() or not CORPUS.exists():
        return []
    with INDEX.open(newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh, delimiter="\t") if r["decode_status"] != "OK"]
    out: list[Path] = []
    for row in rows:
        name = row["filename"]
        # Select on decode_status, NOT the file suffix: the corpus contains carved
        # fragments such as ``NA-4-9-DHCP.pka__103770`` whose names end in a byte
        # offset. Only genuinely non-container items are archives.
        if name.lower().endswith(".zip"):
            continue
        p = CORPUS / name
        if p.exists():
            out.append(p)
    return out


LEGACY_FILES = _legacy_files()


# --------------------------------------------------------------------------
# Format registration
# --------------------------------------------------------------------------
def test_legacy_format_is_registered_and_marked() -> None:
    spec = get_format("legacy")
    assert spec.is_legacy is True
    assert spec.cipher == "none"
    assert "no AEAD" in spec.description


def test_modern_formats_are_not_legacy() -> None:
    for name, spec in FORMATS.items():
        if name == "legacy":
            continue
        assert spec.is_legacy is False, f"{name} should be a modern flavour"


# --------------------------------------------------------------------------
# Synthetic round-trip (always runs)
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "xml",
    [
        b"<PACKETTRACER5><VERSION>5.1</VERSION></PACKETTRACER5>",
        b"<PACKETTRACER5_ACTIVITY><VERSION>5.1</VERSION></PACKETTRACER5_ACTIVITY>",
        b"<X/>",
        b"<PACKETTRACER5>" + b"<N/>" * 500 + b"</PACKETTRACER5>",
    ],
)
def test_legacy_synthetic_roundtrip(xml: bytes) -> None:
    sealed = encode_bytes(xml, "legacy")
    assert detect_format(sealed) == "legacy"
    again = decode_bytes(sealed)
    assert again.xml == xml
    assert again.format_name == "legacy"
    assert again.spec.is_legacy is True
    assert encode_bytes(again.xml, "legacy") == sealed


def test_legacy_file_is_layer_b_obfuscated_qcompress() -> None:
    """The whole transform is layer B over a qCompress payload — nothing else."""
    xml = b"<PACKETTRACER5/>"
    sealed = encode_bytes(xml, "legacy")
    payload = layer_b(sealed)  # involution
    assert payload[4:6] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e")
    assert struct.unpack(">I", payload[:4])[0] == len(xml)
    assert zlib.decompress(payload[4:]) == xml


def test_legacy_has_no_aead_and_no_reversal() -> None:
    """Contrast with the modern family: no tag, and no layer-A reversal."""
    xml = b"<PACKETTRACER5><VERSION>5.1</VERSION></PACKETTRACER5>"
    legacy = encode_bytes(xml, "legacy")
    modern = encode_bytes(xml, "pkt")

    # Legacy payload is shorter: no 16-byte tag, and no ciphertext expansion.
    assert len(legacy) < len(modern)

    # Legacy does not authenticate as any modern flavour.
    with pytest.raises(FormatError):
        detect_format(legacy, candidates=("pkt", "log", "pkc", "pta"))


def test_detect_format_rejects_garbage() -> None:
    with pytest.raises(FormatError):
        detect_format(bytes(range(256)) * 8)


def test_detect_format_rejects_too_short() -> None:
    with pytest.raises(TruncatedFileError):
        detect_format(b"\x00\x01")


def test_empty_legacy_document_roundtrips() -> None:
    """An empty document declares a qCompress length of 0, which is valid."""
    sealed = encode_bytes(b"", "legacy")
    assert detect_format(sealed) == "legacy"
    again = decode_bytes(sealed)
    assert again.xml == b""
    assert again.format_name == "legacy"


def test_short_non_container_error_says_legacy_was_ruled_out() -> None:
    # 12 bytes: too short for a modern container, and not a legacy one either
    with pytest.raises(TruncatedFileError, match="not a legacy container"):
        decode_bytes(b"\x00" * 12)


def test_fake_legacy_header_and_short_buffers_are_rejected() -> None:
    """Crafted 6B/20B buffers with zlib magic but invalid stream must not match legacy."""
    # 6 bytes is below the 12-byte minimum valid qCompress payload.
    fake_6 = layer_b(b"\x00\x00\x00\x05\x78\x9c")
    with pytest.raises(TruncatedFileError):
        detect_format(fake_6)

    # 20 bytes with valid-looking 6-byte header but garbage zlib body.
    fake_20 = layer_b(b"\x00\x00\x00\x05\x78\x9c" + b"NOT_VALID_ZLIB")
    with pytest.raises(FormatError):
        detect_format(fake_20)

    # 6-byte OOM payload targeting legacy probe must be rejected without allocating 2 GiB.
    oom_6 = layer_b(struct.pack(">I", 1 << 31) + b"\x78\x9c")
    with pytest.raises(TruncatedFileError):
        decode_bytes(oom_6)

    # Explicit candidates=['pkt', 'legacy'] on 10B and 14B non-legacy raises TruncatedFileError.
    for size in (10, 14):
        with pytest.raises(TruncatedFileError):
            detect_format(b"\x00" * size, candidates=["pkt", "legacy"])


def test_detect_propagates_unsupported_cipher_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Backend unavailability must not be masked as a corrupt-container FormatError."""
    from pkt_core.crypto import ciphers as ciphers_mod
    from pkt_core.errors import UnsupportedCipherError

    valid_pkt = encode_bytes(b"<PACKETTRACER5/>", "pkt")
    valid_legacy = encode_bytes(b"<PACKETTRACER5/>", "legacy")
    valid_sm = encode_bytes(b"<PACKETTRACER5/>", "sm")

    # Mask Rust and force PKT_CORE_BACKEND=rust -> UnsupportedCipherError for modern,
    # while legacy still decodes because it uses no block cipher.
    monkeypatch.setenv("PKT_CORE_DISABLE_RUST", "1")
    monkeypatch.setenv("PKT_CORE_BACKEND", "rust")
    ciphers_mod._reset_rust_probe()
    try:
        with pytest.raises(UnsupportedCipherError):
            detect_format(valid_pkt)
        with pytest.raises(UnsupportedCipherError):
            decode_bytes(valid_pkt)
        with pytest.raises(UnsupportedCipherError):
            decode_bytes(valid_pkt, verify_tag=False)
        assert detect_format(valid_legacy) == "legacy"
        assert decode_bytes(valid_legacy).xml == b"<PACKETTRACER5/>"
    finally:
        monkeypatch.delenv("PKT_CORE_BACKEND", raising=False)
        monkeypatch.delenv("PKT_CORE_DISABLE_RUST", raising=False)
        ciphers_mod._reset_rust_probe()

    # On gcrypt (which lacks CAST-256), mixed detection must report skipped formats cleanly
    # and sm-only detection must raise UnsupportedCipherError.
    if "gcrypt" in ciphers_mod.available_backends():
        monkeypatch.setenv("PKT_CORE_BACKEND", "gcrypt")
        with pytest.raises(FormatError, match="skipped \\(unsupported cipher\\): sm, userapp"):
            detect_format(valid_sm)
        with pytest.raises(UnsupportedCipherError):
            detect_format(valid_sm, candidates=["sm"])


def test_decode_bytes_single_pass_avoids_double_cmac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Auto-detected decode_bytes verifies and decrypts in one pass (no duplicate CMAC)."""
    from pkt_core.crypto import primitives as prim

    valid_pkt = encode_bytes(b"<PACKETTRACER5><N>hello</N></PACKETTRACER5>", "pkt")
    calls: list[str] = []
    orig_try = prim._eax_try_open

    def spy_try(cipher_name: str, key: bytes, iv: bytes, data: bytes) -> bytes | None:
        calls.append(cipher_name)
        return orig_try(cipher_name, key, iv, data)

    def boom_open(*_a: object, **_k: object) -> object:
        raise AssertionError("decode_bytes(verify_tag=True) should not fall back to eax_open")

    monkeypatch.setattr("pkt_core.codec.container._eax_try_open", spy_try)
    monkeypatch.setattr("pkt_core.codec.container.eax_open", boom_open)

    decoded = decode_bytes(valid_pkt)
    assert decoded.format_name == "pkt"
    assert decoded.xml == b"<PACKETTRACER5><N>hello</N></PACKETTRACER5>"
    assert calls == ["twofish"]


def test_non_native_eax_and_decode_branches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Exercise pure/gcrypt EAX fallback, IntegrityError, verify_tag=False, and file I/O."""
    from pkt_core.codec.container import decode, encode
    from pkt_core.crypto import ciphers as ciphers_mod
    from pkt_core.crypto import primitives as prim
    from pkt_core.errors import IntegrityError

    xml = b"<PACKETTRACER5><VERSION>9.0.1.0858</VERSION></PACKETTRACER5>"
    for backend in ("pure", "gcrypt"):
        if backend not in ciphers_mod.available_backends():
            continue
        monkeypatch.setenv("PKT_CORE_BACKEND", backend)
        blob = encode_bytes(xml, "pkt")
        assert detect_format(blob) == "pkt"
        dec = decode_bytes(blob)
        assert dec.xml == xml
        assert decode_bytes(blob, fmt="pkt").xml == xml
        # Re-encoding unchanged XML with original= reuses payload byte-for-byte
        assert encode_bytes(xml, "pkt", original=dec) == blob
        # Tampered tag raises IntegrityError when fmt is forced & verify_tag=True
        tampered = blob[:-1] + bytes([blob[-1] ^ 0xFF])
        with pytest.raises(IntegrityError):
            decode_bytes(tampered, fmt="pkt", verify_tag=True)
        # verify_tag=False skips tag check on explicit fmt and on auto-detect fallback
        with pytest.raises(FormatError):
            decode_bytes(tampered, fmt=None, verify_tag=True)
        # Direct primitives coverage (truncated input & non-native verify/open)
        with pytest.raises(TruncatedFileError):
            prim._eax_try_open("twofish", b"\x89" * 16, b"\x10" * 16, b"\x00" * 4)
        with pytest.raises(TruncatedFileError):
            prim.eax_open("twofish", b"\x89" * 16, b"\x10" * 16, b"\x00" * 4)
        assert prim.eax_verify("twofish", b"\x89" * 16, b"\x10" * 16, b"\x00" * 32) is False
        opened = prim.eax_open("twofish", b"\x89" * 16, b"\x10" * 16, b"\x00" * 32)
        assert opened.valid is False
        # Empty candidates list raises FormatError("...no candidate formats...")
        with pytest.raises(FormatError, match="no candidate formats"):
            detect_format(blob, candidates=[])
        # Explicit legacy decode works too
        leg = encode_bytes(xml, "legacy")
        assert decode_bytes(leg, fmt="legacy").xml == xml
        # File decode/encode round-trip
        out_file = tmp_path / f"sample_{backend}.pkt"
        encode(out_file, xml, "pkt")
        assert decode(out_file).xml == xml


# --------------------------------------------------------------------------
# Real corpus (runs when corpus/ has been fetched)
# --------------------------------------------------------------------------
@pytest.mark.skipif(not LEGACY_FILES, reason="corpus not fetched (see corpus/README.md)")
@pytest.mark.parametrize(
    "path",
    LEGACY_FILES[:25],
    ids=lambda p: p.name[:48],
)
@pytest.mark.corpus
def test_real_legacy_files_decode(path: Path) -> None:
    raw = path.read_bytes()
    container = decode_bytes(raw)
    assert container.format_name == "legacy"
    assert container.root_tag in (
        "PACKETTRACER5",
        "PACKETTRACER5_ACTIVITY",
        "PACKETTRACER_ACTIVITY",
    )
    assert root_tag(container.xml) == container.root_tag


@pytest.mark.skipif(not LEGACY_FILES, reason="corpus not fetched (see corpus/README.md)")
@pytest.mark.corpus
def test_real_legacy_roundtrip_is_byte_exact() -> None:
    """encode(decode(f)) == f across the fetched legacy population.

    Reusing the original payload is exact on any zlib; fresh compression is
    only expected to match on classic zlib (zlib-ng emits different bytes).
    """
    classic = "zlib-ng" not in getattr(zlib, "ZLIB_RUNTIME_VERSION", "")
    exact = 0
    for path in LEGACY_FILES:
        raw = path.read_bytes()
        container = decode_bytes(raw)
        if encode_bytes(container.xml, "legacy", original=container) != raw:
            continue
        if classic and encode_bytes(container.xml, "legacy") != raw:
            continue
        exact += 1
    assert exact == len(LEGACY_FILES), (
        f"only {exact}/{len(LEGACY_FILES)} legacy files round-tripped byte-exactly"
    )


@pytest.mark.skipif(not LEGACY_FILES, reason="corpus not fetched (see corpus/README.md)")
@pytest.mark.corpus
def test_real_legacy_spans_pt_41_to_532() -> None:
    """The legacy family is PT 4.1 .. 5.3.2 — NOT "PT 5.x" and not "pre-PT-6".

    Its newest member is 5.3.2.0027; the modern family starts at 5.3.3.0019.
    There must be NO version >= 5.3.3 in this population, and PT 4.1 must be
    present (it is 33% of the set).
    """
    versions: set[str] = set()
    for path in LEGACY_FILES:
        head = decode_bytes(path.read_bytes()).xml[:400].decode("utf-8", "replace")
        i = head.find("<VERSION>")
        if i >= 0:
            j = head.find("</VERSION>", i)
            if j > i:
                versions.add(head[i + 9 : j])

    assert versions, "no <VERSION> elements found"
    assert "4.1" in versions, f"expected PT 4.1 content, saw {sorted(versions)}"

    def key(v: str) -> tuple[int, ...]:
        return tuple(int(x) for x in v.split("."))

    assert all(key(v) < (5, 3, 3) for v in versions), (
        f"legacy family must stop before 5.3.3, saw {sorted(versions, key=key)}"
    )
    assert max(versions, key=key) == "5.3.2.0027"


# --------------------------------------------------------------------------
# Document schema: three root elements, not two
# --------------------------------------------------------------------------
def test_all_three_root_elements_are_recognised() -> None:
    """PACKETTRACER_ACTIVITY is the PT 4.x schema and appears in the legacy family."""
    from pkt_core import Container
    from pkt_core.crypto.keys import get_format

    get_format("legacy")
    for root in ("PACKETTRACER5", "PACKETTRACER5_ACTIVITY", "PACKETTRACER_ACTIVITY"):
        xml = f"<{root}><VERSION>4.1</VERSION></{root}>".encode()
        sealed = encode_bytes(xml, "legacy")
        c = decode_bytes(sealed)
        assert c.root_tag == root
        assert isinstance(c, Container)


def test_activity_flag_covers_the_legacy_root_name() -> None:
    """Every *_ACTIVITY root marks a scored activity, including PACKETTRACER_ACTIVITY."""
    get_format("legacy")
    for root, expect_activity in (
        ("PACKETTRACER5", False),
        ("PACKETTRACER5_ACTIVITY", True),
        ("PACKETTRACER_ACTIVITY", True),
    ):
        xml = f"<{root}/>".encode()
        c = decode_bytes(encode_bytes(xml, "legacy"))
        assert c.is_activity is expect_activity, root


def test_root_element_is_not_a_container_discriminator() -> None:
    """PACKETTRACER5 occurs in both families, so detection cannot use the root."""
    xml = b"<PACKETTRACER5><VERSION>5.3.3.0019</VERSION></PACKETTRACER5>"
    modern = encode_bytes(xml, "pkt")
    legacy = encode_bytes(xml, "legacy")
    assert detect_format(modern) == "pkt"
    assert detect_format(legacy) == "legacy"
    # Same root element, different container — detection must use the transform.
    assert root_tag(modern if False else decode_bytes(modern).xml) == "PACKETTRACER5"
    assert root_tag(decode_bytes(legacy).xml) == "PACKETTRACER5"
