# SPDX-License-Identifier: GPL-3.0-or-later
"""Guard: no personal host paths or competition-material names in tracked files.

Absolute paths from a contributor's machine (``/home/<name>/...``,
``/Users/<name>/...``) leak their filesystem layout and break on every other
machine. Names of competition files (answer keys, team grading activities) do
not belong in a project whose README says not to use it for competitions.

Every tracked text file, and every tracked file *name*, is checked. A
legitimate hit goes in ``ALLOWED_SUBSTRINGS`` or ``ALLOWED_FILES`` below with a
comment saying why. Keep both lists short.
"""
from __future__ import annotations

import base64
import binascii
import gzip
import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from pkt_core import Lab, decode

REPO = Path(__file__).resolve().parent.parent

# Each pattern is written so that it does not match its own source text (the
# `[p]` style classes), which keeps this file from flagging itself.
PATTERNS: dict[str, re.Pattern[str]] = {
    "home directory path": re.compile(r"/home/[a-z]"),
    "macOS home directory path": re.compile(r"/Users/[A-Za-z]"),
    "personal mount point": re.compile(r"/mnt/old[p]c"),
    "personal user name": re.compile(r"sa[o]ria", re.IGNORECASE),
    "competition material name": re.compile(
        r"answer[_]key|apex\s*[d]efense|cyber[a]egis|cyber[p]atriot", re.IGNORECASE
    ),
}

# Placeholder text that is allowed wherever it appears.
ALLOWED_SUBSTRINGS = (
    "/home/you/",  # SKILL.md: a placeholder in an "env-var default" anti-example
)

# Whole files exempt from the check.
ALLOWED_FILES: set[str] = set()


def _tracked_files() -> list[str]:
    if shutil.which("git") is None or not (REPO / ".git").exists():
        pytest.skip("not a git checkout; nothing to scan")
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True
    ).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def _findings(name: str, text: str) -> list[str]:
    for allowed in ALLOWED_SUBSTRINGS:
        text = text.replace(allowed, "")
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pattern in PATTERNS.items():
            m = pattern.search(line)
            if m:
                hits.append(f"{name}:{lineno}: {label}: {m.group(0)!r}")
    return hits


def test_no_private_paths_or_competition_names_in_tracked_files() -> None:
    hits: list[str] = []
    for rel in _tracked_files():
        hits += _findings(f"<file name> {rel}", rel)
        if rel in ALLOWED_FILES:
            continue
        path = REPO / rel
        if not path.is_file():  # deleted in the work tree but still in the index
            continue
        data = path.read_bytes()
        if b"\0" in data[:8192]:  # binary (.pkt/.pka are ciphertext)
            continue
        hits += _findings(rel, data.decode("utf-8", errors="replace"))
    assert not hits, (
        "personal paths or competition-material names in tracked files "
        "(replace them with placeholders such as <corpus>/... or <local-dir>/..., "
        "or allowlist them in tests/test_no_private_paths.py with a reason):\n"
        + "\n".join(hits)
    )


def test_allowlisted_files_still_exist() -> None:
    """A stale allowlist entry would silently exempt a re-added file."""
    tracked = set(_tracked_files())
    assert ALLOWED_FILES <= tracked, sorted(ALLOWED_FILES - tracked)


@pytest.mark.parametrize(
    "line",
    [
        "see /home/" + "alice/project",
        "open /Users/" + "Bob/Desktop/lab.pkt",
        "mounted at /mnt/old" + "pc",
        "ip domain-name cyber" + "patriot.local",
        "Apex" + "Defense_Answer" + "_Key.pkt",
    ],
)
def test_patterns_catch_examples(line: str) -> None:
    assert _findings("x", line)


def test_placeholders_pass() -> None:
    assert not _findings("x", 'os.environ.get("PKT_TOOLKIT", "/home/you/...")')
    assert not _findings("x", "<corpus>/recovered/S05.pkt and /home/<user>/checkout")


def _assert_clean_container_xml(label: str, xml_bytes: bytes) -> None:
    xml_text = xml_bytes.decode("utf-8", errors="replace")
    assert not _findings(label, xml_text)

    root = ET.fromstring(xml_bytes)
    assert not root.findall(".//RECENT_FILES/FILE"), f"{label}: unexpected RECENT_FILES"
    assert not root.findall(".//COMMAND_LOGS/LOG_ENTRY"), f"{label}: unexpected COMMAND_LOGS"
    for fp_el in root.findall(".//SCRIPT_MODULE/FILE_PATH"):
        fp = (fp_el.text or "").strip()
        assert not fp or fp.startswith("../extensions/"), (
            f"{label}: unexpected script module path {fp!r}"
        )
    for ds in root.findall(".//DATA_STORE"):
        raw = "".join((ds.findtext("CONTENT") or "").split())
        if not raw:
            continue
        try:
            decoded = base64.b64decode(raw, validate=True).decode("utf-8", errors="replace")
        except binascii.Error:
            continue
        ds_id = ds.findtext("ID") or "<unknown>"
        assert not _findings(f"{label} <DATA_STORE {ds_id}>", decoded)
        assert "SENTINEL" + " SKY" not in decoded
        assert "ANSWER" + "-KEY" not in decoded


def test_decoded_containers_have_no_private_paths_or_leaked_metadata() -> None:
    containers = [p for p in _tracked_files() if p.endswith((".pkt", ".pka"))]
    assert containers, "expected at least one tracked .pkt/.pka container"
    for rel in containers:
        _assert_clean_container_xml(f"<decoded> {rel}", decode(REPO / rel).xml)


def test_fresh_lab_save_leaks_no_private_paths(tmp_path: Path) -> None:
    lab_default = Lab()
    out_default = tmp_path / "default.pkt"
    lab_default.save(out_default)
    _assert_clean_container_xml("<Lab.save default>", decode(out_default).xml)

    lab_pruned = Lab()
    lab_pruned.prune_seed_devices()
    out_pruned = tmp_path / "pruned.pkt"
    lab_pruned.save(out_pruned)
    _assert_clean_container_xml("<Lab.save pruned>", decode(out_pruned).xml)


def test_device_shapes_has_no_private_paths_or_competition_names() -> None:
    """Gzipped scoring shapes are skipped by the plain-text scan; scan them explicitly."""
    path = REPO / "tools" / "device_shapes.json"
    raw = path.read_bytes()
    payload = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
    text = payload.decode("utf-8", errors="replace")
    parsed = json.loads(text)
    assert isinstance(parsed, dict) and parsed.get("models")
    hits = _findings("tools/device_shapes.json", text)
    assert not hits, "\n".join(hits[:25])


def test_bundled_device_templates_have_no_private_paths_or_leaked_metadata() -> None:
    """Decompress every base64+gzip template block in bundled device_templates.json."""
    path = REPO / "src" / "pkt_core" / "data" / "device_templates.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    hits: list[str] = []
    for section in ("models", "modules"):
        entries = data.get(section, {})
        assert isinstance(entries, dict)
        for name, encoded in entries.items():
            raw = base64.b64decode(encoded)
            xml_bytes = gzip.decompress(raw) if data.get("gz") else raw
            xml_text = xml_bytes.decode("utf-8", errors="replace")
            hits += _findings(f"device_templates.json:{section}[{name}]", xml_text)
            assert "<RECENT_FILES><FILE>" not in xml_text, f"{section}[{name}]: RECENT_FILES"
            assert "<COMMAND_LOGS><LOG_ENTRY>" not in xml_text, f"{section}[{name}]: COMMAND_LOGS"
    assert not hits, "\n".join(hits[:25])


def test_activity_skeleton_has_no_private_paths_or_stale_state() -> None:
    """Activity skeleton must pass container hygiene and carry no stale donor state."""
    path = REPO / "tools" / "activity_skeleton.xml"
    xml_bytes = path.read_bytes()
    _assert_clean_container_xml("tools/activity_skeleton.xml", xml_bytes)

    root = ET.fromstring(xml_bytes)
    act = root.find(".//ACTIVITY")
    assert act is not None, "activity_skeleton.xml missing <ACTIVITY>"
    countdown_left = int(act.get("COUNTDOWNLEFT") or "0")
    assert countdown_left >= 0, f"negative COUNTDOWNLEFT: {countdown_left}"
    assert (act.get("ELAPSED") or "0") == "0", f"non-zero ELAPSED: {act.get('ELAPSED')!r}"

    for node in root.findall(".//LOCKINGTREE//NODE"):
        if node.findtext("ID") == "Existing Devices":
            stale = [child.findtext("ID") for child in node.findall("NODE")]
            assert not stale, f"stale donor devices in LOCKINGTREE: {stale}"
            break
    else:
        pytest.fail("activity_skeleton.xml missing LOCKINGTREE Existing Devices node")

