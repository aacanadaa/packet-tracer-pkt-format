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

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

# Each pattern is written so that it does not match its own source text (the
# `[p]` style classes), which keeps this file from flagging itself.
PATTERNS: dict[str, re.Pattern[str]] = {
    "home directory path": re.compile(r"/home/[a-z]"),
    "macOS home directory path": re.compile(r"/Users/[A-Za-z]"),
    "personal mount point": re.compile(r"/mnt/old[p]c"),
    "personal user name": re.compile(r"sa[o]ria", re.IGNORECASE),
    "competition material name": re.compile(
        r"answer[_]key|apex[d]efense|cyber[a]egis|cyber[p]atriot", re.IGNORECASE
    ),
}

# Placeholder text that is allowed wherever it appears.
ALLOWED_SUBSTRINGS = (
    "/home/you/",  # SKILL.md: a placeholder in an "env-var default" anti-example
)

# Whole files exempt from the check.
ALLOWED_FILES = {
    # TEMPORARY. Packet Tracer data derived from a competition-style practice lab:
    # competition-themed `.local` domain names and the original author's recent-file
    # and extension paths. Left byte-identical on purpose: round-trip, reproducible-build and
    # fixture tests pin them. Remove these entries once the seed and samples are
    # sanitised or replaced (see the chore/scrub-private-paths PR, Part B).
    "src/pkt_core/data/network_seed.xml",
    "tests/fixtures/unpacked/activity/sample_activity.xml",
    "tests/fixtures/unpacked/lab/sample_lab.xml",
    "tests/fixtures/unpacked/lab/configs/R1.cfg",
    "tests/fixtures/unpacked/lab/configs/R2.cfg",
    "tools/activity_skeleton.xml",
}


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
