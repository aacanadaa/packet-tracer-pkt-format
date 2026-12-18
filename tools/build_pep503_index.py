# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a static PEP 503 ``/simple/`` package index from GitHub Releases."""

from __future__ import annotations

import argparse
from collections import defaultdict
from html import escape
import json
import os
from pathlib import Path
import re
import urllib.request

DEFAULT_REPO = "aacanadaa/packet-tracer-pkt-format"
_NORMALIZE_RE = re.compile(r"[-_.]+")
_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".zip")


def normalize_name(name: str) -> str:
    """Normalize a distribution name per PEP 503."""
    return _NORMALIZE_RE.sub("-", name).lower()


def distribution_name_from_asset(filename: str) -> str | None:
    """Extract the PEP 503 normalized package name from a wheel or sdist filename."""
    if filename.endswith(".whl"):
        parts = filename.split("-")
        if len(parts) >= 5:
            return normalize_name(parts[0])
        return None
    for suffix in (".tar.gz", ".zip"):
        if filename.endswith(suffix):
            stem = filename[: -len(suffix)]
            m = re.match(r"^(.+?)-\d", stem)
            if m:
                return normalize_name(m.group(1))
    return None


_NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def _next_link(header_value: str | None) -> str | None:
    """Return the ``rel="next"`` URL from an HTTP ``Link`` header, if any."""
    if not header_value:
        return None
    m = _NEXT_LINK_RE.search(header_value)
    return m.group(1) if m else None


def fetch_releases(repo: str, token: str | None = None) -> list[dict[str, object]]:
    """Fetch all GitHub Releases JSON pages for ``owner/repo``."""
    url: str | None = f"https://api.github.com/repos/{repo}/releases?per_page=100"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "pkt-format-pep503-index",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    releases: list[dict[str, object]] = []
    while url is not None:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if not isinstance(data, list):
                raise ValueError(f"Unexpected GitHub API response type: {type(data).__name__}")
            releases.extend(data)
            url = _next_link(resp.headers.get("Link"))
    return releases


def build_index(releases: list[dict[str, object]], out_dir: Path) -> dict[str, int]:
    """Write PEP 503 ``index.html`` files under ``out_dir`` and return asset counts."""
    packages: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for rel in releases:
        if rel.get("draft"):
            continue
        assets = rel.get("assets")
        if not isinstance(assets, list):
            continue
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            name = asset.get("name")
            dl_url = asset.get("browser_download_url")
            if not isinstance(name, str) or not isinstance(dl_url, str):
                continue
            if not name.endswith(_ARCHIVE_SUFFIXES):
                continue
            pkg = distribution_name_from_asset(name)
            if pkg:
                packages[pkg].append((name, dl_url))

    out_dir.mkdir(parents=True, exist_ok=True)
    root_links = "\n    ".join(
        f'<a href="{escape(pkg)}/">{escape(pkg)}</a><br>'
        for pkg in sorted(packages)
    )
    (out_dir / "index.html").write_text(
        "<!DOCTYPE html>\n"
        "<html>\n"
        "  <head><meta charset=\"utf-8\"><title>Simple Index</title></head>\n"
        "  <body>\n"
        f"    {root_links}\n"
        "  </body>\n"
        "</html>\n",
        encoding="utf-8",
    )

    counts: dict[str, int] = {}
    for pkg, items in sorted(packages.items()):
        sorted_items = sorted(items, key=lambda pair: (pair[0], pair[1]))
        pkg_dir = out_dir / pkg
        pkg_dir.mkdir(parents=True, exist_ok=True)
        links = "\n    ".join(
            f'<a href="{escape(url)}" data-requires-python="&gt;=3.10">{escape(name)}</a><br>'
            for name, url in sorted_items
        )
        (pkg_dir / "index.html").write_text(
            "<!DOCTYPE html>\n"
            "<html>\n"
            f"  <head><meta charset=\"utf-8\"><title>Links for {escape(pkg)}</title></head>\n"
            "  <body>\n"
            f"    <h1>Links for {escape(pkg)}</h1>\n"
            f"    {links}\n"
            "  </body>\n"
            "</html>\n",
            encoding="utf-8",
        )
        counts[pkg] = len(sorted_items)
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub owner/repo")
    parser.add_argument("--out", type=Path, required=True, help="Output /simple/ directory")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    releases = fetch_releases(args.repo, token=token)
    counts = build_index(releases, args.out)
    for pkg, count in counts.items():
        print(f"Indexed {count} assets for {pkg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
