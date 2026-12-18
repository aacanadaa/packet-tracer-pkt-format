# SPDX-License-Identifier: GPL-3.0-or-later
"""Smoke and regression tests for repository tooling, hooks, and scripts."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import types
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from pkt_core import decode
from pkt_core.models import Lab as ModelLab

REPO = Path(__file__).resolve().parent.parent


def _load_module(name: str, path: Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# tools/check_layout.py
# ---------------------------------------------------------------------------
def test_check_layout_nearest_neighbour_preserves_prior_distances() -> None:
    """Nearest-neighbour stats must consider earlier indices and the last device."""
    check_layout = _load_module("_test_check_layout", REPO / "tools" / "check_layout.py")
    lab_api = _load_module("_test_lab_api", REPO / "tools" / "lab_api.py")

    devices = [
        lab_api.Device(name="R1", model="2911", kind="router", x=100, y=100),
        lab_api.Device(name="R2", model="2911", kind="router", x=150, y=100),
        lab_api.Device(name="R3", model="2911", kind="router", x=600, y=100),
    ]
    rep = check_layout.analyse(devices)
    # True nearest neighbours: R1->50, R2->50, R3->450 -> min=50, p25=50, median=50.
    assert rep["nn"]["min"] == 50.0
    assert rep["nn"]["p25"] == 50.0
    assert rep["nn"]["median"] == 50.0

    pair = check_layout.analyse(
        [
            lab_api.Device(name="A", model="2911", kind="router", x=100, y=100),
            lab_api.Device(name="B", model="2911", kind="router", x=200, y=100),
        ]
    )
    assert pair["nn"] == {"min": 100.0, "p25": 100.0, "median": 100.0}


# ---------------------------------------------------------------------------
# tools/build_pep503_index.py
# ---------------------------------------------------------------------------
def test_build_pep503_index_pagination_and_deterministic_sorting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pep503 = _load_module("_test_pep503", REPO / "tools" / "build_pep503_index.py")

    page1_url = "https://api.github.com/repos/owner/repo/releases?per_page=100"
    page2_url = "https://api.github.com/repos/owner/repo/releases?per_page=100&page=2"
    seen_urls: list[str] = []
    seen_auth: list[str | None] = []

    pages: dict[str, tuple[list[dict[str, Any]], dict[str, str]]] = {
        page1_url: (
            [
                {
                    "draft": False,
                    "assets": [
                        {
                            "name": "packet_tracer_pkt_format-3.4.0-py3-none-any.whl",
                            "browser_download_url": "https://example.invalid/3.4.0.whl",
                        },
                        {
                            "name": "packet_tracer_pkt_format-3.3.2-py3-none-any.whl",
                            "browser_download_url": "https://example.invalid/3.3.2.whl",
                        },
                        {
                            "name": "SHA256SUMS.txt",
                            "browser_download_url": "https://example.invalid/sums.txt",
                        },
                    ],
                },
                {
                    "draft": True,
                    "assets": [
                        {
                            "name": "packet_tracer_pkt_format-9.9.9-py3-none-any.whl",
                            "browser_download_url": "https://example.invalid/draft.whl",
                        }
                    ],
                },
            ],
            {"Link": f'<{page2_url}>; rel="next", <{page2_url}>; rel="last"'},
        ),
        page2_url: (
            [
                {
                    "draft": False,
                    "assets": [
                        {
                            "name": "pkt_core_native-3.4.0-cp310-abi3-manylinux_x86_64.whl",
                            "browser_download_url": "https://example.invalid/native.whl",
                        },
                        {
                            "name": "packet-tracer-pkt-format-3.3.1.tar.gz",
                            "browser_download_url": "https://example.invalid/3.3.1.tar.gz",
                        },
                    ],
                }
            ],
            {},
        ),
    }

    class _FakeResp:
        def __init__(self, body: bytes, headers: dict[str, str]) -> None:
            self._body = body
            self.headers = headers

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    def _fake_urlopen(req: urllib.request.Request, timeout: int = 30) -> _FakeResp:
        assert timeout == 30
        seen_urls.append(req.full_url)
        seen_auth.append(req.get_header("Authorization"))
        payload, hdrs = pages[req.full_url]
        return _FakeResp(json.dumps(payload).encode("utf-8"), hdrs)

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    releases = pep503.fetch_releases("owner/repo", token="tok-123")
    assert seen_urls == [page1_url, page2_url]
    assert seen_auth == ["Bearer tok-123", "Bearer tok-123"]
    assert len(releases) == 3

    counts = pep503.build_index(releases, tmp_path / "simple")
    assert counts == {"packet-tracer-pkt-format": 3, "pkt-core-native": 1}

    pkg_html = (tmp_path / "simple" / "packet-tracer-pkt-format" / "index.html").read_text(
        encoding="utf-8"
    )
    assert "9.9.9" not in pkg_html
    assert "SHA256SUMS" not in pkg_html
    idx_sdist = pkg_html.index("packet-tracer-pkt-format-3.3.1.tar.gz")
    idx_332 = pkg_html.index("packet_tracer_pkt_format-3.3.2-py3-none-any.whl")
    idx_340 = pkg_html.index("packet_tracer_pkt_format-3.4.0-py3-none-any.whl")
    assert idx_sdist < idx_332 < idx_340


# ---------------------------------------------------------------------------
# hooks/rewrite_repo_links.py
# ---------------------------------------------------------------------------
def test_rewrite_repo_links_hook() -> None:
    hook = _load_module("_test_rewrite_links", REPO / "hooks" / "rewrite_repo_links.py")

    class _Cfg:
        config_file_path = str(REPO / "mkdocs.yml")

    md = (
        "See [lab_api](../tools/lab_api.py#L10), "
        "[samples](../corpus/samples/), "
        "and [missing](../does/not/exist.txt)."
    )
    out = hook.on_page_markdown(md, None, _Cfg(), None)
    assert (
        "[lab_api](https://github.com/aacanadaa/packet-tracer-pkt-format/blob/main/tools/lab_api.py#L10)"
        in out
    )
    assert (
        "[samples](https://github.com/aacanadaa/packet-tracer-pkt-format/tree/main/corpus/samples)"
        in out
    )
    assert "[missing](../does/not/exist.txt)" in out


# ---------------------------------------------------------------------------
# tools/activity.py
# ---------------------------------------------------------------------------
def test_activity_cdata_escaping_and_self_closing_attr() -> None:
    activity = _load_module("_test_activity", REPO / "tools" / "activity.py")

    act = activity.Activity()
    html = "<p>Test edge ]]> inside CDATA &amp; more ]]> end</p>"
    act.set_instructions([html], title='Lab "A" & B')
    root = ET.fromstring(act.xml.encode("utf-8"))
    page = root.find(".//INSTRUCTIONS/PAGE")
    assert page is not None
    assert page.text == html
    assert page.get("title") == 'Lab "A" & B'

    # Self-closing tag attribute insertion must produce valid XML.
    act.xml = act.xml.replace("<CEPS/>", "<CEPS/>", 1)
    act._set_attr("CEPS", "enabled", "yes")
    root2 = ET.fromstring(act.xml.encode("utf-8"))
    ceps = root2.find(".//CEPS")
    assert ceps is not None and ceps.get("enabled") == "yes"


# ---------------------------------------------------------------------------
# tools/ checkout importability (without pkt_core pre-installed) & end-to-end
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "script",
    [
        "tools/make_scored_lab.py",
        "tools/build_configured_lab.py",
        "tools/build_wired_lab.py",
        "tools/harvest_library.py",
        "tools/harvest_merge.py",
        "tools/legacy_probe.py",
    ],
)
def test_tools_cli_help_works_without_installed_pkt_core(script: str) -> None:
    """Checkout tools must add repo src/ to sys.path so --help runs without pip install."""
    # Run with a clean PYTHONPATH and block any pre-installed site-packages pkt_core
    # while keeping stdlib + third-party deps (pydantic) importable.
    wrapper = (
        "import runpy, sys\n"
        "src_path = {src!r}\n"
        "sys.path = [p for p in sys.path if p != src_path]\n"
        "class _BlockInstalledPktCore:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if (name == 'pkt_core' or name.startswith('pkt_core.')) and src_path not in sys.path:\n"
        "            raise ImportError('pkt_core blocked until script adds src/')\n"
        "        return None\n"
        "sys.meta_path.insert(0, _BlockInstalledPktCore())\n"
        "sys.argv = [{script_path!r}, '--help']\n"
        "try:\n"
        "    runpy.run_path({script_path!r}, run_name='__main__')\n"
        "except SystemExit as exc:\n"
        "    raise SystemExit(exc.code)\n"
    ).format(src=str(REPO / "src"), script_path=str(REPO / script))
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(
        [sys.executable, "-c", wrapper],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"{script} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_make_scored_lab_generates_clean_pka(tmp_path: Path) -> None:
    """Default make_scored_lab run produces a valid, hygiene-clean .pka."""
    out_pka = tmp_path / "scored.pka"
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO / "tools" / "make_scored_lab.py"),
            "--out",
            str(out_pka),
            "--prune-seed",
            "--password",
            "labpass",
        ],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert out_pka.is_file()

    container = decode(out_pka)
    assert container.is_activity is True
    lab = ModelLab.from_bytes(container.xml)
    assert lab.activity_password == "labpass"
    assert len(lab.devices) == 3

    # Must carry zero competition/private strings from donor shapes.
    from test_no_private_paths import _assert_clean_container_xml

    _assert_clean_container_xml("<make_scored_lab output>", container.xml)


# ---------------------------------------------------------------------------
# tools/build_large_topology.py, tools/audit_ios_commands.py, corpus/fetch_corpus.py
# ---------------------------------------------------------------------------
def test_build_large_topology_assigns_unique_client_ips(tmp_path: Path) -> None:
    mod = _load_module("_test_build_large", REPO / "tools" / "build_large_topology.py")
    out_pkt = tmp_path / "campus.pkt"
    mod.build(out_pkt, clients_per_access=2, prune_seed=True)
    lab = ModelLab.from_bytes(decode(out_pkt).xml)
    client_ips = [
        pc.ip_address
        for d in lab.devices
        if d.name.startswith(("PC-S", "LT-S"))
        for pc in d.port_configs
        if pc.ip_address and pc.ip_address != "0.0.0.0"
    ]
    assert len(client_ips) == 16
    assert len(set(client_ips)) == len(client_ips)


def test_audit_ios_commands_does_not_double_count_banner_lines(tmp_path: Path) -> None:
    mod = _load_module("_test_audit_ios", REPO / "tools" / "audit_ios_commands.py")
    from pkt_core import Lab as BuilderLab

    lab = BuilderLab()
    lab.prune_seed_devices()
    lab.add_device(
        "2911",
        "R1",
        200,
        200,
        ios_config=[
            "hostname R1",
            "banner motd #",
            "Line one of banner",
            "Line two of banner",
            "#",
            "end",
        ],
    )
    pkt_path = tmp_path / "banner.pkt"
    lab.save(pkt_path)
    report = mod.extract_artifact_signatures(pkt_path)
    # 3 banner body lines: "Line one...", "Line two...", and closing "#".
    assert report.banner_lines == 3


def test_fetch_corpus_preserves_duplicate_hashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fc = _load_module("_test_fetch_corpus", REPO / "corpus" / "fetch_corpus.py")
    payload = b"duplicate-content-bytes"
    digest = __import__("hashlib").sha256(payload).hexdigest()

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="repo-head/lab.pka")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    tar_bytes = tar_buf.getvalue()

    class _FakeResp:
        def read(self) -> bytes:
            return tar_bytes

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(urllib.request, "urlopen", lambda *_a, **_kw: _FakeResp())

    manifest = [
        fc.ManifestEntry("dup_a.pka", len(payload), digest, "OK", "PACKETTRACER5_ACTIVITY", "src1"),
        fc.ManifestEntry("dup_b.pka", len(payload), digest, "OK", "PACKETTRACER5_ACTIVITY", "src1"),
    ]
    sources = {
        "src1": fc.Upstream("src1", "owner", "repo", "https://github.com/owner/repo", "open")
    }
    out_dir = tmp_path / "corpus_out"
    recovered, missing = fc.fetch(out_dir, sources=sources, manifest=manifest)
    assert (recovered, missing) == (2, 0)
    assert (out_dir / "dup_a.pka").read_bytes() == payload
    assert (out_dir / "dup_b.pka").read_bytes() == payload
    assert fc.verify(out_dir, manifest=manifest) == 0


def test_finalise_lab_bundled_templates_dry_run() -> None:
    """finalise_lab.py --bundled-templates --dry-run runs cleanly on sample_lab.pkt."""
    finalise = _load_module("_test_finalise_lab", REPO / "tools" / "finalise_lab.py")
    rc = finalise.main(
        [
            "--bundled-templates",
            "--dry-run",
            str(REPO / "corpus" / "samples" / "sample_lab.pkt"),
        ]
    )
    assert rc == 0
