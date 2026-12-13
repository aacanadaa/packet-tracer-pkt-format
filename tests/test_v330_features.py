# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for v3.3.0 features: startup/running LINES grading, XML helpers,
instructions extraction, HTML feedback stripping, and new CLI subcommands.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkt_core import encode, grade_lab
from pkt_core.models import Lab
from pkt_core.cli.main import main
from pkt_core.grade import _strip_html_feedback
from pkt_core.xml import parse_xml_bytes


def _make_activity_xml(
    *,
    working_startup: list[str],
    working_running: list[str] | None = None,
    answer_startup: list[str] | None = None,
    initial_startup: list[str] | None = None,
    instructions_html: str = (
        "<PAGE><style>p{color:red}</style>"
        "<p>CP-19 State Round<br/>Two Campuses</p>"
        "<tr><td>CORE</td><td>1.1.1.1</td></tr></PAGE>"
    ),
    feedback_html: str = (
        '<html contenteditable="true"><head></head>'
        "<body>Congratulations on completing this activity!</body></html>"
    ),
    incomplete_html: str = "<html><body>Try again.</body></html>",
    check_running: bool = False,
) -> bytes:
    if working_running is None:
        working_running = list(working_startup)
    if answer_startup is None:
        answer_startup = list(working_startup)
    if initial_startup is None:
        initial_startup = ["hostname Router"]

    def _lines_xml(lines: list[str]) -> str:
        return "".join(f"<LINE>{ln}</LINE>" for ln in lines)

    def _net_block(run_lines: list[str], start_lines: list[str]) -> str:
        return (
            "<PACKETTRACER5><VERSION>8.2.2</VERSION><NETWORK><DEVICES>"
            "<DEVICE><ENGINE>"
            '<TYPE model="ISR4331">router</TYPE>'
            "<NAME>R1</NAME>"
            f"<RUNNINGCONFIG>{_lines_xml(run_lines)}</RUNNINGCONFIG>"
            f"<STARTUPCONFIG>{_lines_xml(start_lines)}</STARTUPCONFIG>"
            "</ENGINE></DEVICE>"
            "</DEVICES><LINKS></LINKS></NETWORK></PACKETTRACER5>"
        )

    section_name = "Running Configuration" if check_running else "Startup Configuration"
    comp_nodes = ""
    for idx, line in enumerate(answer_startup, start=1):
        escaped = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "&#xa;")
        comp_nodes += (
            f'<NODE><NAME checkType="2" headNode="false" nodeValue="{escaped}">'
            f"{idx:03d} {escaped}</NAME></NODE>"
        )

    def _esc(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    xml_str = (
        "<PACKETTRACER5_ACTIVITY>"
        "<VERSION>8.2.2</VERSION>"
        + _net_block(working_running, working_startup)
        + _net_block(initial_startup, initial_startup)
        + _net_block(answer_startup, answer_startup)
        + "<COMPARISONS><NODE><NAME checkType=\"1\" headNode=\"true\">Network</NAME>"
        + "<NODE><NAME checkType=\"1\" headNode=\"true\">R1</NAME>"
        + "<NODE><NAME checkType=\"1\" headNode=\"true\">IOS Configuration</NAME>"
        + f'<NODE><NAME checkType="1" headNode="true">{section_name}</NAME>'
        + "<NODE><NAME checkType=\"1\" headNode=\"true\">LINES</NAME>"
        + comp_nodes
        + "</NODE></NODE></NODE></NODE></NODE></COMPARISONS>"
        + f"<ACTIVITY><INSTRUCTIONS>{instructions_html}</INSTRUCTIONS></ACTIVITY>"
        + f"<OVERALL_COMPLETE_FEEDBACK>{_esc(feedback_html)}</OVERALL_COMPLETE_FEEDBACK>"
        + f"<OVERALL_INCOMPLETE_FEEDBACK>{_esc(incomplete_html)}</OVERALL_INCOMPLETE_FEEDBACK>"
        + "</PACKETTRACER5_ACTIVITY>"
    )
    return xml_str.encode("utf-8")


# --------------------------------------------------------------------------- #
# Device.startup_config & XML helpers
# --------------------------------------------------------------------------- #
def test_device_startup_config_and_xml_helpers() -> None:
    xml = _make_activity_xml(
        working_startup=["hostname R1", "ntp authenticate"],
        working_running=["hostname R1"],
    )
    lab = Lab.from_bytes(xml)
    dev = lab.devices[0]
    assert dev.startup_config == [b"hostname R1", b"ntp authenticate"]
    assert dev.running_config == [b"hostname R1"]

    # XmlElement.attr_dict & child_elements
    doc = parse_xml_bytes(b'<ROOT a="1" b=\'hello &amp; world\'><X/><Y>hi</Y></ROOT>')
    assert doc.root.attr_dict() == {"a": "1", "b": "hello & world"}
    assert [c.tag for c in doc.root.child_elements()] == ["X", "Y"]


def test_device_startup_config_missing_section() -> None:
    raw = (
        b"<PACKETTRACER5><NETWORK><DEVICES>"
        b'<DEVICE><ENGINE><TYPE model="PC-PT">pc</TYPE><NAME>PC1</NAME></ENGINE></DEVICE>'
        b"<DEVICE></DEVICE>"
        b"</DEVICES><LINKS></LINKS></NETWORK></PACKETTRACER5>"
    )
    lab = Lab.from_bytes(raw)
    assert lab.devices[0].startup_config == []
    assert lab.devices[1].startup_config == []


# --------------------------------------------------------------------------- #
# Startup Configuration & Running Configuration LINES grading
# --------------------------------------------------------------------------- #
def test_grade_startup_config_lines_pass_and_multiline_banner() -> None:
    banner = "banner motd ^\n*****\n* Hi *\n*****\n^"
    lines = [
        "hostname R1",
        "aaa authentication login default local ",
        banner,
        "ntp authenticate",
    ]
    xml = _make_activity_xml(working_startup=lines, answer_startup=lines)
    report = grade_lab(Lab.from_bytes(xml))
    assert report.passed
    assert report.points_earned == 4
    assert report.points_possible == 4
    summary = report.summary()
    assert "PASS  100.0%" in summary
    assert "feedback: Congratulations on completing this activity!" in summary
    assert "<html" not in summary
    # JSON retains raw feedback
    assert "<html" in str(report.as_dict()["feedback"])


def test_grade_startup_config_lines_fail_when_unsaved() -> None:
    answer = ["hostname R1", "ntp authenticate"]
    # Running has the lines, startup does not -> must fail startup LINES checks
    xml = _make_activity_xml(
        working_startup=[],
        working_running=answer,
        answer_startup=answer,
    )
    report = grade_lab(Lab.from_bytes(xml))
    assert not report.passed
    assert report.points_earned == 0
    assert report.points_possible == 2
    assert "feedback: Try again." in report.summary()


def test_grade_running_config_lines() -> None:
    answer = ["hostname R1", "ip cef"]
    xml = _make_activity_xml(
        working_startup=[],
        working_running=answer,
        answer_startup=answer,
        check_running=True,
    )
    report = grade_lab(Lab.from_bytes(xml))
    assert report.passed
    assert report.points_earned == 2

    xml_miss = _make_activity_xml(
        working_startup=answer,
        working_running=["hostname Router"],
        answer_startup=answer,
        check_running=True,
    )
    report_miss = grade_lab(Lab.from_bytes(xml_miss))
    assert not report_miss.passed
    assert report_miss.points_earned == 0


def test_strip_html_feedback_plain_and_html() -> None:
    assert _strip_html_feedback("  plain text  ") == "plain text"
    assert _strip_html_feedback("<style>x{}</style><p>Hello <b>world</b></p>") == "Hello world"


# --------------------------------------------------------------------------- #
# Lab.instructions_html & instructions_text
# --------------------------------------------------------------------------- #
def test_lab_instructions_extraction() -> None:
    xml = _make_activity_xml(working_startup=["hostname R1"])
    lab = Lab.from_bytes(xml)
    assert len(lab.instructions_html) == 1
    txt = lab.instructions_text
    assert "CP-19 State Round" in txt
    assert "Two Campuses" in txt
    assert "CORE" in txt
    assert "color:red" not in txt

    # Direct <INSTRUCTIONS> text without <PAGE>
    xml_direct = _make_activity_xml(
        working_startup=["hostname R1"],
        instructions_html="<p>Direct instructions</p>",
    )
    assert Lab.from_bytes(xml_direct).instructions_text == "Direct instructions"

    # Plain .pkt has no instructions
    plain = Lab.from_bytes(b"<PACKETTRACER5><NETWORK><DEVICES/><LINKS/></NETWORK></PACKETTRACER5>")
    assert plain.instructions_html == []
    assert plain.instructions_text == ""


# --------------------------------------------------------------------------- #
# CLI: instructions, config, diff --activity, grade --rubric
# --------------------------------------------------------------------------- #
def test_cli_instructions_config_diff_and_rubric(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pka = tmp_path / "sample.pka"
    pkt = tmp_path / "plain.pkt"
    xml = _make_activity_xml(
        working_startup=["hostname R1", "ntp authenticate"],
        initial_startup=["hostname Router"],
        answer_startup=["hostname R1", "ntp authenticate"],
    )
    encode(pka, xml)
    encode(
        pkt,
        b"<PACKETTRACER5><NETWORK><DEVICES>"
        b'<DEVICE><ENGINE><TYPE model="ISR4331">router</TYPE><NAME>R1</NAME>'
        b"<RUNNINGCONFIG><LINE>hostname R1</LINE></RUNNINGCONFIG>"
        b"</ENGINE></DEVICE></DEVICES><LINKS/></NETWORK></PACKETTRACER5>",
    )

    # pkt instructions (text, --raw, -o, and error on plain .pkt)
    assert main(["instructions", str(pka)]) == 0
    assert "CP-19 State Round" in capsys.readouterr().out

    assert main(["instructions", str(pka), "--raw"]) == 0
    assert "<p>CP-19 State Round" in capsys.readouterr().out

    out_txt = tmp_path / "instr.txt"
    assert main(["instructions", str(pka), "-o", str(out_txt)]) == 0
    capsys.readouterr()
    assert "Two Campuses" in out_txt.read_text(encoding="utf-8")

    assert main(["instructions", str(pkt)]) == 2
    capsys.readouterr()

    # pkt config (stdout, --startup, --network answer, --device, -o DIR, errors)
    assert main(["config", str(pka), "--startup", "--network", "answer", "--device", "R1"]) == 0
    out = capsys.readouterr().out
    assert "hostname R1" in out
    assert "ntp authenticate" in out

    cfg_dir = tmp_path / "cfgs"
    assert main(["config", str(pka), "--network", "initial", "-o", str(cfg_dir)]) == 0
    capsys.readouterr()
    assert (cfg_dir / "R1.running.cfg").exists()

    assert main(["config", str(pka), "--device", "MISSING"]) == 2
    capsys.readouterr()
    assert main(["config", str(pkt), "--network", "answer"]) == 2
    capsys.readouterr()
    assert main(["config", str(pkt), "--startup"]) == 1
    capsys.readouterr()

    # pkt diff --activity
    assert main(["diff", str(pka), "--activity", "working:answer"]) == 0
    assert "No semantic differences" in capsys.readouterr().out

    assert main(["diff", str(pka), "--activity", "initial:answer"]) == 1
    assert "initial -> answer" in capsys.readouterr().out

    assert main(["diff", str(pkt), "--activity", "initial:answer"]) == 2
    capsys.readouterr()

    assert main(["diff", str(pka)]) == 2
    capsys.readouterr()

    # pkt grade --rubric (text and JSON)
    assert main(["grade", str(pka), "--rubric"]) == 0
    out = capsys.readouterr().out
    assert "2 pts across 2 graded item(s)" in out
    assert "ntp authenticate" in out

    assert main(["grade", str(pka), "--rubric", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["points_possible"] == 2
    assert len(data["items"]) == 2
