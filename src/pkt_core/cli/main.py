"""``pkt`` — command-line interface for Packet Tracer container files.

A deliberately thin consumer of :mod:`pkt_core`. Nothing here contains format
logic; if a behaviour needs to know about cipher or framing details it belongs in
the library, not in this module.

    pkt info   lab.pkt
    pkt unpack lab.pkt -o out/
    pkt pack   out/lab.xml -o lab.pkt
    pkt pack   out/lab.xml -o lab.pkt --original lab.pkt   # exact if unchanged
    pkt diff   a.pkt b.pkt
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path
from typing import Sequence

from pkt_core import (
    DEFAULT_FORMAT,
    FORMATS,
    Container,
    PacketTracerError,
    __version__,
    decode,
    decode_bytes,
    encode,
    root_tag,
)
from pkt_core.audit import TemplateLeftovers, validate_lab
from pkt_core.diff import diff_labs
from pkt_core.export import EXPORTERS, export
from pkt_core.models import Lab, RunningConfig
from pkt_core.xml.nodes import unescape_xml_text

__all__ = [
    "main",
    "cmd_info",
    "cmd_unpack",
    "cmd_pack",
    "cmd_diff",
    "cmd_export",
    "cmd_audit",
    "cmd_grade",
    "cmd_instructions",
    "cmd_config",
]

_PROG = "pkt"


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------
def _load(path: Path) -> Container:
    return decode(path)


def _xml_text(xml: bytes) -> list[str]:
    return xml.decode("utf-8", "replace").splitlines(keepends=True)


# --------------------------------------------------------------------------
# pkt info
# --------------------------------------------------------------------------
def cmd_info(args: argparse.Namespace) -> int:
    """Decrypt just enough to describe the file."""
    path: Path = args.file
    raw = path.read_bytes()
    container = decode_bytes(raw, getattr(args, "format", None), verify_tag=not args.no_verify)

    if args.json:
        payload: dict[str, object] = {
            "path": str(path),
            "size": len(raw),
            "format": container.format_name,
            "cipher": container.spec.cipher,
            "root_tag": container.root_tag,
            "is_activity": container.is_activity,
            "xml_bytes": len(container.xml),
        }
        if not container.spec.is_legacy:
            payload["key_byte"] = f"0x{container.spec.key_byte:02x}"
            payload["iv_byte"] = f"0x{container.spec.iv_byte:02x}"
        print(json.dumps(payload, indent=2))
        return 0

    print(f"file        : {path}")
    print(f"size        : {len(raw):,} bytes")
    print(f"format      : {container.format_name}")
    print(f"cipher      : {container.spec.cipher}")
    if not container.spec.is_legacy:
        print(f"key byte    : 0x{container.spec.key_byte:02x}  (repeated x16)")
        print(f"iv byte     : 0x{container.spec.iv_byte:02x}  (repeated x16)")
    print(f"root tag    : {container.root_tag}")
    print(f"kind        : {'scored activity (.pka)' if container.is_activity else 'network lab (.pkt)'}")
    print(f"xml bytes   : {len(container.xml):,}")
    return 0


# --------------------------------------------------------------------------
# pkt unpack
# --------------------------------------------------------------------------
def _safe_name(value: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in value).strip("_.") or "unnamed"


def cmd_unpack(args: argparse.Namespace) -> int:
    """Unpack a container into XML, device configs and a topology graph.

    Produces:

    ``<stem>.xml``           the complete inner document, byte-exact
    ``<stem>.container.json`` container metadata (format, cipher, keys, root)
    ``configs/<device>.cfg``  each device's IOS running configuration
    ``topology.dot``          Graphviz rendering of the network
    ``topology.json``         device/link inventory for tooling
    """
    path: Path = args.file
    raw = path.read_bytes()
    container = decode_bytes(
        raw,
        getattr(args, "format", None),
        verify_tag=not getattr(args, "no_verify", False),
    )

    out_dir: Path = args.output
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = path.stem if not path.name.lower().endswith(".pkt.pka") else path.name[:-8]

    xml_path = out_dir / f"{stem}.xml"
    xml_path.write_bytes(container.xml)

    meta: dict[str, object] = {
        "source_file": path.name,
        "source_size": len(raw),
        "format": container.format_name,
        "cipher": container.spec.cipher,
    }
    if not container.spec.is_legacy:
        meta["key_byte"] = f"0x{container.spec.key_byte:02x}"
        meta["iv_byte"] = f"0x{container.spec.iv_byte:02x}"
    meta["root_tag"] = container.root_tag
    meta["is_activity"] = container.is_activity
    meta["xml_bytes"] = len(container.xml)
    meta_path = out_dir / f"{stem}.container.json"
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    lab = Lab.from_bytes(container.xml)

    # per-device IOS running configuration
    cfg_dir = out_dir / "configs"
    written_cfgs = 0
    if args.configs:
        cfg_dir.mkdir(exist_ok=True)
        used_cfg_names: set[str] = set()
        for dev in lab.devices:
            engine = dev.element.find("ENGINE")
            if engine is None:
                continue
            node = engine.find("RUNNINGCONFIG")
            if node is None:
                continue
            lines = RunningConfig.from_element(node).lines
            if not lines:
                continue
            base = _safe_name(dev.name)
            fname = base
            suffix = 2
            while fname in used_cfg_names:
                fname = f"{base}_{suffix}"
                suffix += 1
            used_cfg_names.add(fname)
            # raw bytes on purpose: config text carries ^C banner delimiters
            (cfg_dir / f"{fname}.cfg").write_bytes(b"\n".join(lines) + b"\n")
            written_cfgs += 1

    # topology graph + inventory
    if args.topology:
        from pkt_core.export import to_graphviz, to_netbox

        (out_dir / "topology.dot").write_text(to_graphviz(lab), encoding="utf-8")
        (out_dir / "topology.json").write_text(to_netbox(lab), encoding="utf-8")

    print(f"xml      -> {xml_path}  ({len(container.xml):,} bytes)")
    print(f"meta     -> {meta_path}")
    if args.configs:
        print(f"configs  -> {cfg_dir}/  ({written_cfgs} device configs)")
    if args.topology:
        print(f"topology -> {out_dir / 'topology.dot'}, {out_dir / 'topology.json'}")
    print(f"kind     : {'scored activity' if container.is_activity else 'network lab'}")
    print(f"network  : {len(lab.devices)} devices, {len(lab.links)} links")
    return 0


# --------------------------------------------------------------------------
# pkt pack
# --------------------------------------------------------------------------
def cmd_pack(args: argparse.Namespace) -> int:
    """Re-serialise XML back into a container.

    With ``--original``, the original file's compressed stream is reused when
    the XML is unchanged, so the output is byte-identical to that file on any
    zlib build. Edited XML is compressed as normal.
    """
    src: Path = args.file
    xml = src.read_bytes()

    detected = root_tag(xml)
    if args.output.exists() and not args.force:
        print(f"error: {args.output} exists (use --force to overwrite)", file=sys.stderr)
        return 1

    original: Container | None = _load(args.original) if args.original is not None else None
    fmt = args.format
    if fmt is None:
        fmt = original.format_name if original is not None else DEFAULT_FORMAT

    args.output.parent.mkdir(parents=True, exist_ok=True)
    encode(args.output, xml, fmt, level=args.level, original=original)
    out_size = args.output.stat().st_size
    print(f"xml   : {len(xml):,} bytes  (root <{detected}>)")
    print(f"format: {fmt}")
    if original is not None:
        if original.xml == xml:
            print(f"stream: reused from {args.original} (XML unchanged)")
        else:
            print(f"stream: recompressed (XML differs from {args.original})")
    print(f"wrote -> {args.output}  ({out_size:,} bytes)")

    if args.verify:
        again = decode(args.output)
        if again.xml != xml:
            print("error: round-trip verification FAILED", file=sys.stderr)
            return 1
        print("round-trip: OK (decoded bytes match the input XML exactly)")
    return 0


# --------------------------------------------------------------------------
# pkt diff
# --------------------------------------------------------------------------
def _emit_unified(
    args: argparse.Namespace,
    xml_a: bytes,
    xml_b: bytes,
    *,
    fromfile: str | None = None,
    tofile: str | None = None,
) -> None:
    text_a = _xml_text(xml_a)
    text_b = _xml_text(xml_b)
    sys.stdout.writelines(
        difflib.unified_diff(
            text_a,
            text_b,
            fromfile=fromfile if fromfile is not None else str(args.file_a),
            tofile=tofile if tofile is not None else str(args.file_b),
            n=args.context,
        )
    )


def cmd_diff(args: argparse.Namespace) -> int:
    """Compare two containers semantically, or two embedded networks in one ``.pka``.

    Devices and links are matched by name / endpoint identity, so reordering the
    document is not reported as a change. Exit status is 0 when the two are
    semantically identical, 1 when they differ — script-friendly.
    """
    ignore_layout: bool = bool(getattr(args, "ignore_layout", False))
    as_json: bool = bool(getattr(args, "json", False))
    activity_pair: str | None = getattr(args, "activity", None)
    if activity_pair is not None:
        if args.file_b is not None:
            print("error: cannot combine file_b with --activity", file=sys.stderr)
            return 2
        container = _load(args.file_a)
        lab = Lab.from_bytes(container.xml)
        if not lab.is_activity:
            print("error: --activity requires a scored .pka activity file", file=sys.stderr)
            return 2
        left_name, _, right_name = activity_pair.partition(":")
        slots = {
            "working": lab.working_lab,
            "initial": lab.initial_lab,
            "answer": lab.answer_lab,
        }
        lab_a = slots.get(left_name)
        lab_b = slots.get(right_name)
        if lab_a is None or lab_b is None:
            print(
                f"error: embedded network pair {activity_pair!r} not present in {args.file_a}",
                file=sys.stderr,
            )
            return 2
        diff = diff_labs(lab_a, lab_b, ignore_layout=ignore_layout)
        if as_json:
            print(
                json.dumps(
                    {
                        "file": str(args.file_a),
                        "pair": activity_pair,
                        "diff": diff.as_dict(),
                    },
                    indent=2,
                )
            )
            return 0 if diff.identical else 1
        lines = diff.summary_lines()
        if diff.identical:
            print(f"No semantic differences between {left_name} and {right_name} networks.")
            if args.unified:
                _emit_unified(
                    args,
                    lab_a.to_xml(),
                    lab_b.to_xml(),
                    fromfile=f"{args.file_a} ({left_name})",
                    tofile=f"{args.file_a} ({right_name})",
                )
            return 0
        print(f"{len(lines)} semantic difference(s) ({left_name} -> {right_name}):")
        for line in lines:
            print(f"  {line}")
        if args.unified:
            _emit_unified(
                args,
                lab_a.to_xml(),
                lab_b.to_xml(),
                fromfile=f"{args.file_a} ({left_name})",
                tofile=f"{args.file_a} ({right_name})",
            )
        return 1

    if args.file_b is None:
        print("error: file_b is required unless --activity is specified", file=sys.stderr)
        return 2

    a = _load(args.file_a)
    b = _load(args.file_b)

    same_container = (
        a.format_name == b.format_name
        and a.root_tag == b.root_tag
        and len(a.xml) == len(b.xml)
    )
    diff = diff_labs(Lab.from_bytes(a.xml), Lab.from_bytes(b.xml), ignore_layout=ignore_layout)

    if as_json:
        print(
            json.dumps(
                {
                    "file_a": str(args.file_a),
                    "file_b": str(args.file_b),
                    "format_a": a.format_name,
                    "format_b": b.format_name,
                    "root_tag_a": a.root_tag,
                    "root_tag_b": b.root_tag,
                    "same_container": same_container,
                    "same_xml": a.xml == b.xml,
                    "diff": diff.as_dict(),
                },
                indent=2,
            )
        )
        return 0 if diff.identical else 1

    print(f"{'field':<12} {'A':<28} {'B':<28}")
    print("-" * 70)
    for name, va, vb in (
        ("format", a.format_name, b.format_name),
        ("root tag", a.root_tag, b.root_tag),
        ("xml bytes", f"{len(a.xml):,}", f"{len(b.xml):,}"),
    ):
        mark = " " if va == vb else "*"
        print(f"{mark}{name:<11} {va:<28} {vb:<28}")

    lines = diff.summary_lines()

    if diff.identical and same_container and a.xml == b.xml:
        print("\nDocuments are identical.")
        return 0

    if diff.identical and a.xml == b.xml:
        print("\nXML documents are identical (containers differ only in outer format).")
        return 0

    if diff.identical:
        print("\nNo semantic network differences (documents differ only in layout/metadata).")
        if args.unified:
            _emit_unified(args, a.xml, b.xml)
        return 0

    print(f"\n{len(lines)} semantic difference(s):")
    for line in lines:
        print(f"  {line}")

    if args.unified:
        _emit_unified(args, a.xml, b.xml)
    return 1


def cmd_export(args: argparse.Namespace) -> int:
    """Render the topology for external tooling."""
    container = _load(args.file)
    lab = Lab.from_bytes(container.xml)
    rendered = export(lab, args.format)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        print(f"wrote -> {args.output}  ({args.format})")
    else:
        sys.stdout.write(rendered)
    return 0


# --------------------------------------------------------------------------
# pkt audit
# --------------------------------------------------------------------------
def cmd_audit(args: argparse.Namespace) -> int:
    """Report service counts and prove every counted item distinct.

    This is the documented command behind the published service figures: it
    prints raw *and* distinct counts per family, flags template leftovers and
    fails (exit 1) on any duplicate.  ``--templates`` (or ``--bundled-templates``)
    classifies records a harvested device template carried (never authored) as
    leftovers.
    """
    container = _load(args.file)
    lab = Lab.from_bytes(container.xml)
    if args.templates is not None:
        leftovers: TemplateLeftovers | None = TemplateLeftovers.from_device_templates_json(
            args.templates
        )
    elif getattr(args, "bundled_templates", False):
        leftovers = TemplateLeftovers.from_bundled()
    else:
        leftovers = None
    report = validate_lab(lab, leftovers=leftovers)
    if args.json:
        payload = report.inventory.as_dict()
        payload["findings"] = [
            {"severity": f.severity, "code": f.code, "message": f.message}
            for f in report.findings
        ]
        payload["ok"] = report.ok
        print(json.dumps(payload, indent=2))
    else:
        print(report.summary())
    return 0 if report.ok else 1


# --------------------------------------------------------------------------
# pkt grade
# --------------------------------------------------------------------------
def cmd_grade(args: argparse.Namespace) -> int:
    """Headlessly grade one or more .pka / .pkt submissions."""
    import csv
    from pkt_core.grade import grade_batch

    cats: list[str] | None = None
    if args.categories:
        cats = [c.strip() for c in args.categories.split(",") if c.strip()]

    reports = grade_batch(
        args.files,
        against=args.against,
        pass_threshold=args.pass_threshold,
        categories=cats,
        max_workers=args.workers,
        continue_on_error=bool(getattr(args, "continue_on_error", False)),
    )

    if getattr(args, "rubric", False):
        if args.csv is not None:
            args.csv.parent.mkdir(parents=True, exist_ok=True)
            with args.csv.open("w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(
                    ["target", "device", "category", "item", "path", "expected", "points_possible"]
                )
                for r in reports:
                    for it in r.items:
                        w.writerow(
                            [
                                r.target,
                                it.device,
                                it.category,
                                it.item,
                                it.path,
                                it.expected,
                                it.points_possible,
                            ]
                        )
        if args.json:
            payload_list = [
                {
                    "target": r.target,
                    "points_possible": r.points_possible,
                    "items_total": len(r.items),
                    "items": [
                        {
                            "device": it.device,
                            "category": it.category,
                            "item": it.item,
                            "path": it.path,
                            "expected": it.expected,
                            "points_possible": it.points_possible,
                        }
                        for it in r.items
                    ],
                }
                for r in reports
            ]
            print(json.dumps(payload_list[0] if len(payload_list) == 1 else payload_list, indent=2))
            return 0
        for i, r in enumerate(reports):
            if i > 0:
                print()
            print(f"{r.target}: {r.points_possible} pts across {len(r.items)} graded item(s)")
            for it in r.items:
                print(
                    f"  {it.device:<18s} {it.item:<36s} "
                    f"expected={it.expected!r} ({it.points_possible} pt)"
                )
        return 0

    if args.csv is not None:
        args.csv.parent.mkdir(parents=True, exist_ok=True)
        with args.csv.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(
                [
                    "target",
                    "mode",
                    "passed",
                    "percentage",
                    "points_earned",
                    "points_possible",
                    "items_passed",
                    "items_total",
                    "elapsed_ms",
                    "error",
                ]
            )
            for r in reports:
                w.writerow(
                    [
                        r.target,
                        r.mode,
                        r.passed,
                        r.percentage,
                        r.points_earned,
                        r.points_possible,
                        r.items_passed,
                        len(r.items),
                        round(r.elapsed_ms, 2),
                        r.error,
                    ]
                )

    if args.json:
        if len(reports) == 1:
            print(json.dumps(reports[0].as_dict(), indent=2))
        else:
            print(
                json.dumps(
                    {
                        "total_submissions": len(reports),
                        "passed_submissions": sum(1 for r in reports if r.passed),
                        "error_submissions": sum(1 for r in reports if r.error),
                        "average_percentage": round(
                            sum(r.percentage for r in reports) / max(len(reports), 1), 2
                        ),
                        "submissions": [r.as_dict() for r in reports],
                    },
                    indent=2,
                )
            )
    else:
        for i, r in enumerate(reports):
            if i > 0:
                print()
            print(r.summary(show_passed=args.show_passed))
        if len(reports) > 1:
            n_pass = sum(1 for r in reports if r.passed)
            n_err = sum(1 for r in reports if r.error)
            avg_pct = sum(r.percentage for r in reports) / len(reports)
            total_ms = sum(r.elapsed_ms for r in reports)
            err_part = f"  errors={n_err}" if n_err else ""
            print(
                f"\nbatch: {n_pass}/{len(reports)} passed{err_part}  "
                f"avg={avg_pct:.1f}%  total_item_time={total_ms:.1f} ms"
            )

    return 0 if all(r.passed for r in reports) else 1


# --------------------------------------------------------------------------
# pkt instructions
# --------------------------------------------------------------------------
def cmd_instructions(args: argparse.Namespace) -> int:
    """Extract activity instructions from a ``.pka`` file."""
    container = _load(args.file)
    lab = Lab.from_bytes(container.xml)
    if not lab.is_activity:
        print(f"error: {args.file} is not a scored .pka activity", file=sys.stderr)
        return 2
    if args.raw:
        rendered = "\n\n".join(lab.instructions_html)
    else:
        rendered = lab.instructions_text
    if not rendered:
        print(f"No instructions found in {args.file}", file=sys.stderr)
        return 1
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"wrote -> {args.output}  ({len(rendered):,} chars)")
    else:
        sys.stdout.write(rendered + "\n")
    return 0


# --------------------------------------------------------------------------
# pkt config
# --------------------------------------------------------------------------
def _unescape_config_lines(lines: Sequence[bytes]) -> str:
    return "\n".join(unescape_xml_text(ln.decode("utf-8", "replace")) for ln in lines)


def cmd_config(args: argparse.Namespace) -> int:
    """Dump IOS running or startup configurations from a ``.pkt`` or ``.pka``."""
    container = _load(args.file)
    lab = Lab.from_bytes(container.xml)
    net_choice: str = args.network
    if net_choice == "working":
        net = lab.working_network
    elif net_choice == "initial":
        net = lab.initial_network
    else:
        net = lab.answer_network
    if net is None:
        print(f"error: network slot {net_choice!r} not present in {args.file}", file=sys.stderr)
        return 2

    devices = net.devices
    if args.device is not None:
        devices = [d for d in devices if d.name == args.device]
        if not devices:
            print(f"error: device {args.device!r} not found in {net_choice} network", file=sys.stderr)
            return 2

    written = 0
    out_dir: Path | None = args.output
    used_cfg_names: set[str] = set()
    for dev in devices:
        lines = dev.startup_config if args.startup else dev.running_config
        if not lines:
            continue
        rendered = _unescape_config_lines(lines)
        written += 1
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            suffix = "startup" if args.startup else "running"
            base = _safe_name(dev.name)
            stem = base
            idx = 2
            while stem in used_cfg_names:
                stem = f"{base}_{idx}"
                idx += 1
            used_cfg_names.add(stem)
            fname = f"{stem}.{suffix}.cfg"
            (out_dir / fname).write_bytes((rendered + "\n").encode("utf-8"))
        else:
            kind_lbl = "startup-config" if args.startup else "running-config"
            print(f"! === {dev.name} ({dev.model}) [{net_choice} {kind_lbl}] ===")
            sys.stdout.write(rendered + "\n\n")

    if written == 0:
        print(f"No {'startup' if args.startup else 'running'} configs found.", file=sys.stderr)
        return 1
    if out_dir is not None:
        print(f"configs -> {out_dir}/  ({written} device configs)")
    return 0


# --------------------------------------------------------------------------
# CLI wiring
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=_PROG,
        description="Read, write and compare Cisco Packet Tracer .pkt/.pka containers.",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("info", help="describe a container")
    p.add_argument("file", type=Path)
    p.add_argument("--no-verify", action="store_true", help="skip AEAD tag check")
    p.add_argument(
        "--format", default=None, choices=sorted(FORMATS),
        help="force a container flavour instead of detecting it",
    )
    p.add_argument("--json", action="store_true", help="print machine-readable JSON output")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser(
        "unpack",
        help="extract XML, device configs and a topology graph",
    )
    p.add_argument("file", type=Path)
    p.add_argument("-o", "--output", type=Path, required=True, help="output directory")
    p.add_argument("--no-verify", action="store_true", help="skip AEAD tag check")
    p.add_argument(
        "--format", default=None, choices=sorted(FORMATS),
        help="force a container flavour instead of detecting it",
    )
    p.add_argument(
        "--configs", action="store_true", default=True,
        help="write per-device IOS running configs (default on)",
    )
    p.add_argument(
        "--no-configs", dest="configs", action="store_false",
        help="skip per-device IOS running configs",
    )
    p.add_argument(
        "--topology", action="store_true", default=True,
        help="write topology.dot and topology.json (default on)",
    )
    p.add_argument(
        "--no-topology", dest="topology", action="store_false",
        help="skip the topology graph",
    )
    p.set_defaults(func=cmd_unpack)

    p = sub.add_parser("pack", help="build a container from XML")
    p.add_argument("file", type=Path, help="input XML file")
    p.add_argument("-o", "--output", type=Path, required=True)
    p.add_argument(
        "--format", default=None, choices=sorted(FORMATS),
        help=f"container flavour (default: the --original file's, else {DEFAULT_FORMAT})",
    )
    p.add_argument("--level", type=int, default=-1, help="zlib level (-1 default)")
    p.add_argument(
        "--original", type=Path, default=None, metavar="FILE",
        help="container the XML was unpacked from; if the XML is unchanged its "
        "compressed stream is reused, so the output matches FILE byte for byte",
    )
    p.add_argument("--force", action="store_true", help="overwrite the output")
    p.add_argument("--verify", action="store_true", help="decode again and compare")
    p.set_defaults(func=cmd_pack)

    p = sub.add_parser("export", help="render topology for external tooling")
    p.add_argument("file", type=Path)
    p.add_argument("--format", default="graphviz", choices=sorted(EXPORTERS))
    p.add_argument("-o", "--output", type=Path, help="write to file instead of stdout")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("diff", help="compare two containers or embedded .pka networks")
    p.add_argument("file_a", type=Path)
    p.add_argument("file_b", type=Path, nargs="?", default=None)
    p.add_argument(
        "--activity",
        default=None,
        choices=["initial:answer", "working:answer", "initial:working"],
        help="compare two embedded networks inside a single .pka activity",
    )
    p.add_argument(
        "--ignore-layout",
        action="store_true",
        help="ignore logical canvas (x, y) position differences",
    )
    p.add_argument("--json", action="store_true", help="print machine-readable JSON diff")
    p.add_argument("-u", "--unified", action="store_true", help="emit a unified XML diff")
    p.add_argument("-C", "--context", type=int, default=3)
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser(
        "audit",
        help="count services and prove each counted item distinct",
    )
    p.add_argument("file", type=Path)
    p.add_argument(
        "--templates",
        type=Path,
        default=None,
        help="device_templates.json: classify template-carried records as leftovers",
    )
    p.add_argument(
        "--bundled-templates",
        action="store_true",
        help="classify leftovers using the package's bundled template library",
    )
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser(
        "grade",
        help="headlessly grade .pka or .pkt student submissions",
    )
    p.add_argument("files", nargs="+", type=Path, help="submission file(s) (.pka or .pkt)")
    p.add_argument(
        "--against",
        type=Path,
        default=None,
        metavar="FILE",
        help="master .pka activity or solution .pkt to grade against (tamper-proof)",
    )
    p.add_argument(
        "--pass-threshold",
        type=float,
        default=100.0,
        metavar="PCT",
        help="minimum percentage required to pass (default: 100.0)",
    )
    p.add_argument(
        "--categories",
        default=None,
        help="comma-separated category filter (e.g. Ip,Routing,Switching,Physical,Acl)",
    )
    p.add_argument(
        "--show-passed",
        action="store_true",
        help="include passed items in text output (default: show failed items only)",
    )
    p.add_argument(
        "--csv",
        type=Path,
        default=None,
        metavar="FILE",
        help="write a CSV gradebook summary to FILE",
    )
    p.add_argument(
        "--workers",
        type=int,
        default=None,
        help="thread-pool worker count for batch grading",
    )
    p.add_argument(
        "--continue-on-error",
        action="store_true",
        help="record per-file errors as failed reports instead of aborting batch grading",
    )
    p.add_argument("--rubric", action="store_true", help="list all graded rubric items without failing")
    p.add_argument("--json", action="store_true", help="emit grading report as JSON")
    p.set_defaults(func=cmd_grade)

    p = sub.add_parser("instructions", help="extract activity instructions from a .pka")
    p.add_argument("file", type=Path)
    p.add_argument("--raw", action="store_true", help="emit raw HTML instead of plain text")
    p.add_argument("-o", "--output", type=Path, default=None, help="write to file instead of stdout")
    p.set_defaults(func=cmd_instructions)

    p = sub.add_parser("config", help="dump device IOS running or startup configs")
    p.add_argument("file", type=Path)
    p.add_argument(
        "--network",
        default="working",
        choices=["working", "initial", "answer"],
        help="embedded network slot to read (default: working)",
    )
    p.add_argument("--startup", action="store_true", help="dump startup-config instead of running-config")
    p.add_argument("--device", default=None, help="filter to a single device by name")
    p.add_argument("-o", "--output", type=Path, default=None, help="write per-device .cfg files into DIR")
    p.set_defaults(func=cmd_config)

    return ap


def main(argv: Sequence[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        return int(args.func(args))
    except PacketTracerError as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
