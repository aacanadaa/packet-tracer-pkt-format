"""Topology export to standard tooling formats.

These render the *model* (devices, ports, links) rather than the raw XML, so
they are inherently lossy with respect to Packet Tracer metadata — by design.
Round-tripping a lab is done with :mod:`pkt_core.codec`; exporting is for
interoperability.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Callable

from pkt_core.errors import PacketTracerError
from pkt_core.grade.extractors import _canonical_port_name, _extract_port_ipv6_addrs
from pkt_core.models import Device, Lab, Link
from pkt_core.xml.nodes import unescape_xml_text

__all__ = [
    "EXPORTERS",
    "export",
    "to_graphviz",
    "to_netbox",
    "to_containerlab",
    "to_mermaid",
    "ExportError",
]


class ExportError(PacketTracerError, ValueError):
    """An unknown export format was requested."""


def _escape(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def _mermaid_escape(value: str) -> str:
    """Escape text for a Mermaid quoted node or edge label."""
    return (
        value.replace("&", "&amp;")
        .replace('"', "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\r\n", " ")
        .replace("\n", " ")
        .replace("\r", " ")
    )


_YAML_RESERVED = frozenset({"true", "false", "yes", "no", "on", "off", "null", "~"})


def _yaml_quote(value: str) -> str:
    """Safely render a YAML scalar, double-quoting anything not a bare identifier."""
    if (
        value
        and value.lower() not in _YAML_RESERVED
        and (value[0].isalpha() or value[0] == "_")
        and all(ch.isalnum() or ch in "-_" for ch in value)
    ):
        return value
    return json.dumps(value, ensure_ascii=False)


def _yaml_key(value: str) -> str:
    """Make a device name safe as a YAML mapping key.

    Packet Tracer allows spaces and punctuation in device names
    (``"Power Distribution Device0"``); containerlab node names must be
    identifier-like.
    """
    cleaned = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in value)
    return cleaned.strip("-") or "unnamed"


def _nodes(lab: Lab) -> list[Device]:
    return lab.devices


def _edges(lab: Lab) -> list[Link]:
    return lab.links


def _endpoint_map(lab: Lab, values: list[str] | None = None) -> dict[str, str]:
    """Map every endpoint identifier a cable may use onto per-device values.

    Cables reference devices two ways: ``<FROM>save-ref-id:...`` (matching
    ``<ENGINE><SAVE_REF_ID>``) and ``<FROM_DEVICE_MEM_ADDR>`` (matching
    ``<WORKSPACE><LOGICAL><DEV_ADDR>``). ``SAVE_REF_ID`` is unique per device
    even when multiple devices of the same model share a template ``DEV_ADDR``
    or duplicate device names, so it is indexed directly alongside ``DEV_ADDR``.
    Device names are populated in a second pass as a fallback so a numeric
    device name can never shadow another device's ``DEV_ADDR``.
    """
    nodes = _nodes(lab)
    targets = values if values is not None else [dev.name for dev in nodes]
    mapped: dict[str, str] = {}
    for dev, target in zip(nodes, targets):
        if dev.save_ref_id:
            mapped[dev.save_ref_id] = target
        if dev.dev_addr:
            mapped.setdefault(dev.dev_addr, target)
    for dev, target in zip(nodes, targets):
        if dev.name:
            mapped.setdefault(dev.name, target)
    for link in _edges(lab):
        cable = link.cable
        if cable is None:
            continue
        for addr, ref in (
            (cable.from_device_addr, cable.from_ref),
            (cable.to_device_addr, cable.to_ref),
        ):
            if addr and addr in mapped and ref:
                mapped.setdefault(ref, mapped[addr])
    return mapped


def _endpoint_names(lab: Lab) -> dict[str, str]:
    """Map every endpoint identifier a cable may use onto a device name."""
    return _endpoint_map(lab)


def _resolve_link_endpoints(link: Link, resolve: dict[str, str]) -> tuple[str, str] | None:
    cable = link.cable
    if cable is None:
        return None
    a = (
        resolve.get(cable.from_ref)
        or resolve.get(cable.from_device_addr)
        or cable.from_ref
        or cable.from_device_addr
    )
    b = (
        resolve.get(cable.to_ref)
        or resolve.get(cable.to_device_addr)
        or cable.to_ref
        or cable.to_device_addr
    )
    if not a and not b:
        return None
    return (a, b)


# --------------------------------------------------------------------------
# Graphviz
# --------------------------------------------------------------------------
def to_graphviz(lab: Lab, *, name: str = "topology") -> str:
    """Render the topology as a Graphviz DOT graph.

    Devices are nodes labelled ``name\\nkind model``; links are edges labelled
    with the two port names. Cable-less links (wireless) are drawn dashed.
    """
    lines: list[str] = [
        f'digraph "{_escape(name)}" {{',
        "  graph [rankdir=LR, splines=true];",
        "  node  [shape=box, style=rounded, fontname=\"Helvetica\"];",
        "  edge  [fontname=\"Helvetica\", fontsize=10];",
    ]
    nodes = _nodes(lab)
    node_keys: list[str] = []
    for i, dev in enumerate(nodes):
        key = f"d{i}"
        node_keys.append(key)
        subtitle = f"{dev.kind} {dev.model}".strip()
        label = f"{_escape(dev.name)}\\n{_escape(subtitle)}" if subtitle else _escape(dev.name)
        lines.append(f'  {key} [label="{label}"];')

    valid_keys = set(node_keys)
    resolve = _endpoint_map(lab, node_keys)
    for link in _edges(lab):
        endpoints = _resolve_link_endpoints(link, resolve)
        if endpoints is None:
            continue
        src, dst = endpoints
        if src not in valid_keys or dst not in valid_keys:
            continue
        ports = link.port_names
        label = " — ".join(ports) if ports else link.type
        style = "dashed" if not link.cable_type else "solid"
        lines.append(
            f'  {src} -> {dst} [dir=none, style={style}, label="{_escape(label)}"];'
        )
    lines.append("}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# NetBox
# --------------------------------------------------------------------------
_NB_IFACE_RE = re.compile(r"^interface\s+(\S+)\s*$", re.I)
_NB_IPV4_RE = re.compile(
    r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(?:\s+secondary)?\s*$",
    re.I,
)
_NB_IPV6_RE = re.compile(r"^ipv6\s+address\s+(\S+)(?:\s+(?:eui-64|link-local))?\s*$", re.I)
_NB_END_KINDS = frozenset({"pc", "laptop", "server", "tabletpc", "pda", "printer"})


def _ipv4_to_cidr(ip: str, mask: str) -> str:
    if not ip or ip == "0.0.0.0":
        return ""
    if not mask or mask == "0.0.0.0":
        return ip
    try:
        return str(ipaddress.IPv4Interface(f"{ip}/{mask}"))
    except ValueError:
        return f"{ip}/{mask}"


def _port_media_family(port_type: str) -> str:
    low = port_type.lower()
    if "tengigabitethernet" in low:
        return "TenGigabitEthernet"
    if "gigabitethernet" in low or "gige" in low:
        return "GigabitEthernet"
    if "fastethernet" in low:
        return "FastEthernet"
    if "serial" in low:
        return "Serial"
    if "wireless" in low:
        return "Wireless"
    if "ethernet" in low:
        return "Ethernet"
    return ""


def _iface_media_family(iface_name: str) -> str:
    for fam in (
        "TenGigabitEthernet",
        "GigabitEthernet",
        "FastEthernet",
        "Serial",
        "Wireless",
        "Ethernet",
    ):
        if iface_name.startswith(fam) and "." not in iface_name:
            return fam
    return ""


def _parse_ios_interfaces_for_netbox(dev: Device) -> tuple[list[str], dict[str, list[str]]]:
    """Return ``(declared_order, {iface_name: [cidr_or_ipv6, ...]})`` from running config."""
    order: list[str] = []
    addrs: dict[str, list[str]] = {}
    cur: str | None = None
    for raw_line in dev.running_config:
        line = unescape_xml_text(raw_line.decode("utf-8", "replace"))
        s = line.strip()
        if not s or s == "!":
            continue
        if not line.startswith(" "):
            cur = None
            if s.lower() == "end":
                break
            m = _NB_IFACE_RE.match(s)
            if m:
                cur = _canonical_port_name(m.group(1))
                if cur not in addrs:
                    order.append(cur)
                    addrs[cur] = []
            continue
        if cur is None:
            continue
        m4 = _NB_IPV4_RE.match(s)
        if m4:
            cidr = _ipv4_to_cidr(m4.group(1), m4.group(2))
            if cidr and cidr not in addrs[cur]:
                addrs[cur].append(cidr)
            continue
        m6 = _NB_IPV6_RE.match(s)
        if m6:
            v6 = m6.group(1)
            if v6 not in addrs[cur]:
                addrs[cur].append(v6)
    return order, addrs


def to_netbox(lab: Lab) -> str:
    """Render devices and interfaces as a NetBox-style JSON inventory.

    This is a plain inventory import, not a NetBox REST payload: device names,
    platforms, interface names (matched to IOS/cable port names), IP addresses,
    MACs and link peers. Cable-less links are omitted because NetBox has no
    peer to record.
    """
    nodes = _nodes(lab)
    idx_keys = [str(i) for i in range(len(nodes))]
    idx_resolve = _endpoint_map(lab, idx_keys)
    name_resolve = _endpoint_names(lab)

    cable_ports_by_dev: dict[int, list[str]] = {i: [] for i in range(len(nodes))}
    cables: list[dict[str, object]] = []
    for link in _edges(lab):
        endpoints = _resolve_link_endpoints(link, name_resolve)
        if endpoints is None:
            continue
        ports = link.port_names
        port_a = ports[0] if ports else None
        port_b = ports[1] if len(ports) > 1 else None
        name_a, name_b = endpoints
        cables.append(
            {
                "type": link.cable_type or link.type,
                "a": {"device": name_a, "port": port_a},
                "b": {"device": name_b, "port": port_b},
                "length": link.cable.length if link.cable else None,
            }
        )
        idx_eps = _resolve_link_endpoints(link, idx_resolve)
        if idx_eps is not None:
            ia, ib = idx_eps
            if ia.isdigit() and port_a and port_a not in cable_ports_by_dev[int(ia)]:
                cable_ports_by_dev[int(ia)].append(port_a)
            if ib.isdigit() and port_b and port_b not in cable_ports_by_dev[int(ib)]:
                cable_ports_by_dev[int(ib)].append(port_b)

    devices: list[dict[str, object]] = []
    for dev_idx, dev in enumerate(nodes):
        ios_order, ios_addrs = _parse_ios_interfaces_for_netbox(dev)
        ios_by_fam: dict[str, list[str]] = {}
        for iname in ios_order:
            fam = _iface_media_family(iname)
            if fam:
                ios_by_fam.setdefault(fam, []).append(iname)
        cable_by_fam: dict[str, list[str]] = {}
        for pname in cable_ports_by_dev[dev_idx]:
            fam = _iface_media_family(_canonical_port_name(pname))
            if fam:
                cable_by_fam.setdefault(fam, []).append(pname)

        is_end = dev.kind.lower() in _NB_END_KINDS
        fam_counters: dict[str, int] = {}
        used_names: set[str] = set()
        interfaces: list[dict[str, object]] = []

        for idx, port in enumerate(dev.ports):
            fam = _port_media_family(port.type)
            pos = fam_counters.get(fam, 0)
            if fam:
                fam_counters[fam] = pos + 1

            if fam and pos < len(ios_by_fam.get(fam, [])):
                iname = ios_by_fam[fam][pos]
            elif fam and pos < len(cable_by_fam.get(fam, [])):
                iname = cable_by_fam[fam][pos]
            elif is_end and fam:
                iname = f"{fam}{pos}"
            else:
                iname = f"iface{idx}"

            used_names.add(iname)
            ip_list: list[str] = []
            cfg = port.config
            cidr4 = _ipv4_to_cidr(cfg.ip_address, cfg.subnet_mask)
            if cidr4:
                ip_list.append(cidr4)
            for v6 in _extract_port_ipv6_addrs(port.element):
                if v6 not in ip_list:
                    ip_list.append(v6)
            for addr in ios_addrs.get(_canonical_port_name(iname), []):
                if addr not in ip_list:
                    ip_list.append(addr)

            interfaces.append(
                {
                    "name": iname,
                    "type": port.type,
                    "mac_address": port.mac_address or None,
                    "speed": port.bandwidth or None,
                    "enabled": port.power,
                    "ip_addresses": ip_list,
                }
            )

        # Include any cable-referenced ports or addressed logical IOS interfaces (SVIs/subifs/loopbacks)
        for pname in cable_ports_by_dev[dev_idx]:
            if pname not in used_names and _canonical_port_name(pname) not in used_names:
                used_names.add(pname)
                interfaces.append(
                    {
                        "name": pname,
                        "type": "virtual",
                        "mac_address": None,
                        "speed": None,
                        "enabled": True,
                        "ip_addresses": list(ios_addrs.get(_canonical_port_name(pname), [])),
                    }
                )
        for iname in ios_order:
            if iname not in used_names and ios_addrs.get(iname):
                used_names.add(iname)
                interfaces.append(
                    {
                        "name": iname,
                        "type": "virtual",
                        "mac_address": None,
                        "speed": None,
                        "enabled": True,
                        "ip_addresses": list(ios_addrs[iname]),
                    }
                )

        devices.append(
            {
                "name": dev.name,
                "device_type": {"manufacturer": "Cisco", "model": dev.model},
                "device_role": dev.kind,
                "position": {"x": dev.position[0], "y": dev.position[1]},
                "cluster": dev.cluster_id or None,
                "interfaces": interfaces,
            }
        )

    return json.dumps(
        {
            "format": "pkt-core/netbox-inventory",
            "lab": lab.summary(),
            "devices": devices,
            "cables": cables,
        },
        indent=2,
    ) + "\n"


# --------------------------------------------------------------------------
# containerlab
# --------------------------------------------------------------------------
def to_containerlab(lab: Lab, *, topology_name: str = "pkt") -> str:
    """Render the topology as a containerlab topology YAML stub.

    Containerlab runs containers, so this maps Packet Tracer devices onto
    placeholder kinds rather than inventing images. It is a starting point for
    a lab, not a runnable definition.
    """
    lines: list[str] = [
        f"name: {_yaml_quote(topology_name)}",
        "topology:",
    ]
    nodes = _nodes(lab)
    used_keys: set[str] = set()
    node_keys: list[str] = []
    if not nodes:
        lines.append("  nodes: {}")
    else:
        lines.append("  nodes:")
        for dev in nodes:
            base = _yaml_key(dev.name)
            node_key = base
            suffix = 2
            while node_key in used_keys:
                node_key = f"{base}-{suffix}"
                suffix += 1
            used_keys.add(node_key)
            node_keys.append(node_key)
            kind = _yaml_key(dev.kind.lower()) or "unknown"
            safe_model = dev.model.replace("\r", " ").replace("\n", " ")
            lines.append(f"    {_yaml_quote(node_key)}:")
            lines.append(f"      kind: {_yaml_quote(kind)}")
            lines.append(f"      # packet-tracer model: {safe_model}")
            if dev.position != (0.0, 0.0):
                lines.append(
                    f"      # canvas position: {dev.position[0]:.0f},{dev.position[1]:.0f}"
                )

    resolve = _endpoint_map(lab, node_keys)
    link_lines: list[str] = []
    for link in _edges(lab):
        endpoints = _resolve_link_endpoints(link, resolve)
        if endpoints is None:
            continue
        raw_a, raw_b = endpoints
        if raw_a not in used_keys or raw_b not in used_keys:
            continue
        ports = link.port_names
        ep_a = f"{raw_a}:{ports[0]}" if (ports and ports[0]) else raw_a
        ep_b = f"{raw_b}:{ports[1]}" if (len(ports) > 1 and ports[1]) else raw_b
        link_lines.append(f"    - endpoints: [{_yaml_quote(ep_a)}, {_yaml_quote(ep_b)}]")

    if not link_lines:
        lines.append("  links: []")
    else:
        lines.append("  links:")
        lines.extend(link_lines)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Mermaid
# --------------------------------------------------------------------------
def to_mermaid(lab: Lab, *, direction: str = "LR") -> str:
    """Render the topology as a Mermaid ``flowchart`` diagram."""
    dir_clean = direction.strip().upper() or "LR"
    lines: list[str] = [f"flowchart {dir_clean}"]
    nodes = _nodes(lab)
    node_keys: list[str] = []
    for i, dev in enumerate(nodes):
        key = f"d{i}"
        node_keys.append(key)
        subtitle = f"{dev.kind} {dev.model}".strip()
        label = (
            f"{_mermaid_escape(dev.name)}<br/>{_mermaid_escape(subtitle)}"
            if subtitle
            else _mermaid_escape(dev.name)
        )
        lines.append(f'  {key}["{label}"]')

    valid_keys = set(node_keys)
    resolve = _endpoint_map(lab, node_keys)
    for link in _edges(lab):
        endpoints = _resolve_link_endpoints(link, resolve)
        if endpoints is None:
            continue
        src, dst = endpoints
        if src not in valid_keys or dst not in valid_keys:
            continue
        ports = link.port_names
        raw_label = " — ".join(p for p in ports if p) if ports else link.type
        edge = "-.-" if not link.cable_type else "---"
        if raw_label:
            lines.append(f'  {src} {edge}|"{_mermaid_escape(raw_label)}"| {dst}')
        else:
            lines.append(f"  {src} {edge} {dst}")
    return "\n".join(lines) + "\n"


#: Registry used by the CLI.
EXPORTERS: dict[str, Callable[[Lab], str]] = {
    "graphviz": to_graphviz,
    "netbox": to_netbox,
    "containerlab": to_containerlab,
    "mermaid": to_mermaid,
}


def export(lab: Lab, fmt: str) -> str:
    """Render ``lab`` in the named format.

    Raises:
        ExportError: if the format is not registered.
    """
    try:
        fn = EXPORTERS[fmt]
    except KeyError as exc:
        raise ExportError(
            f"unknown export format {fmt!r}; choose from {', '.join(sorted(EXPORTERS))}"
        ) from exc
    return fn(lab)
