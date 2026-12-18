"""Semantic comparison of two Packet Tracer documents.

Text diffing the XML is nearly useless on these files: the documents are huge,
ordering is stable but incidental, and the interesting question is "what
changed in the network?". This module compares the *model* — devices, ports,
links, canvas placement and running config — and reports additions, removals
and changes by name.

Caveat, from the corpus: ``<LINE>`` running-config text carries raw control
characters (the Cisco ``banner motd ^C...^C`` delimiters), so config lines are
compared as :class:`bytes` and never decoded.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field

from pkt_core.models import Device, Lab, Link, RunningConfig

__all__ = ["DeviceDiff", "LinkDiff", "ConfigDiff", "LabDiff", "diff_labs"]


@dataclass(slots=True)
class DeviceDiff:
    """How one device differs between two documents."""

    name: str
    added: bool = False
    removed: bool = False
    changes: dict[str, tuple[str, str]] = field(default_factory=dict)
    port_changes: dict[str, tuple[str, str]] = field(default_factory=dict)


@dataclass(slots=True)
class LinkDiff:
    """How one link differs between two documents."""

    identity: str
    added: bool = False
    removed: bool = False
    changes: dict[str, tuple[str, str]] = field(default_factory=dict)


@dataclass(slots=True)
class ConfigDiff:
    """Line-level change in a device's IOS running configuration."""

    device: str
    added: list[bytes] = field(default_factory=list)
    removed: list[bytes] = field(default_factory=list)


@dataclass(slots=True)
class LabDiff:
    """The complete semantic difference between two documents."""

    devices: list[DeviceDiff] = field(default_factory=list)
    links: list[LinkDiff] = field(default_factory=list)
    configs: list[ConfigDiff] = field(default_factory=list)
    startup_configs: list[ConfigDiff] = field(default_factory=list)
    meta_changes: dict[str, tuple[str, str]] = field(default_factory=dict)

    @property
    def identical(self) -> bool:
        return not (
            self.devices
            or self.links
            or self.configs
            or self.startup_configs
            or self.meta_changes
        )

    def as_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this diff."""
        return {
            "identical": self.identical,
            "meta_changes": {
                k: {"from": va, "to": vb} for k, (va, vb) in sorted(self.meta_changes.items())
            },
            "devices": [
                {
                    "name": d.name,
                    "added": d.added,
                    "removed": d.removed,
                    "changes": {
                        k: {"from": va, "to": vb} for k, (va, vb) in sorted(d.changes.items())
                    },
                    "port_changes": {
                        k: {"from": va, "to": vb}
                        for k, (va, vb) in sorted(d.port_changes.items())
                    },
                }
                for d in self.devices
            ],
            "links": [
                {
                    "identity": lk.identity,
                    "added": lk.added,
                    "removed": lk.removed,
                    "changes": {
                        k: {"from": va, "to": vb} for k, (va, vb) in sorted(lk.changes.items())
                    },
                }
                for lk in self.links
            ],
            "configs": [
                {
                    "device": c.device,
                    "added": [ln.decode("utf-8", "replace") for ln in c.added],
                    "removed": [ln.decode("utf-8", "replace") for ln in c.removed],
                }
                for c in self.configs
            ],
            "startup_configs": [
                {
                    "device": c.device,
                    "added": [ln.decode("utf-8", "replace") for ln in c.added],
                    "removed": [ln.decode("utf-8", "replace") for ln in c.removed],
                }
                for c in self.startup_configs
            ],
        }

    def summary_lines(self) -> list[str]:
        """Human-readable rendering, one line per difference."""
        out: list[str] = []
        for key, (a, b) in sorted(self.meta_changes.items()):
            out.append(f"~ {key}: {a!r} -> {b!r}")
        for d in self.devices:
            if d.added:
                out.append(f"+ device {d.name}")
                continue
            if d.removed:
                out.append(f"- device {d.name}")
                continue
            for k, (a, b) in sorted(d.changes.items()):
                out.append(f"~ device {d.name}.{k}: {a!r} -> {b!r}")
            for k, (a, b) in sorted(d.port_changes.items()):
                out.append(f"~ device {d.name}.port[{k}]: {a!r} -> {b!r}")
        for link in self.links:
            if link.added:
                out.append(f"+ link {link.identity}")
                continue
            if link.removed:
                out.append(f"- link {link.identity}")
                continue
            for k, (a, b) in sorted(link.changes.items()):
                out.append(f"~ link {link.identity}.{k}: {a!r} -> {b!r}")
        for c in self.configs:
            for line in c.added:
                out.append(f"+ config {c.device}: {line!r}")
            for line in c.removed:
                out.append(f"- config {c.device}: {line!r}")
        for c in self.startup_configs:
            for line in c.added:
                out.append(f"+ startup-config {c.device}: {line!r}")
            for line in c.removed:
                out.append(f"- startup-config {c.device}: {line!r}")
        return out


def _device_vlans_summary(dev: Device) -> str:
    eng = dev.engine
    if eng is None:
        return ""
    vlans_el = eng.find("VLANS")
    if vlans_el is None:
        return ""
    pairs = sorted(
        (v.get("number") or "", v.get("name") or "")
        for v in vlans_el.find_all("VLAN")
        if (v.get("number") or "").strip()
    )
    return ",".join(f"{num}:{name}" for num, name in pairs)


def _device_services_summary(dev: Device) -> str:
    srv = dev.services
    if srv is None:
        return ""
    parts: list[str] = []
    if srv.aaa_clients:
        items = sorted(f"{c.host_ip}:{c.server_type}" for c in srv.aaa_clients)
        parts.append("aaa_clients=" + ",".join(items))
    if srv.aaa_users:
        items = sorted(u.name for u in srv.aaa_users)
        parts.append("aaa_users=" + ",".join(items))
    if srv.dhcp_pools:
        items = sorted(
            f"{p.name}:{p.network}/{p.mask}:gw={p.default_router}:dns={p.dns_server}"
            for p in srv.dhcp_pools
        )
        parts.append("dhcp_pools=" + ",".join(items))
    if srv.dns_records:
        items = sorted(f"{r.record_type}:{r.name}={r.ip_address}" for r in srv.dns_records)
        parts.append("dns_records=" + ",".join(items))
    if srv.ftp_accounts:
        items = sorted(f"{a.username}:{a.permissions}" for a in srv.ftp_accounts)
        parts.append("ftp_accounts=" + ",".join(items))
    return ";".join(parts)


def _device_fields(dev: Device, *, ignore_layout: bool = False) -> dict[str, str]:
    eng = dev.engine
    eng_gw = ""
    eng_dns = ""
    eng_gw6 = ""
    if eng is not None:
        gw_el = eng.find("GATEWAY")
        if gw_el is not None:
            eng_gw = gw_el.text.strip()
        else:
            eng_gw = dev.gateway
        gw6_el = eng.find("GATEWAYV6")
        if gw6_el is not None:
            eng_gw6 = gw6_el.text.strip()
        dns_el = eng.find("DNS_CLIENT")
        if dns_el is not None:
            sip = dns_el.find("SERVER_IP")
            if sip is not None:
                eng_dns = sip.text.strip()
    fields: dict[str, str] = {
        "kind": dev.kind,
        "model": dev.model,
        "powered": str(dev.powered),
        "description": dev.description,
        "cluster": dev.cluster_id,
        "gateway": eng_gw,
        "gateway_v6": eng_gw6,
        "dns": eng_dns,
        "vlans": _device_vlans_summary(dev),
        "services": _device_services_summary(dev),
    }
    if not ignore_layout:
        fields["x"] = f"{dev.position[0]:.0f}"
        fields["y"] = f"{dev.position[1]:.0f}"
    return fields


def _port_ipv6_summary(port_el: object) -> str:
    from pkt_core.xml.nodes import XmlElement

    if not isinstance(port_el, XmlElement):
        return ""
    box = port_el.find("IPV6_ADDRESSES")
    if box is None:
        return ""
    entries: list[str] = []
    for entry in box.find_all("IPV6_ADDRESS"):
        addr_el = entry.find("ADDRESS")
        pref_el = entry.find("PREFIX")
        addr = addr_el.text.strip() if addr_el is not None else entry.text.strip()
        pref = pref_el.text.strip() if pref_el is not None else ""
        if addr:
            entries.append(f"{addr}/{pref}" if (pref and "/" not in addr) else addr)
    if entries:
        return ",".join(entries)
    return box.text.strip()


def _port_fields(dev: Device) -> dict[str, str]:
    # Keyed by MAC so adding a module does not renumber every later port; only
    # MAC-less ports fall back to position. MACs can repeat (PT gives serial
    # ports the first Ethernet MAC), so repeats get a counted key.
    out: dict[str, str] = {}
    counts: dict[str, int] = {}
    for i, port in enumerate(dev.ports):
        base = port.mac_address or f"{i}:{port.type}"
        n = counts[base] = counts.get(base, 0) + 1
        cfg = port.config
        extras: list[str] = [
            f"power={port.power}",
        ]
        if port.clock_rate:
            extras.append(f"clock={port.clock_rate}")
        if cfg.ip_address and cfg.ip_address != "0.0.0.0":
            extras.append(f"ip={cfg.ip_address}/{cfg.subnet_mask}")
        if cfg.gateway and cfg.gateway != "0.0.0.0":
            extras.append(f"gw={cfg.gateway}")
        if cfg.dns and cfg.dns != "0.0.0.0":
            extras.append(f"dns={cfg.dns}")
        if cfg.dhcp_enabled:
            extras.append("dhcp=True")
        v6 = _port_ipv6_summary(port.element)
        if v6:
            extras.append(f"ipv6={v6}")
        out[base if n == 1 else f"{base} #{n}"] = (
            f"{port.type} bw={port.bandwidth} duplex={port.full_duplex} "
            f"mac={port.mac_address} {' '.join(extras)}"
        )
    return out


def _endpoint_resolver(lab: Lab, indexed_devices: dict[str, Device]) -> dict[str, str]:
    names: dict[str, str] = {}
    for ident, dev in indexed_devices.items():
        if dev.save_ref_id:
            names[dev.save_ref_id] = ident
        if dev.dev_addr:
            names.setdefault(dev.dev_addr, ident)
    for link in lab.links:
        cable = link.cable
        if cable is None:
            continue
        for addr, ref in (
            (cable.from_device_addr, cable.from_ref),
            (cable.to_device_addr, cable.to_ref),
        ):
            if addr and addr in names and ref:
                names.setdefault(ref, names[addr])
    return names


def _link_identity(link: Link, resolve: dict[str, str]) -> str:
    cable = link.cable
    if cable is None:
        return f"(no endpoints:{link.type})" if link.type else "(no endpoints)"
    a_dev = (
        resolve.get(cable.from_ref)
        or resolve.get(cable.from_device_addr)
        or cable.from_ref
        or cable.from_device_addr
    )
    b_dev = (
        resolve.get(cable.to_ref)
        or resolve.get(cable.to_device_addr)
        or cable.to_ref
        or cable.to_device_addr
    )
    ports = cable.ports
    a_port = ports[0] if len(ports) > 0 else ""
    b_port = ports[1] if len(ports) > 1 else ""
    ep_a = f"{a_dev}:{a_port}" if a_port else a_dev
    ep_b = f"{b_dev}:{b_port}" if b_port else b_dev
    lo, hi = sorted((ep_a, ep_b))
    return f"{lo} <-> {hi}"


def _index_links(lab: Lab, indexed_devices: dict[str, Device]) -> dict[str, tuple[str, str]]:
    resolve = _endpoint_resolver(lab, indexed_devices)
    counts: dict[str, int] = {}
    indexed: dict[str, tuple[str, str]] = {}
    for link in lab.links:
        base = _link_identity(link, resolve)
        idx = counts.get(base, 0) + 1
        counts[base] = idx
        ident = base if idx == 1 else f"{base} #{idx}"
        indexed[ident] = (link.type, link.cable_type)
    return indexed


def _index_devices(lab: Lab) -> dict[str, Device]:
    counts: dict[str, int] = {}
    indexed: dict[str, Device] = {}
    for dev in lab.devices:
        base = dev.name or "<unnamed>"
        idx = counts.get(base, 0) + 1
        counts[base] = idx
        ident = base if idx == 1 else f"{base} #{idx}"
        indexed[ident] = dev
    return indexed


def _config_for(dev: Device, section: str = "RUNNINGCONFIG") -> list[bytes]:
    node = dev.element.find("ENGINE")
    if node is None:
        return []
    cfg = node.find(section)
    return RunningConfig.from_element(cfg).lines if cfg is not None else []


def _diff_config_lines(name: str, ca: list[bytes], cb: list[bytes]) -> ConfigDiff | None:
    if ca == cb:
        return None
    added: list[bytes] = []
    removed: list[bytes] = []
    matcher = difflib.SequenceMatcher(None, ca, cb, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "insert":
            added.extend(cb[j1:j2])
        elif tag == "delete":
            removed.extend(ca[i1:i2])
        elif tag == "replace":
            removed.extend(ca[i1:i2])
            added.extend(cb[j1:j2])
    if added or removed:
        return ConfigDiff(device=name, added=added, removed=removed)
    return None


def diff_labs(a: Lab, b: Lab, *, ignore_layout: bool = False) -> LabDiff:
    """Compare two documents semantically.

    Devices and links are matched **by name / endpoint identity**, so a document
    reorder shows as no change. Pass ``ignore_layout=True`` to ignore canvas
    ``(x, y)`` coordinate changes.
    """
    result = LabDiff()

    for key in ("version",):
        va, vb = a.version, b.version
        if va != vb:
            result.meta_changes[key] = (va, vb)

    if a.is_activity != b.is_activity:
        result.meta_changes["is_activity"] = (str(a.is_activity), str(b.is_activity))

    a_devs = _index_devices(a)
    b_devs = _index_devices(b)

    for name in sorted(set(a_devs) | set(b_devs)):
        da, db = a_devs.get(name), b_devs.get(name)
        if db is None:
            result.devices.append(DeviceDiff(name=name, removed=True))
            continue
        if da is None:
            result.devices.append(DeviceDiff(name=name, added=True))
            continue
        fa = _device_fields(da, ignore_layout=ignore_layout)
        fb = _device_fields(db, ignore_layout=ignore_layout)
        changes = {k: (fa[k], fb[k]) for k in fa if fa[k] != fb[k]}
        pa, pb = _port_fields(da), _port_fields(db)
        port_changes = {
            k: (pa.get(k, ""), pb.get(k, ""))
            for k in sorted(set(pa) | set(pb))
            if pa.get(k) != pb.get(k)
        }
        if changes or port_changes:
            result.devices.append(
                DeviceDiff(name=name, changes=changes, port_changes=port_changes)
            )

    a_links = _index_links(a, a_devs)
    b_links = _index_links(b, b_devs)

    for ident in sorted(set(a_links) | set(b_links)):
        if ident not in b_links:
            result.links.append(LinkDiff(identity=ident, removed=True))
        elif ident not in a_links:
            result.links.append(LinkDiff(identity=ident, added=True))
        else:
            atype, acable = a_links[ident]
            btype, bcable = b_links[ident]
            link_changes: dict[str, tuple[str, str]] = {}
            if atype != btype:
                link_changes["type"] = (atype, btype)
            if acable != bcable:
                link_changes["cable"] = (acable, bcable)
            if link_changes:
                result.links.append(LinkDiff(identity=ident, changes=link_changes))

    for name in sorted(set(a_devs) & set(b_devs)):
        rc_diff = _diff_config_lines(
            name,
            _config_for(a_devs[name], "RUNNINGCONFIG"),
            _config_for(b_devs[name], "RUNNINGCONFIG"),
        )
        if rc_diff is not None:
            result.configs.append(rc_diff)
        sc_diff = _diff_config_lines(
            name,
            _config_for(a_devs[name], "STARTUPCONFIG"),
            _config_for(b_devs[name], "STARTUPCONFIG"),
        )
        if sc_diff is not None:
            result.startup_configs.append(sc_diff)

    return result
