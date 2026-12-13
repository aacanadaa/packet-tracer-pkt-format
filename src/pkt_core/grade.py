# SPDX-License-Identifier: GPL-3.0-or-later
"""Fast, headless auto-grader for Cisco Packet Tracer ``.pka`` and ``.pkt`` submissions.

Grades a student's saved ``.pka`` activity (or ``.pkt`` topology) offline in
milliseconds without launching Packet Tracer:

1. **Embedded Activity Grading (``.pka``)**:
   A ``.pka`` file embeds three ``<PACKETTRACER5>`` networks:
   ``[0]`` the student's working/saved network, ``[1]`` the initial network,
   and ``[2]`` the solution/answer network, plus the ``<COMPARISONS>`` and
   ``<INITIALSETUP>`` assessment trees.
   :func:`grade_file` / :func:`grade_lab` evaluates the student's working
   network against both the ``<COMPARISONS>`` scoring tree and the answer
   network.

2. **Tamper-Proof Master Reference Grading (``--against master.pka``)**:
   Because a student could edit the embedded ``<ANSWERNETWORK>`` or
   ``<COMPARISONS>`` tree inside their own ``.pka`` before submitting, passing
   ``against=master_lab`` (or ``pkt grade student.pka --against master.pka``)
   evaluates the student's working network against the **instructor's**
   untouched scoring tree and answer network.

3. **``.pkt``-to-``.pkt`` Rubric Grading (``pkt grade student.pkt --against solution.pkt``)**:
   Derives a structured assessment rubric directly from ``solution.pkt``
   (devices, models, power state, cabled links, end-device IPv4/IPv6/gateway/DNS,
   IOS hostname, interfaces, VLANs, switchport modes, static routes, OSPF/BGP/EIGRP
   stanzas, and server DNS/DHCP/AAA services) and grades ``student.pkt`` against
   it item by item.

4. **Batch Parallel Grading (:func:`grade_batch`)**:
   Grades tens or hundreds of submissions concurrently and emits summary tables,
   JSON, or LMS/GitHub Classroom CSV gradebooks.
"""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
import time
from typing import Iterable, Mapping, Sequence

from html import unescape as _html_unescape
from pkt_core.codec.container import decode_bytes
from pkt_core.models.lab import Lab, Network
from pkt_core.models.network import Device
from pkt_core.models.schema import ScoringNode
from pkt_core.xml.nodes import unescape_xml_text

__all__ = [
    "GradeItem",
    "DeviceScore",
    "GradeReport",
    "grade_lab",
    "grade_bytes",
    "grade_file",
    "grade_batch",
]

_SCAFFOLD_NODES: frozenset[str] = frozenset(
    {
        "Instruction",
        "Resource",
        "ConnectivityTests",
        "CodeTesting",
        "Remote Network",
        "Remote Networks",
        "Encircling Tests",
    }
)

_IFACE_RE = re.compile(r"^interface\s+(\S+)\s*$", re.I)
_IP_ADDR_RE = re.compile(r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(?:\s+secondary)?\s*$", re.I)
_IPV6_ADDR_RE = re.compile(r"^ipv6\s+address\s+(\S+)\s*$", re.I)
_HOSTNAME_RE = re.compile(r"^hostname\s+(\S+)\s*$", re.I)
_DEFAULT_GW_RE = re.compile(r"^ip\s+default-gateway\s+(\S+)\s*$", re.I)
_IP_ROUTE_RE = re.compile(
    r"^ip\s+route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)(?:\s+\d+)?\s*$",
    re.I,
)
_VLAN_DECL_RE = re.compile(r"^vlan\s+(\d+)\s*$", re.I)
_ROUTER_PROTO_RE = re.compile(r"^router\s+(\S+)(?:\s+(\S+))?\s*$", re.I)
_OSPF_NET_RE = re.compile(
    r"^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+area\s+(\S+)\s*$",
    re.I,
)
_SW_MODE_RE = re.compile(r"^switchport\s+mode\s+(\S+)\s*$", re.I)
_SW_ACCESS_RE = re.compile(r"^switchport\s+access\s+vlan\s+(\d+)\s*$", re.I)
_SW_NATIVE_RE = re.compile(r"^switchport\s+trunk\s+native\s+vlan\s+(\d+)\s*$", re.I)
_SW_VOICE_RE = re.compile(r"^switchport\s+voice\s+vlan\s+(\d+)\s*$", re.I)
_DESC_RE = re.compile(r"^description\s+(.+)$", re.I)
_CLOCK_RE = re.compile(r"^clock\s+rate\s+(\d+)\s*$", re.I)
_ENCAP_DOT1Q_RE = re.compile(r"^encapsulation\s+dot1Q\s+(\d+)(?:\s+native)?\s*$", re.I)
_ACCESS_GROUP_RE = re.compile(r"^ip\s+access-group\s+(\S+)\s+(in|out)\s*$", re.I)
_SSH_VER_RE = re.compile(r"^ip\s+ssh\s+version\s+(\S+)\s*$", re.I)
_ROUTER_ID_RE = re.compile(r"^(?:bgp\s+)?router-id\s+(\S+)\s*$", re.I)
_OSPF_AUTOCOST_RE = re.compile(r"^auto-cost\s+reference-bandwidth\s+(\S+)\s*$", re.I)
_VTP_DOMAIN_RE = re.compile(r"^vtp\s+domain\s+(\S+)\s*$", re.I)
_ENABLE_SECRET_RE = re.compile(
    r"^enable\s+secret\s+(?:level\s+\d+\s+)?(?:[045789]\s+)?(\S.*)$",
    re.I,
)
_LOG_TRAP_RE = re.compile(r"^logging\s+trap\s+(\S+)$", re.I)
_LOG_HOST_RE = re.compile(r"^logging\s+(?:host\s+)?(\d+\.\d+\.\d+\.\d+)$", re.I)
_MIN_LEN_RE = re.compile(r"^security\s+passwords\s+min-length\s+(\d+)$", re.I)
_DOMAIN_NAME_RE = re.compile(r"^ip\s+domain[- ]name\s+(\S+)$", re.I)
_USERNAME_RE = re.compile(
    r"^username\s+(\S+)\s+(?:privilege\s+\d+\s+)?(?:secret|password)\s+(?:[045789]\s+)?(\S+)$",
    re.I,
)
_ACL_NUM_RE = re.compile(r"^access-list\s+(\S+)\s+(.+)$", re.I)
_ACL_NAMED_RE = re.compile(r"^ip\s+access-list\s+(?:standard|extended)\s+(\S+)$", re.I)
_NAT_SRC_LIST_RE = re.compile(
    r"^ip\s+nat\s+inside\s+source\s+list\s+(\S+)\s+interface\s+(\S+)(?:\s+overload)?\s*$",
    re.I,
)
_DHCP_EXCL_RE = re.compile(
    r"^ip\s+dhcp\s+excluded-address\s+(\d+\.\d+\.\d+\.\d+)(?:\s+(\d+\.\d+\.\d+\.\d+))?$",
    re.I,
)
_CRYPTO_ISAKMP_POL_RE = re.compile(r"^crypto\s+isakmp\s+policy\s+(\d+)$", re.I)
_CRYPTO_ISAKMP_KEY_RE = re.compile(
    r"^crypto\s+isakmp\s+key\s+(\S+)\s+address\s+(\d+\.\d+\.\d+\.\d+)(?:\s+\d+\.\d+\.\d+\.\d+)?\s*$",
    re.I,
)
_CRYPTO_TRANSFORM_RE = re.compile(r"^crypto\s+ipsec\s+transform-set\s+(\S+)\s+(.+)$", re.I)
_CRYPTO_MAP_RE = re.compile(r"^crypto\s+map\s+(\S+)\s+(\d+)\s+ipsec-isakmp\b", re.I)
_PARSER_VIEW_RE = re.compile(r"^parser\s+view\s+(\S+)$", re.I)
_NTP_SERVER_RE = re.compile(r"^ntp\s+server\s+(\S+)", re.I)

_LOG_LEVEL_MAP: dict[str, str] = {
    "emergencies": "0",
    "alerts": "1",
    "critical": "2",
    "errors": "3",
    "warnings": "4",
    "notifications": "5",
    "informational": "6",
    "debugging": "7",
}

#: Host kinds whose NICs Packet Tracer names without a slot (``FastEthernet0``).
_END_DEVICE_KINDS: frozenset[str] = frozenset(
    {"pc", "laptop", "server", "tabletpc", "pda", "printer"}
)


# --------------------------------------------------------------------------- #
# data models
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class GradeItem:
    """One graded assessment check on a device or link."""

    device: str
    category: str
    item: str
    path: str
    expected: str
    actual: str
    passed: bool
    points_earned: int
    points_possible: int
    feedback: str = ""

    def as_dict(self) -> dict[str, object]:
        d: dict[str, object] = {
            "device": self.device,
            "category": self.category,
            "item": self.item,
            "path": self.path,
            "expected": self.expected,
            "actual": self.actual,
            "passed": self.passed,
            "points_earned": self.points_earned,
            "points_possible": self.points_possible,
        }
        if self.feedback:
            d["feedback"] = self.feedback
        return d


@dataclass(frozen=True)
class DeviceScore:
    """Aggregated score for a single device."""

    device: str
    model: str
    points_earned: int
    points_possible: int
    items_passed: int
    items_total: int

    @property
    def percentage(self) -> float:
        if self.points_possible <= 0:
            return 100.0
        return round((self.points_earned / self.points_possible) * 100.0, 2)

    def as_dict(self) -> dict[str, object]:
        return {
            "device": self.device,
            "model": self.model,
            "points_earned": self.points_earned,
            "points_possible": self.points_possible,
            "items_passed": self.items_passed,
            "items_total": self.items_total,
            "percentage": self.percentage,
        }


@dataclass(frozen=True)
class GradeReport:
    """Complete grading report for one ``.pka`` or ``.pkt`` submission."""

    target: str
    mode: str
    points_earned: int
    points_possible: int
    items: tuple[GradeItem, ...]
    devices: tuple[DeviceScore, ...]
    pass_threshold: float = 100.0
    feedback: str = ""
    elapsed_ms: float = 0.0

    @property
    def percentage(self) -> float:
        if self.points_possible <= 0:
            return 100.0
        return round((self.points_earned / self.points_possible) * 100.0, 2)

    @property
    def passed(self) -> bool:
        return self.percentage + 1e-9 >= self.pass_threshold

    @property
    def items_passed(self) -> int:
        return sum(1 for it in self.items if it.passed)

    @property
    def items_failed(self) -> int:
        return sum(1 for it in self.items if not it.passed)

    @property
    def failed_items(self) -> tuple[GradeItem, ...]:
        return tuple(it for it in self.items if not it.passed)

    @property
    def passed_items(self) -> tuple[GradeItem, ...]:
        return tuple(it for it in self.items if it.passed)

    def as_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "mode": self.mode,
            "passed": self.passed,
            "percentage": self.percentage,
            "pass_threshold": self.pass_threshold,
            "points_earned": self.points_earned,
            "points_possible": self.points_possible,
            "items_passed": self.items_passed,
            "items_total": len(self.items),
            "feedback": self.feedback,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "devices": [d.as_dict() for d in self.devices],
            "items": [it.as_dict() for it in self.items],
        }

    def summary(self, *, show_passed: bool = False) -> str:
        status = "PASS" if self.passed else "FAIL"
        lines = [
            f"{self.target}: {status}  {self.percentage:.1f}% "
            f"({self.points_earned}/{self.points_possible} pts, "
            f"{self.items_passed}/{len(self.items)} items, {self.elapsed_ms:.1f} ms)",
        ]
        if self.devices:
            lines.append("  devices:")
            for d in self.devices:
                lines.append(
                    f"    {d.device:<22s} ({d.model:<12s}) "
                    f"{d.points_earned:>3d}/{d.points_possible:<3d} pts  ({d.percentage:5.1f}%)"
                )
        shown = self.items if show_passed else self.failed_items
        if shown:
            header = "  assessment items:" if show_passed else "  failed items:"
            lines.append(header)
            for it in shown:
                mark = "ok" if it.passed else "MISS"
                line = (
                    f"    [{mark:<4s}] {it.device:<18s} {it.item:<36s} "
                    f"expected={it.expected!r} actual={it.actual!r} "
                    f"({it.points_earned}/{it.points_possible} pt)"
                )
                if not it.passed and it.feedback:
                    line += f" -- {it.feedback}"
                lines.append(line)
        if self.feedback:
            clean_fb = _strip_html_feedback(self.feedback)
            if clean_fb:
                lines.append(f"  feedback: {clean_fb}")
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# fast single-pass device state extraction
# --------------------------------------------------------------------------- #
@dataclass
class _DhcpPoolInfo:
    name: str
    network: str = ""
    mask: str = ""
    default_router: str = ""
    dns_server: str = ""
    domain_name: str = ""


@dataclass
class _CryptoMapEntry:
    seq: str
    peers: list[str] = field(default_factory=list)
    transform_sets: list[str] = field(default_factory=list)
    match_address: str = ""


@dataclass
class _CryptoMap:
    name: str
    entries: list[_CryptoMapEntry] = field(default_factory=list)
    ports: list[str] = field(default_factory=list)


@dataclass
class _ParserView:
    name: str
    secret: str = ""
    commands: dict[str, str] = field(default_factory=dict)


@dataclass
class _IfaceState:
    name: str
    ip: str = ""
    mask: str = ""
    ipv6: str = ""
    shutdown: bool = True
    has_shutdown_cmd: bool = False
    description: str = ""
    switchport_mode: str = ""
    access_vlan: str = "1"
    native_vlan: str = "1"
    voice_vlan: str = "0"
    encap_dot1q: str = ""
    clock_rate: str = ""
    access_group_in: str = ""
    access_group_out: str = ""
    ospf_process: str = ""
    ospf_area: str = ""
    dhcp_relay: str = ""
    dhcp_relays: list[str] = field(default_factory=list)
    nat_mode: str = ""
    crypto_map: str = ""
    dhcp_enabled: bool = False


@dataclass
class _DeviceState:
    name: str
    model: str
    kind: str
    powered: bool
    hostname: str
    default_gateway: str
    dns_server: str
    enable_secret: bool
    ip_routing: bool
    ipv6_unicast_routing: bool
    interfaces: dict[str, _IfaceState]
    vlans: dict[str, str]
    static_routes: set[tuple[str, str, str]]
    ospf_networks: dict[str, set[tuple[str, str, str]]]
    peers: dict[str, tuple[str, str, str]]
    dhcp_pools: dict[str, tuple[str, str, str]]
    dns_records: dict[str, str]
    aaa_clients: dict[str, str]
    custom_vars: dict[str, str]
    flat_props: dict[str, str]
    syslog_servers: list[str] = field(default_factory=list)
    ntp_servers: list[str] = field(default_factory=list)
    dhcp_excluded: list[tuple[str, str]] = field(default_factory=list)
    dhcp_pool_infos: dict[str, _DhcpPoolInfo] = field(default_factory=dict)
    ospf_networks_ordered: dict[str, list[tuple[str, str, str]]] = field(default_factory=dict)
    isakmp_keys: list[tuple[str, str]] = field(default_factory=list)
    crypto_maps: dict[str, _CryptoMap] = field(default_factory=dict)
    server_dhcp_enabled: bool = False
    dhcp_enabled: bool = False
    running_lines: tuple[str, ...] = ()
    startup_lines: tuple[str, ...] = ()


def _strip_html_feedback(raw: str) -> str:
    """Strip HTML tags from activity feedback for readable CLI output."""
    if "<" not in raw:
        return raw.strip()
    text = re.sub(r"<style\b[^>]*>.*?</style>", "", raw, flags=re.S | re.I)
    text = re.sub(r"<script\b[^>]*>.*?</script>", "", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = _html_unescape(text)
    return " ".join(text.split())


def _canonical_port_name(raw: str) -> str:
    s = raw.strip()
    for short, full in (
        ("Gig0/", "GigabitEthernet0/"),
        ("Gi0/", "GigabitEthernet0/"),
        ("Fa0/", "FastEthernet0/"),
        ("Eth0/", "Ethernet0/"),
        ("Se0/", "Serial0/"),
        ("Lo", "Loopback"),
        ("Vl", "Vlan"),
    ):
        if s.startswith(short) and not s.startswith(full):
            return full + s[len(short) :]
    return s


def _declared_interfaces(rc_lines: Sequence[bytes]) -> set[str]:
    """Canonical names of the ``interface`` stanzas in a running config."""
    names: set[str] = set()
    for raw_line in rc_lines:
        if raw_line.startswith(b" "):
            continue
        m = _IFACE_RE.match(raw_line.decode("utf-8", "replace").strip())
        if m:
            names.add(_canonical_port_name(m.group(1)))
    return names


def _find_pool_for_ip(dev_st: _DeviceState, target_ip: str) -> tuple[str, str] | None:
    try:
        ip_obj = ipaddress.IPv4Address(target_ip)
    except ValueError:
        return None
    for pool in dev_st.dhcp_pool_infos.values():
        if not pool.network or not pool.mask:
            continue
        try:
            net_obj = ipaddress.IPv4Network(f"{pool.network}/{pool.mask}", strict=False)
        except ValueError:
            continue
        if ip_obj in net_obj:
            return (pool.default_router, pool.dns_server)
    return None


def _find_server_pool_for_l2(
    srv_st: _DeviceState,
    router_ips: Sequence[str],
) -> tuple[str, str] | None:
    if not srv_st.server_dhcp_enabled:
        return None
    for rip in router_ips:
        found = _find_pool_for_ip(srv_st, rip)
        if found and found[0]:
            return found
    for srv_if in srv_st.interfaces.values():
        if srv_if.ip and srv_if.ip != "0.0.0.0":
            found = _find_pool_for_ip(srv_st, srv_if.ip)
            if found and found[0]:
                return found
    return None


def _extract_network_state(net: Network | None) -> dict[str, _DeviceState]:
    if net is None:
        return {}
    devices = net.devices

    # Map endpoint IDs (save_ref_id and dev_addr) -> device name
    ref_to_name: dict[str, str] = {}
    for d in devices:
        if d.save_ref_id:
            ref_to_name[d.save_ref_id] = d.name
        if d.dev_addr:
            ref_to_name[d.dev_addr] = d.name

    # Map device_name -> {local_port: (peer_device_name, peer_port, cable_type)}
    peers_by_dev: dict[str, dict[str, tuple[str, str, str]]] = {d.name: {} for d in devices}
    for link in net.links:
        cab = link.cable
        if cab is None:
            continue
        dev_a = ref_to_name.get(cab.from_ref) or ref_to_name.get(cab.from_device_addr, "")
        dev_b = ref_to_name.get(cab.to_ref) or ref_to_name.get(cab.to_device_addr, "")
        ports = cab.ports
        port_a = ports[0] if len(ports) > 0 else ""
        port_b = ports[1] if len(ports) > 1 else ""
        if dev_a and dev_b and port_a and port_b:
            ca = _canonical_port_name(port_a)
            cb = _canonical_port_name(port_b)
            peers_by_dev.setdefault(dev_a, {})[ca] = (dev_b, cb, cab.cable_type)
            peers_by_dev.setdefault(dev_b, {})[cb] = (dev_a, ca, cab.cable_type)

    out: dict[str, _DeviceState] = {}
    for d in devices:
        out[d.name] = _extract_device_state(d, peers_by_dev.get(d.name, {}))
    # Link operational state: a cabled switch port stays down (Port Up = "0")
    # if the peer device is powered off or the peer interface is shut down.
    for st_dev in out.values():
        if st_dev.kind.lower() not in ("switch", "multilayerswitch"):
            continue
        for iname, (peer_dev, peer_port, _ctype) in st_dev.peers.items():
            peer_st = out.get(peer_dev)
            if peer_st is None:
                continue
            peer_if = peer_st.interfaces.get(peer_port)
            if not peer_st.powered or (peer_if is not None and peer_if.shutdown):
                key = f"Ports/{iname}/Port Up"
                if key in st_dev.flat_props:
                    st_dev.flat_props[key] = "0"

    # Resolve DHCP-obtained default gateway and DNS server for DHCP-enabled end devices.
    ip_owner: dict[str, tuple[str, str]] = {}
    for dname, dev_st in out.items():
        if not dev_st.powered:
            continue
        for iname, ist in dev_st.interfaces.items():
            if not ist.shutdown and ist.ip and ist.ip != "0.0.0.0":
                ip_owner.setdefault(ist.ip, (dname, iname))

    for st in out.values():
        if (
            st.kind.lower() not in _END_DEVICE_KINDS
            or not st.powered
            or not st.dhcp_enabled
            or st.default_gateway not in ("", "0.0.0.0")
        ):
            continue
        queue: deque[tuple[str, str]] = deque()
        for iname, (peer_dev, peer_port, _ctype) in st.peers.items():
            local_if = st.interfaces.get(iname)
            if local_if is not None and local_if.shutdown:
                continue
            peer_st = out.get(peer_dev)
            if peer_st is None or not peer_st.powered:
                continue
            peer_if = peer_st.interfaces.get(peer_port)
            if peer_if is not None and peer_if.shutdown:
                continue
            queue.append((peer_dev, peer_port))

        visited: set[str] = {st.name}
        l2_routers: list[tuple[_DeviceState, _IfaceState]] = []
        l2_servers: list[_DeviceState] = []
        while queue:
            cur_dev, ingress_port = queue.popleft()
            cur_st = out[cur_dev]
            ckind = cur_st.kind.lower()
            ing_if = cur_st.interfaces.get(ingress_port)
            if ckind == "router" or (
                ckind == "multilayerswitch"
                and ing_if is not None
                and bool(ing_if.ip)
                and ing_if.ip != "0.0.0.0"
            ):
                if ing_if is not None and not ing_if.shutdown:
                    l2_routers.append((cur_st, ing_if))
                continue
            if ckind == "server":
                l2_servers.append(cur_st)
                continue
            if ckind not in ("switch", "multilayerswitch", "hub", "bridge", "accesspoint"):
                continue
            if cur_dev in visited:
                continue
            visited.add(cur_dev)
            ing_access = (
                ing_if.access_vlan
                if (ing_if is not None and ing_if.switchport_mode == "access")
                else None
            )
            for pname, (ndev, nport, _ct) in cur_st.peers.items():
                if ndev in visited:
                    continue
                pif = cur_st.interfaces.get(pname)
                if pif is not None and pif.shutdown:
                    continue
                if (
                    ing_access is not None
                    and pif is not None
                    and pif.switchport_mode == "access"
                    and pif.access_vlan != ing_access
                ):
                    continue
                nst = out.get(ndev)
                if nst is None or not nst.powered:
                    continue
                nif = nst.interfaces.get(nport)
                if nif is not None and nif.shutdown:
                    continue
                queue.append((ndev, nport))

        resolved_gw = ""
        resolved_dns = ""
        for r_st, r_if in l2_routers:
            if not r_if.ip or r_if.ip == "0.0.0.0":
                continue
            found = _find_pool_for_ip(r_st, r_if.ip)
            if found and found[0]:
                resolved_gw, resolved_dns = found
                break
            for helper_ip in r_if.dhcp_relays:
                owner = ip_owner.get(helper_ip)
                if owner is None:
                    continue
                srv_st = out.get(owner[0])
                if srv_st is not None and srv_st.powered:
                    found = _find_pool_for_ip(srv_st, r_if.ip)
                    if found and found[0]:
                        resolved_gw, resolved_dns = found
                        break
            if resolved_gw:
                break
        if not resolved_gw:
            router_ips = [
                r_if.ip for _rs, r_if in l2_routers if r_if.ip and r_if.ip != "0.0.0.0"
            ]
            for srv_st in l2_servers:
                found = _find_server_pool_for_l2(srv_st, router_ips)
                if found and found[0]:
                    resolved_gw, resolved_dns = found
                    break

        if resolved_gw:
            st.default_gateway = resolved_gw
            st.flat_props["Default Gateway"] = resolved_gw
            if (
                "FastEthernet0" in st.interfaces
                or "Ports/FastEthernet0/Default Gateway" in st.flat_props
            ):
                st.flat_props["Ports/FastEthernet0/Default Gateway"] = resolved_gw
            if resolved_dns and st.dns_server in ("", "0.0.0.0"):
                st.dns_server = resolved_dns
                st.flat_props["DNS Server"] = resolved_dns

    return out


def _extract_device_state(
    dev: Device,
    peers: Mapping[str, tuple[str, str, str]],
) -> _DeviceState:
    ifaces: dict[str, _IfaceState] = {}
    vlans: dict[str, str] = {"1": "default"}
    static_routes: set[tuple[str, str, str]] = set()
    ospf_networks: dict[str, set[tuple[str, str, str]]] = {}
    ospf_networks_ordered: dict[str, list[tuple[str, str, str]]] = {}
    dhcp_pools: dict[str, tuple[str, str, str]] = {}
    dhcp_pool_infos: dict[str, _DhcpPoolInfo] = {}
    dhcp_excluded: list[tuple[str, str]] = []
    dns_records: dict[str, str] = {}
    aaa_clients: dict[str, str] = {}
    custom_vars: dict[str, str] = {}

    hostname = dev.name
    eng_gw = ""
    has_eng_gw_tag = False
    server_dhcp_enabled = False
    if dev.engine is not None:
        gw_el = dev.engine.find("GATEWAY")
        if gw_el is not None:
            has_eng_gw_tag = True
            eng_gw = gw_el.text.strip()
        for el in dev.engine.iter_elements():
            if el.tag == "DHCP_SERVER":
                en = el.find("ENABLED")
                if en is not None and en.text.strip() == "1":
                    server_dhcp_enabled = True
                    break
    default_gw = eng_gw if has_eng_gw_tag else dev.gateway
    dns_srv = ""
    enable_secret = False
    enable_secret_val = ""
    ip_routing = dev.kind.lower() in ("router", "multilayerswitch")
    ipv6_routing = False
    svc_pwd_enc = False
    aaa_new_model = False
    ntp_auth = False
    ntp_cal = False
    ssh_ver = ""
    vtp_domain = ""
    stp_rstp = False
    trap_debug = ""
    ts_log = ""
    ts_debug = ""
    min_pwd_len = ""
    domain_name = ""
    syslog_servers: list[str] = []
    ntp_servers: list[str] = []
    usernames: dict[str, str] = {}
    acls: dict[str, list[str]] = {}
    nat_inside_src: dict[str, str] = {}
    ospf_pids: set[str] = set()
    ospf_router_ids: dict[str, str] = {}
    ospf_auto_costs: dict[str, str] = {}
    ospf_passive_default: dict[str, bool] = {}
    ospf_passive_ifaces: dict[str, dict[str, bool]] = {}
    ospf_default_info: dict[str, bool] = {}
    isakmp_policies: dict[str, dict[str, str]] = {}
    isakmp_keys: list[tuple[str, str]] = []
    transform_sets: dict[str, tuple[str, str, str]] = {}
    crypto_maps: dict[str, _CryptoMap] = {}
    parser_views: dict[str, _ParserView] = {}
    bgp_as = ""
    bgp_router_id = ""
    bgp_log_nbr = False
    bgp_no_sync = False

    # 1. Hardware / end-device XML ports.  A <PORT> carries no interface name,
    #    so one is guessed from its media type, and a guess must never invent
    #    an interface.  End devices follow PT's host naming (FastEthernet0).
    #    Elsewhere a guess only counts if the running config declares it, and
    #    switch ports are not guessed at all: the config lists every one.
    kind = dev.kind.lower()
    is_end_device = kind in _END_DEVICE_KINDS
    declared: set[str] = (
        set() if kind in ("switch", "multilayerswitch") else _declared_interfaces(dev.running_config)
    )
    slot = "" if is_end_device else "0/"
    fa_idx = 0
    gi_idx = 0
    host_nic: _IfaceState | None = None
    dhcp_enabled = False
    for p in dev.ports:
        p_type = p.type
        guess_name = ""
        if "FastEthernet" in p_type:
            guess_name = f"FastEthernet{slot}{fa_idx}"
            fa_idx += 1
        elif "GigabitEthernet" in p_type:
            guess_name = f"GigabitEthernet{slot}{gi_idx}"
            gi_idx += 1
        if not is_end_device and guess_name not in declared:
            guess_name = ""
        cfg = p.config
        if cfg.dhcp_enabled:
            dhcp_enabled = True
        has_ip = bool(cfg.ip_address and cfg.ip_address != "0.0.0.0")
        if guess_name and (has_ip or (is_end_device and cfg.dhcp_enabled)):
            st = ifaces.setdefault(guess_name, _IfaceState(name=guess_name))
            if has_ip:
                st.ip = cfg.ip_address
                st.mask = cfg.subnet_mask
            st.shutdown = not p.power
            st.dhcp_enabled = cfg.dhcp_enabled
            if host_nic is None:
                host_nic = st
        if not has_eng_gw_tag and cfg.gateway and cfg.gateway != "0.0.0.0" and not default_gw:
            default_gw = cfg.gateway
        if cfg.dns and cfg.dns != "0.0.0.0" and not dns_srv:
            dns_srv = cfg.dns
    # Also alias FastEthernet0 for single-NIC hosts, but only where it exists
    if is_end_device and host_nic is not None and fa_idx > 0:
        ifaces.setdefault("FastEthernet0", host_nic)

    # 2. Running-config single-pass parser
    rc_lines = dev.running_config
    if rc_lines:
        cur_iface: _IfaceState | None = None
        cur_vlan: str | None = None
        cur_router_proto: str = ""
        cur_router_id: str = ""
        cur_dhcp_pool: str = ""
        cur_acl: str = ""
        cur_isakmp_pol: str = ""
        cur_cmap_entry: _CryptoMapEntry | None = None
        cur_parser_view: _ParserView | None = None
        dhcp_net = ""
        dhcp_mask = ""
        dhcp_gw = ""

        for raw_line in rc_lines:
            line = raw_line.decode("utf-8", "replace")
            s = line.strip()
            if not s or s == "!":
                continue

            if not line.startswith(" "):
                if cur_dhcp_pool and dhcp_net:
                    dhcp_pools[cur_dhcp_pool] = (dhcp_net, dhcp_mask, dhcp_gw)
                cur_iface = None
                cur_vlan = None
                cur_router_proto = ""
                cur_dhcp_pool = ""
                cur_acl = ""
                cur_isakmp_pol = ""
                cur_cmap_entry = None
                cur_parser_view = None

                low_s = s.lower()
                if low_s == "end":
                    break
                m = _IFACE_RE.match(s)
                if m:
                    iname = _canonical_port_name(m.group(1))
                    cur_iface = ifaces.setdefault(iname, _IfaceState(name=iname))
                    continue
                m = _HOSTNAME_RE.match(s)
                if m:
                    hostname = m.group(1)
                    continue
                m = _DEFAULT_GW_RE.match(s)
                if m:
                    default_gw = m.group(1)
                    continue
                m = _IP_ROUTE_RE.match(s)
                if m:
                    static_routes.add((m.group(1), m.group(2), m.group(3)))
                    continue
                m = _VLAN_DECL_RE.match(s)
                if m:
                    cur_vlan = m.group(1)
                    vlans.setdefault(cur_vlan, f"VLAN{cur_vlan.zfill(4)}")
                    continue
                m = _ROUTER_PROTO_RE.match(s)
                if m:
                    cur_router_proto = m.group(1).lower()
                    cur_router_id = m.group(2) or "1"
                    if cur_router_proto == "ospf":
                        ospf_pids.add(cur_router_id)
                    elif cur_router_proto == "bgp":
                        bgp_as = cur_router_id
                    continue
                if low_s.startswith("ip dhcp pool "):
                    cur_dhcp_pool = s.split(None, 3)[3].strip()
                    dhcp_pool_infos.setdefault(cur_dhcp_pool, _DhcpPoolInfo(name=cur_dhcp_pool))
                    dhcp_net = dhcp_mask = dhcp_gw = ""
                    continue
                m = _DHCP_EXCL_RE.match(s)
                if m:
                    lo = m.group(1)
                    hi = m.group(2) or lo
                    dhcp_excluded.append((lo, hi))
                    continue
                m = _ENABLE_SECRET_RE.match(s)
                if m:
                    enable_secret = True
                    enable_secret_val = m.group(1).strip()
                    continue
                if low_s.startswith("enable password "):
                    enable_secret = True
                    continue
                if low_s == "service password-encryption":
                    svc_pwd_enc = True
                    continue
                if low_s == "no service password-encryption":
                    svc_pwd_enc = False
                    continue
                if low_s.startswith("service timestamps log"):
                    ts_log = "1"
                    continue
                if low_s.startswith("no service timestamps log"):
                    ts_log = "0"
                    continue
                if low_s.startswith("service timestamps debug"):
                    ts_debug = "1"
                    continue
                if low_s.startswith("no service timestamps debug"):
                    ts_debug = "0"
                    continue
                m = _LOG_TRAP_RE.match(s)
                if m:
                    raw_lvl = m.group(1).lower()
                    trap_debug = _LOG_LEVEL_MAP.get(raw_lvl, raw_lvl if raw_lvl.isdigit() else "")
                    continue
                m = _LOG_HOST_RE.match(s)
                if m:
                    syslog_servers.append(m.group(1))
                    continue
                m = _MIN_LEN_RE.match(s)
                if m:
                    min_pwd_len = m.group(1)
                    continue
                m = _DOMAIN_NAME_RE.match(s)
                if m:
                    domain_name = m.group(1)
                    continue
                m = _USERNAME_RE.match(s)
                if m:
                    usernames[m.group(1)] = f"{m.group(1)} {m.group(2)}"
                    continue
                m = _ACL_NUM_RE.match(s)
                if m:
                    acls.setdefault(m.group(1), []).append(m.group(2).strip())
                    continue
                m = _ACL_NAMED_RE.match(s)
                if m:
                    cur_acl = m.group(1)
                    acls.setdefault(cur_acl, [])
                    continue
                m = _NAT_SRC_LIST_RE.match(s)
                if m:
                    nat_inside_src[m.group(1)] = _canonical_port_name(m.group(2))
                    continue
                m = _CRYPTO_ISAKMP_POL_RE.match(s)
                if m:
                    cur_isakmp_pol = m.group(1)
                    isakmp_policies.setdefault(
                        cur_isakmp_pol,
                        {
                            "Number": cur_isakmp_pol,
                            "Authentication type": "RSA Signature",
                            "Hash algorithm": "SHA",
                            "Encryption": "des",
                            "Group": "1",
                            "Lifetime": "86400",
                        },
                    )
                    continue
                m = _CRYPTO_ISAKMP_KEY_RE.match(s)
                if m:
                    isakmp_keys.append((m.group(1), m.group(2)))
                    continue
                m = _CRYPTO_TRANSFORM_RE.match(s)
                if m:
                    ts_name = m.group(1)
                    toks = [t.lower() for t in m.group(2).split()]
                    ah = "0"
                    if "ah-md5-hmac" in toks:
                        ah = "1"
                    elif "ah-sha-hmac" in toks:
                        ah = "2"
                    elif "ah-sha256-hmac" in toks:
                        ah = "3"
                    esp_auth = "0"
                    if "esp-md5-hmac" in toks:
                        esp_auth = "1"
                    elif "esp-sha-hmac" in toks:
                        esp_auth = "2"
                    elif "esp-sha256-hmac" in toks:
                        esp_auth = "3"
                    esp_enc = "0"
                    if "esp-des" in toks:
                        esp_enc = "1"
                    elif "esp-3des" in toks:
                        esp_enc = "2"
                    elif "esp-aes" in toks:
                        esp_enc = "3"
                    elif "esp-null" in toks:
                        esp_enc = "4"
                    transform_sets[ts_name] = (ah, esp_auth, esp_enc)
                    continue
                m = _CRYPTO_MAP_RE.match(s)
                if m:
                    cmap_name, seq_num = m.group(1), m.group(2)
                    cmap = crypto_maps.setdefault(cmap_name, _CryptoMap(name=cmap_name))
                    cur_cmap_entry = _CryptoMapEntry(seq=seq_num)
                    cmap.entries.append(cur_cmap_entry)
                    continue
                m = _PARSER_VIEW_RE.match(s)
                if m:
                    vname = m.group(1)
                    cur_parser_view = parser_views.setdefault(vname, _ParserView(name=vname))
                    continue
                m = _NTP_SERVER_RE.match(s)
                if m:
                    ntp_servers.append(m.group(1))
                    continue
                if low_s == "aaa new-model":
                    aaa_new_model = True
                    continue
                if low_s == "no aaa new-model":
                    aaa_new_model = False
                    continue
                if low_s == "ntp authenticate":
                    ntp_auth = True
                    continue
                if low_s == "ntp update-calendar":
                    ntp_cal = True
                    continue
                m = _SSH_VER_RE.match(s)
                if m:
                    ssh_ver = m.group(1)
                    continue
                m = _VTP_DOMAIN_RE.match(s)
                if m:
                    vtp_domain = m.group(1)
                    continue
                if low_s == "spanning-tree mode rapid-pvst":
                    stp_rstp = True
                    continue
                if low_s.startswith("spanning-tree mode "):
                    stp_rstp = False
                    continue
                if low_s == "ip routing":
                    ip_routing = True
                    continue
                if low_s == "no ip routing":
                    ip_routing = False
                    continue
                if low_s == "ipv6 unicast-routing":
                    ipv6_routing = True
                    continue
                continue

            # Indented subcommands
            if cur_iface is not None:
                low_s = s.lower()
                if low_s == "shutdown":
                    cur_iface.shutdown = True
                    cur_iface.has_shutdown_cmd = True
                    continue
                if low_s == "no shutdown":
                    cur_iface.shutdown = False
                    cur_iface.has_shutdown_cmd = True
                    continue
                m = _IP_ADDR_RE.match(s)
                if m:
                    cur_iface.ip = m.group(1)
                    cur_iface.mask = m.group(2)
                    continue
                m = _IPV6_ADDR_RE.match(s)
                if m:
                    addr = m.group(1)
                    if not addr.upper().startswith("FE80:"):
                        cur_iface.ipv6 = addr
                    continue
                if low_s == "ip nat inside":
                    cur_iface.nat_mode = "1"
                    continue
                if low_s == "ip nat outside":
                    cur_iface.nat_mode = "2"
                    continue
                if low_s.startswith("crypto map "):
                    parts = s.split()
                    if len(parts) >= 3:
                        cur_iface.crypto_map = parts[2]
                    continue
                m = _SW_MODE_RE.match(s)
                if m:
                    cur_iface.switchport_mode = m.group(1).lower()
                    continue
                m = _SW_ACCESS_RE.match(s)
                if m:
                    cur_iface.access_vlan = m.group(1)
                    continue
                m = _SW_NATIVE_RE.match(s)
                if m:
                    cur_iface.native_vlan = m.group(1)
                    continue
                m = _SW_VOICE_RE.match(s)
                if m:
                    cur_iface.voice_vlan = m.group(1)
                    continue
                m = _DESC_RE.match(s)
                if m:
                    cur_iface.description = m.group(1).strip()
                    continue
                m = _CLOCK_RE.match(s)
                if m:
                    cur_iface.clock_rate = m.group(1)
                    continue
                m = _ENCAP_DOT1Q_RE.match(s)
                if m:
                    cur_iface.encap_dot1q = m.group(1)
                    continue
                m = _ACCESS_GROUP_RE.match(s)
                if m:
                    if m.group(2).lower() == "in":
                        cur_iface.access_group_in = m.group(1)
                    else:
                        cur_iface.access_group_out = m.group(1)
                    continue
                if low_s.startswith("ip helper-address "):
                    helper_ip = s.split()[-1]
                    cur_iface.dhcp_relay = helper_ip
                    if helper_ip not in cur_iface.dhcp_relays:
                        cur_iface.dhcp_relays.append(helper_ip)
                    continue
                if low_s.startswith("ip ospf "):
                    parts = s.split()
                    if len(parts) >= 5 and parts[3].lower() == "area":
                        cur_iface.ospf_process = parts[2]
                        cur_iface.ospf_area = parts[4]
                    continue
            elif cur_vlan is not None:
                if s.lower().startswith("name "):
                    vlans[cur_vlan] = s[5:].strip()
            elif cur_router_proto == "ospf":
                low_s = s.lower()
                m = _OSPF_NET_RE.match(s)
                if m:
                    tup = (m.group(1), m.group(2), m.group(3))
                    ospf_networks.setdefault(cur_router_id, set()).add(tup)
                    ospf_networks_ordered.setdefault(cur_router_id, []).append(tup)
                    continue
                m = _ROUTER_ID_RE.match(s)
                if m:
                    ospf_router_ids[cur_router_id] = m.group(1)
                    continue
                m = _OSPF_AUTOCOST_RE.match(s)
                if m:
                    ospf_auto_costs[cur_router_id] = m.group(1)
                    continue
                if low_s == "passive-interface default":
                    ospf_passive_default[cur_router_id] = True
                    continue
                if low_s == "no passive-interface default":
                    ospf_passive_default[cur_router_id] = False
                    continue
                if low_s.startswith("passive-interface "):
                    pname = _canonical_port_name(s.split(None, 1)[1])
                    ospf_passive_ifaces.setdefault(cur_router_id, {})[pname] = True
                    continue
                if low_s.startswith("no passive-interface "):
                    parts = s.split(None, 2)
                    if len(parts) >= 3:
                        pname = _canonical_port_name(parts[2])
                        ospf_passive_ifaces.setdefault(cur_router_id, {})[pname] = False
                    continue
                if low_s == "default-information originate":
                    ospf_default_info[cur_router_id] = True
                    continue
            elif cur_router_proto == "bgp":
                low_s = s.lower()
                m = _ROUTER_ID_RE.match(s)
                if m:
                    bgp_router_id = m.group(1)
                elif low_s == "bgp log-neighbor-changes":
                    bgp_log_nbr = True
                elif low_s == "no bgp log-neighbor-changes":
                    bgp_log_nbr = False
                elif low_s == "no synchronization":
                    bgp_no_sync = True
                elif low_s == "synchronization":
                    bgp_no_sync = False
            elif cur_dhcp_pool:
                low = s.lower()
                pinfo = dhcp_pool_infos[cur_dhcp_pool]
                if low.startswith("network "):
                    parts = s.split()
                    if len(parts) >= 3:
                        dhcp_net, dhcp_mask = parts[1], parts[2]
                        pinfo.network = dhcp_net
                        pinfo.mask = dhcp_mask
                elif low.startswith("default-router "):
                    parts = s.split()
                    if len(parts) >= 2:
                        dhcp_gw = parts[1]
                        pinfo.default_router = dhcp_gw
                elif low.startswith("dns-server "):
                    parts = s.split()
                    if len(parts) >= 2:
                        pinfo.dns_server = parts[1]
                elif low.startswith("domain-name "):
                    parts = s.split(None, 1)
                    if len(parts) >= 2:
                        pinfo.domain_name = parts[1].strip()
            elif cur_acl:
                acls.setdefault(cur_acl, []).append(s)
            elif cur_isakmp_pol:
                low_s = s.lower()
                pol = isakmp_policies[cur_isakmp_pol]
                if low_s.startswith("encr ") or low_s.startswith("encryption "):
                    pol["Encryption"] = s.split(None, 1)[1].strip().lower()
                elif low_s.startswith("hash "):
                    pol["Hash algorithm"] = s.split(None, 1)[1].strip().upper()
                elif low_s.startswith("authentication "):
                    auth_val = s.split(None, 1)[1].strip().lower()
                    pol["Authentication type"] = (
                        "PreShare Key" if "pre-share" in auth_val else "RSA Signature"
                    )
                elif low_s.startswith("group "):
                    pol["Group"] = s.split(None, 1)[1].strip()
                elif low_s.startswith("lifetime "):
                    pol["Lifetime"] = s.split(None, 1)[1].strip()
            elif cur_cmap_entry is not None:
                low_s = s.lower()
                if low_s.startswith("set peer "):
                    cur_cmap_entry.peers.append(s.split()[2])
                elif low_s.startswith("set transform-set "):
                    cur_cmap_entry.transform_sets.extend(s.split()[2:])
                elif low_s.startswith("match address "):
                    cur_cmap_entry.match_address = s.split()[2]
            elif cur_parser_view is not None:
                low_s = s.lower()
                if low_s.startswith("secret "):
                    ms = re.match(r"^secret\s+(?:[045789]\s+)?(\S+)$", s, re.I)
                    if ms:
                        cur_parser_view.secret = ms.group(1)
                elif low_s.startswith("commands "):
                    cur_parser_view.commands[s] = line.rstrip("\r\n")

        if cur_dhcp_pool and dhcp_net:
            dhcp_pools[cur_dhcp_pool] = (dhcp_net, dhcp_mask, dhcp_gw)

    # PT saves `show running-config` output, which prints `shutdown` but never
    # `no shutdown`: a declared interface is up unless shut down (or, for Vlan1,
    # configured with an IP address and no `shutdown`; non-default SVIs require
    # explicit `no shutdown`).
    # Every interface on these kinds is config-declared (see the guessing above).
    if kind in ("router", "switch", "multilayerswitch"):
        for st in ifaces.values():
            if not st.has_shutdown_cmd and (
                not st.name.lower().startswith("vlan")
                or (st.name.lower() == "vlan1" and st.ip)
            ):
                st.shutdown = False

    for iname, st in ifaces.items():
        if st.crypto_map and st.crypto_map in crypto_maps:
            crypto_maps[st.crypto_map].ports.append(iname)

    # 3. Server services (DHCP, DNS, AAA)
    srv = dev.services
    if srv is not None:
        for pool in srv.dhcp_pools:
            if pool.name and pool.network:
                dhcp_pools[pool.name] = (pool.network, pool.mask, pool.default_router)
                dhcp_pool_infos[pool.name] = _DhcpPoolInfo(
                    name=pool.name,
                    network=pool.network,
                    mask=pool.mask,
                    default_router=pool.default_router,
                    dns_server=pool.dns_server,
                    domain_name=pool.domain_name,
                )
        for rec in srv.dns_records:
            if rec.name and rec.ip_address:
                dns_records[rec.name] = rec.ip_address
        for cl in srv.aaa_clients:
            if cl.host_ip:
                aaa_clients[cl.host_ip] = cl.server_type

    # 4. Flat property lookup index (matches Packet Tracer <COMPARISONS> node paths/IDs)
    flat: dict[str, str] = {
        "Device Model": dev.model,
        "Host Name": hostname,
        "Power": "1" if dev.powered else "0",
        "Default Gateway": default_gw,
        "DNS Server": dns_srv or "0.0.0.0",
        "Routes/IP Routing": "1" if ip_routing else "0",
        "Routesv6/Ipv6 Unicast Routing": "1" if ipv6_routing else "0",
        "Service Password Encryption": "1" if svc_pwd_enc else "0",
        "AAA/New-model": "1" if aaa_new_model else "0",
        "NTP/NTP Authenticate": "1" if ntp_auth else "0",
        "NTP/Update Calendar": "1" if ntp_cal else "0",
        "STP/RSTP": "1" if stp_rstp else "0",
    }
    if enable_secret_val:
        flat["Enable Secret"] = enable_secret_val
    if trap_debug:
        flat["Trap Debug"] = trap_debug
    if ts_log:
        flat["Logging/Service timestamp log"] = ts_log
    if ts_debug:
        flat["Logging/Service timestamp debug"] = ts_debug
    if min_pwd_len:
        flat["Security Password Min-Length"] = min_pwd_len
    if domain_name:
        flat["IP Domain Name"] = domain_name
    if syslog_servers:
        flat["SysLog/Server Addresses/Address"] = syslog_servers[0]
    for idx, nsrv in enumerate(ntp_servers):
        flat[f"NTP/NTP Server Information/Address{idx}"] = nsrv
    for uname, uval in usernames.items():
        flat[f"User Names/{uname}"] = uval
    for acl_id, entries in acls.items():
        flat[f"ACL/{acl_id}"] = "\n".join(entries)
    for acl_id, ext_if in nat_inside_src.items():
        flat[f"NAT/Inside Source List/{acl_id}"] = ext_if
    for pname, pinfo in dhcp_pool_infos.items():
        flat[f"DHCP Server/Pools/{pname}/Name"] = pinfo.name
        if pinfo.network:
            flat[f"DHCP Server/Pools/{pname}/Network Address"] = pinfo.network
            flat[f"DHCP Server/Pools/{pname}/Start IP address"] = pinfo.network
        if pinfo.mask:
            flat[f"DHCP Server/Pools/{pname}/Subnet mask"] = pinfo.mask
        if pinfo.default_router:
            flat[f"DHCP Server/Pools/{pname}/Default Gateway"] = pinfo.default_router
        if pinfo.dns_server:
            flat[f"DHCP Server/Pools/{pname}/DNS Server"] = pinfo.dns_server
        if pinfo.domain_name:
            flat[f"DHCP Server/Pools/{pname}/Domain Name"] = pinfo.domain_name
    for lo, hi in dhcp_excluded:
        if lo == hi:
            flat[f"DHCP Server/Excluded Addresses/{lo}"] = lo
        else:
            flat[f"DHCP Server/Excluded Addresses/{lo} {hi}"] = f"{lo} {hi}"
    if ssh_ver:
        flat["SSH Server/SSH Server Version"] = ssh_ver
    if vtp_domain:
        flat["VTP/Domain Name"] = vtp_domain
    for pid in ospf_pids | set(ospf_router_ids) | set(ospf_auto_costs) | set(ospf_passive_default) | set(ospf_passive_ifaces):
        if pid in ospf_router_ids:
            flat[f"OSPF/{pid}/Router ID"] = ospf_router_ids[pid]
        if pid in ospf_auto_costs:
            flat[f"OSPF/{pid}/Auto Cost"] = ospf_auto_costs[pid]
        if ospf_default_info.get(pid):
            flat[f"OSPF/{pid}/Default Information"] = "1"
        def_p = ospf_passive_default.get(pid, False)
        flat[f"OSPF/{pid}/Passive Interface/Default"] = "1" if def_p else "0"
        p_map = ospf_passive_ifaces.get(pid, {})
        for iname in set(ifaces) | set(p_map):
            flat[f"OSPF/{pid}/Passive Interface/{iname}"] = (
                "1" if p_map.get(iname, def_p) else "0"
            )
        for idx, (net_addr, wild, area) in enumerate(ospf_networks_ordered.get(pid, [])):
            flat[f"OSPF/{pid}/Networks/Route{idx}"] = f"{net_addr} {wild} {area}"
    for prio, pol in isakmp_policies.items():
        for k, v in pol.items():
            flat[f"IKE/Crypto ISAKMP Policy/{prio}/{k}"] = v
    for ts_name, (ah, esp_auth, esp_enc) in transform_sets.items():
        flat[f"IKE/Crypto Transform Sets/{ts_name}/Name"] = ts_name
        flat[f"IKE/Crypto Transform Sets/{ts_name}/AH Transform"] = ah
        flat[f"IKE/Crypto Transform Sets/{ts_name}/ESP Authentication Transform"] = esp_auth
        flat[f"IKE/Crypto Transform Sets/{ts_name}/ESP Encryption Transform"] = esp_enc
    for vname, pv in parser_views.items():
        flat[f"Parser View/Views/{vname}/View name"] = pv.name
        if pv.secret:
            flat[f"Parser View/Views/{vname}/Secret"] = pv.secret
        for cmd_id, raw_cmd in pv.commands.items():
            flat[f"Parser View/Views/{vname}/Commands/{cmd_id}"] = raw_cmd
    if bgp_as:
        flat["BGP/Autonomous System"] = bgp_as
        if bgp_router_id:
            flat["BGP/Router ID"] = bgp_router_id
        flat["BGP/Log Neighbor Changes"] = "1" if bgp_log_nbr else "0"
        flat["BGP/Synchronization"] = "0" if bgp_no_sync else "1"
    if is_end_device and "FastEthernet0" in ifaces:
        flat["Ports/FastEthernet0/Default Gateway"] = default_gw

    primary_ip = ""
    primary_mask = ""
    any_port_up = False
    for iname, st in ifaces.items():
        up_str = "0" if st.shutdown else "1"
        if not st.shutdown:
            any_port_up = True
        if st.ip and not primary_ip:
            primary_ip = st.ip
            primary_mask = st.mask
        prefix = f"Ports/{iname}"
        flat[f"{prefix}/IP Address"] = st.ip
        flat[f"{prefix}/Subnet Mask"] = st.mask
        flat[f"{prefix}/Port Up"] = up_str
        flat[f"{prefix}/Power"] = up_str
        flat[f"{prefix}/Description"] = st.description
        flat[f"{prefix}/Access VLAN"] = st.access_vlan
        flat[f"{prefix}/Native VLAN"] = st.native_vlan
        flat[f"{prefix}/Voice Vlan"] = st.voice_vlan
        if st.nat_mode:
            flat[f"{prefix}/NAT"] = st.nat_mode
        for helper_ip in st.dhcp_relays:
            flat[f"{prefix}/Helper Address/{helper_ip}"] = helper_ip
        if st.switchport_mode:
            flat[f"{prefix}/Port Mode"] = "0" if st.switchport_mode == "trunk" else "1"
            flat[f"{prefix}/Dynamic Mode"] = {"trunk": "2", "access": "3"}.get(
                st.switchport_mode, "1"
            )
        elif kind in ("switch", "multilayerswitch") and "ethernet" in iname.lower():
            flat[f"{prefix}/Port Mode"] = "1"
            flat[f"{prefix}/Dynamic Mode"] = "1"
        if st.clock_rate:
            flat[f"{prefix}/Clock Rate"] = st.clock_rate
        if st.access_group_in:
            flat[f"{prefix}/Access-group In"] = st.access_group_in
        if st.access_group_out:
            flat[f"{prefix}/Access-group Out"] = st.access_group_out

    for p_port, (peer_dev, peer_port, _ctype) in peers.items():
        link_prefix = f"Ports/{p_port}/Link to {peer_dev}"
        flat[f"{link_prefix}/Connects to {peer_port}"] = f"Connects to {peer_port}"

    for vid, vname in vlans.items():
        flat[f"VLANS/{vid}"] = vid
        flat[f"VLANS/{vid}/VLAN Name"] = vname

    if primary_ip:
        flat["IP Address"] = primary_ip
        flat["Subnet Mask"] = primary_mask
    flat["Port Up"] = "1" if any_port_up else "0"

    return _DeviceState(
        name=dev.name,
        model=dev.model,
        kind=dev.kind,
        powered=dev.powered,
        hostname=hostname,
        default_gateway=default_gw,
        dns_server=dns_srv,
        enable_secret=enable_secret,
        ip_routing=ip_routing,
        ipv6_unicast_routing=ipv6_routing,
        interfaces=ifaces,
        vlans=vlans,
        static_routes=static_routes,
        ospf_networks=ospf_networks,
        peers=dict(peers),
        dhcp_pools=dhcp_pools,
        dns_records=dns_records,
        aaa_clients=aaa_clients,
        custom_vars=custom_vars,
        flat_props=flat,
        syslog_servers=syslog_servers,
        ntp_servers=ntp_servers,
        dhcp_excluded=dhcp_excluded,
        dhcp_pool_infos=dhcp_pool_infos,
        ospf_networks_ordered=ospf_networks_ordered,
        isakmp_keys=isakmp_keys,
        crypto_maps=crypto_maps,
        server_dhcp_enabled=server_dhcp_enabled,
        dhcp_enabled=dhcp_enabled,
        running_lines=tuple(
            unescape_xml_text(raw.decode("utf-8", "replace")) for raw in dev.running_config
        ),
        startup_lines=tuple(
            unescape_xml_text(raw.decode("utf-8", "replace")) for raw in dev.startup_config
        ),
    )


# --------------------------------------------------------------------------- #
# rubric & <COMPARISONS> evaluation
# --------------------------------------------------------------------------- #
def _category_for_path(rel_path: str) -> str:
    if rel_path.startswith("Ports/"):
        if "/Link to " in rel_path:
            return "Physical"
        if rel_path.endswith("/NAT"):
            return "Nat"
        if any(k in rel_path for k in ("VLAN", "Port Mode", "Dynamic Mode", "Trunk", "PortFast", "Bpdu")):
            return "Switching"
        return "Ip"
    if rel_path.startswith(("VLANS", "STP", "VTP", "EtherChannel")):
        return "Switching"
    if rel_path.startswith(("OSPF", "Routes", "BGP", "EIGRP", "RIP")):
        return "Routing"
    if rel_path.startswith("NAT"):
        return "Nat"
    if rel_path.startswith(("ACL", "ACLV6", "IKE")):
        return "Acl"
    return "Other"


def _collect_Explicit_tree_checks(
    comp_roots: Sequence[ScoringNode],
    init_roots: Sequence[ScoringNode],
) -> tuple[list[tuple[str, str, str, str, int, str, str]], bool]:
    """Return ``(checks, has_explicit_ct)`` from a ``<COMPARISONS>`` tree.

    Each check tuple is
    ``(device_name, rel_path, label, expected_val, points, feedback, category)``.

    Selects nodes that either:
    1. Carry an explicit ``checkType > 0`` on a leaf node with points/nodeValue, or
    2. Differ in ``nodeValue`` between ``<COMPARISONS>`` and ``<INITIALSETUP>``
       (or were overridden by ``tools/scoring.py``).
    """
    init_values: dict[tuple[str, str], str] = {}

    def _walk_init(node: ScoringNode, dev_name: str, rel: str) -> None:
        key = node.node_id or node.name
        next_rel = f"{rel}/{key}" if rel else key
        init_values[(dev_name, next_rel)] = node.node_value
        for ch in node.children:
            _walk_init(ch, dev_name, next_rel)

    for root in init_roots:
        for dev_node in root.children:
            dname = dev_node.node_id or dev_node.name
            if dname in _SCAFFOLD_NODES:
                continue
            for ch in dev_node.children:
                _walk_init(ch, dname, "")

    explicit_ct: list[tuple[str, str, str, str, int, str, str]] = []
    diff_from_init: list[tuple[str, str, str, str, int, str, str]] = []

    def _walk_comp(node: ScoringNode, dev_name: str, rel: str) -> None:
        key = node.node_id or node.name
        next_rel = f"{rel}/{key}" if rel else key
        children = node.children
        nv = node.node_value
        pts = node.points_value
        ct = node.check_type
        fb = node.incorrect_feedback

        if not children:
            cat = node.components.strip() or _category_for_path(next_rel)
            if ct > 0 and (pts > 0 or nv):
                explicit_ct.append(
                    (dev_name, next_rel, node.name or key, nv, max(pts, 1), fb, cat)
                )
            elif pts > 0 and nv:
                init_nv = init_values.get((dev_name, next_rel))
                if init_nv is not None and init_nv != nv and not next_rel.endswith("IPv6 NAT Prefix"):
                    diff_from_init.append(
                        (dev_name, next_rel, node.name or key, nv, pts, fb, cat)
                    )
        for ch in children:
            _walk_comp(ch, dev_name, next_rel)

    for root in comp_roots:
        for dev_node in root.children:
            dname = dev_node.node_id or dev_node.name
            if dname in _SCAFFOLD_NODES:
                continue
            for ch in dev_node.children:
                _walk_comp(ch, dname, "")

    if explicit_ct:
        return explicit_ct, True
    return diff_from_init, False


def _derive_rubric_checks(
    answer_states: Mapping[str, _DeviceState],
    initial_states: Mapping[str, _DeviceState] | None = None,
) -> list[tuple[str, str, str, str, str, int]]:
    """Derive ``[(device_name, category, item_label, path_key, expected_val, points), ...]``
    from an answer network's device states.

    When ``initial_states`` is provided (e.g. from block 1 of a ``.pka``), items
    that were already identical in the initial starter network are excluded unless
    no difference exists (in which case all authored configuration items on the
    answer network are graded).
    """
    all_checks: list[tuple[str, str, str, str, str, int]] = []
    delta_checks: list[tuple[str, str, str, str, str, int]] = []
    init_map = initial_states or {}

    for dname, ans in answer_states.items():
        init = init_map.get(dname)

        def _add(cat: str, label: str, path_key: str, expected: str, init_val: str | None, pts: int = 1) -> None:
            entry = (dname, cat, label, path_key, expected, pts)
            all_checks.append(entry)
            if init is None or init_val != expected:
                delta_checks.append(entry)

        # 1. Device presence & model
        _add("Physical", "Device Model", "Device Model", ans.model, init.model if init else None)

        # 2. Power state
        if ans.powered:
            _add(
                "Physical",
                "Power",
                "Power",
                "1",
                ("1" if init.powered else "0") if init else None,
            )

        # 3. Hostname
        if ans.hostname:
            _add(
                "Other",
                "Host Name",
                "Host Name",
                ans.hostname,
                init.hostname if init else None,
            )

        # 4. Default Gateway (end devices & switches)
        if ans.default_gateway and ans.default_gateway != "0.0.0.0":
            _add(
                "Ip",
                "Default Gateway",
                "Default Gateway",
                ans.default_gateway,
                init.default_gateway if init else None,
            )

        # 5. DNS Server (end devices)
        if ans.dns_server and ans.dns_server != "0.0.0.0":
            _add(
                "Ip",
                "DNS Server",
                "DNS Server",
                ans.dns_server,
                init.dns_server if init else None,
            )

        # 6. Interfaces (IP, mask, admin status, switchport mode/VLANs, clock rate, ACLs)
        for iname, st in sorted(ans.interfaces.items()):
            init_if = init.interfaces.get(iname) if init else None
            prefix = f"Ports/{iname}"
            if st.ip and st.ip != "0.0.0.0":
                _add(
                    "Ip",
                    f"{iname} IP Address",
                    f"{prefix}/IP Address",
                    st.ip,
                    init_if.ip if init_if else None,
                )
                if st.mask:
                    _add(
                        "Ip",
                        f"{iname} Subnet Mask",
                        f"{prefix}/Subnet Mask",
                        st.mask,
                        init_if.mask if init_if else None,
                    )
            if not st.shutdown and (st.ip or st.switchport_mode or iname in ans.peers):
                init_up = ("0" if init_if.shutdown else "1") if init_if else None
                _add("Ip", f"{iname} Port Up", f"{prefix}/Port Up", "1", init_up)
            if st.switchport_mode:
                mode_code = "0" if st.switchport_mode == "trunk" else "1"
                init_mode = (
                    ("0" if init_if.switchport_mode == "trunk" else "1")
                    if (init_if and init_if.switchport_mode)
                    else None
                )
                _add(
                    "Switching",
                    f"{iname} Switchport Mode ({st.switchport_mode})",
                    f"{prefix}/Port Mode",
                    mode_code,
                    init_mode,
                )
            if st.access_vlan != "1":
                _add(
                    "Switching",
                    f"{iname} Access VLAN",
                    f"{prefix}/Access VLAN",
                    st.access_vlan,
                    init_if.access_vlan if init_if else None,
                )
            if st.native_vlan != "1":
                _add(
                    "Switching",
                    f"{iname} Native VLAN",
                    f"{prefix}/Native VLAN",
                    st.native_vlan,
                    init_if.native_vlan if init_if else None,
                )
            if st.clock_rate:
                _add(
                    "Physical",
                    f"{iname} Clock Rate",
                    f"{prefix}/Clock Rate",
                    st.clock_rate,
                    init_if.clock_rate if init_if else None,
                )
            if st.access_group_in:
                _add(
                    "Acl",
                    f"{iname} ACL In",
                    f"{prefix}/Access-group In",
                    st.access_group_in,
                    init_if.access_group_in if init_if else None,
                )
            if st.access_group_out:
                _add(
                    "Acl",
                    f"{iname} ACL Out",
                    f"{prefix}/Access-group Out",
                    st.access_group_out,
                    init_if.access_group_out if init_if else None,
                )

        # 7. Cabled links
        for p_port, (peer_dev, peer_port, _ctype) in sorted(ans.peers.items()):
            link_key = f"Ports/{p_port}/Link to {peer_dev}/Connects to {peer_port}"
            expected_link = f"Connects to {peer_port}"
            init_peer = init.peers.get(p_port) if init else None
            init_link = (
                f"Connects to {init_peer[1]}"
                if (init_peer and init_peer[0] == peer_dev)
                else None
            )
            _add(
                "Physical",
                f"{p_port} Link to {peer_dev}:{peer_port}",
                link_key,
                expected_link,
                init_link,
            )

        # 8. Non-default VLANs
        for vid, vname in sorted(ans.vlans.items()):
            if vid in ("1", "1002", "1003", "1004", "1005"):
                continue
            init_vname = init.vlans.get(vid) if init else None
            _add("Switching", f"VLAN {vid}", f"VLANS/{vid}", vid, vid if init_vname else None)
            _add(
                "Switching",
                f"VLAN {vid} Name",
                f"VLANS/{vid}/VLAN Name",
                vname,
                init_vname,
            )

        # 9. Static routes
        for net_addr, mask, nh in sorted(ans.static_routes):
            rk = f"Routes/Static/{net_addr}/{mask}/{nh}"
            has_init = (init is not None) and ((net_addr, mask, nh) in init.static_routes)
            _add(
                "Routing",
                f"Static Route {net_addr}/{mask} via {nh}",
                rk,
                nh,
                nh if has_init else None,
            )

        # 10. OSPF network statements
        for pid, nets in sorted(ans.ospf_networks.items()):
            init_nets = init.ospf_networks.get(pid, set()) if init else set()
            for net_addr, wild, area in sorted(nets):
                ok = f"OSPF/{pid}/Network/{net_addr}/{wild}/{area}"
                _add(
                    "Routing",
                    f"OSPF {pid} network {net_addr} {wild} area {area}",
                    ok,
                    area,
                    area if (net_addr, wild, area) in init_nets else None,
                )

        # 11. DHCP pools, DNS records, AAA clients
        for pname, (pnet, pmask, pgw) in sorted(ans.dhcp_pools.items()):
            dk = f"DHCP/Pools/{pname}"
            val = f"{pnet}/{pmask} gw={pgw}"
            init_p = init.dhcp_pools.get(pname) if init else None
            init_val = f"{init_p[0]}/{init_p[1]} gw={init_p[2]}" if init_p else None
            _add("Other", f"DHCP Pool {pname}", dk, val, init_val)

        for rname, rip in sorted(ans.dns_records.items()):
            rk = f"DNS/Records/{rname}"
            init_rip = init.dns_records.get(rname) if init else None
            _add("Other", f"DNS Record {rname}", rk, rip, init_rip)

        for cip, stype in sorted(ans.aaa_clients.items()):
            ak = f"AAA/Clients/{cip}"
            init_stype = init.aaa_clients.get(cip) if init else None
            _add("Other", f"AAA Client {cip}", ak, stype or "Radius", init_stype)

    return delta_checks if delta_checks else all_checks


def _lookup_actual_value(
    state: _DeviceState | None,
    path_key: str,
    *,
    expected: str = "",
    label: str = "",
) -> str:
    if state is None:
        return "<missing device>"
    if path_key.startswith("IOS Configuration/Startup Configuration/LINES/"):
        if expected and expected in state.startup_lines:
            return expected
        return ""
    if path_key.startswith("IOS Configuration/Running Configuration/LINES/"):
        if expected and expected in state.running_lines:
            return expected
        return ""
    if path_key == "SysLog/Server Addresses/Address":
        if expected and expected in state.syslog_servers:
            return expected
        return state.syslog_servers[0] if state.syslog_servers else ""
    if path_key.startswith("NTP/NTP Server Information/Address"):
        if expected and expected in state.ntp_servers:
            return expected
        return state.flat_props.get(path_key, "")
    if path_key.startswith("OSPF/"):
        parts = path_key.split("/")
        if len(parts) == 4 and parts[2] == "Networks":
            pid = parts[1]
            if expected:
                for n_addr, wild, area in state.ospf_networks.get(pid, set()):
                    if f"{n_addr} {wild} {area}" == expected:
                        return expected
            return state.flat_props.get(path_key, "")
        if len(parts) == 6 and parts[2] == "Network":
            pid, net_addr, wild, area = parts[1], parts[3], parts[4], parts[5]
            for p_nets in (state.ospf_networks.get(pid, set()), *[v for v in state.ospf_networks.values()]):
                if (net_addr, wild, area) in p_nets:
                    return area
            return ""
    if path_key.startswith("IKE/Crypto ISAKMP Key Address Pairs/"):
        key_label = label.removeprefix("(deprecated) ")
        if key_label and not key_label.isdigit():
            for k, addr in state.isakmp_keys:
                if k == key_label and addr == expected:
                    return expected
            for k, addr in state.isakmp_keys:
                if k == key_label:
                    return addr
            return ""
        if expected and any(addr == expected for _k, addr in state.isakmp_keys):
            return expected
        return state.isakmp_keys[0][1] if state.isakmp_keys else ""
    if path_key.startswith("IKE/Crypto Map Sets/"):
        rest = path_key[len("IKE/Crypto Map Sets/") :]
        parts = rest.split("/")
        if parts:
            target_maps = (
                [state.crypto_maps[parts[0]]]
                if parts[0] in state.crypto_maps
                else list(state.crypto_maps.values())
            )
            sub = "/".join(parts[1:])
            if sub == "Name":
                if expected and expected in state.crypto_maps:
                    return expected
                return target_maps[0].name if target_maps else ""
            if sub == "Ports/Port" or sub.startswith("Ports/"):
                all_ports = [p for cm in target_maps for p in cm.ports]
                if expected and expected in all_ports:
                    return expected
                return all_ports[0] if all_ports else ""
            if sub == "Sequence List/Sequence/Number":
                seqs = [e.seq for cm in target_maps for e in cm.entries]
                if expected and expected in seqs:
                    return expected
                return seqs[0] if seqs else ""
            if sub == "Sequence List/Sequence/Match address":
                addrs = [e.match_address for cm in target_maps for e in cm.entries if e.match_address]
                if expected and expected in addrs:
                    return expected
                return addrs[0] if addrs else ""
            if sub.startswith("Sequence List/Sequence/Peers/") and parts[-1] == "Address":
                peers_list = [p for cm in target_maps for e in cm.entries for p in e.peers]
                if expected and expected in peers_list:
                    return expected
                return peers_list[0] if peers_list else ""
            if sub.startswith("Sequence List/Sequence/Transform Set/") and len(parts) >= 6:
                ts_name = parts[4]
                field_name = parts[-1]
                if any(ts_name in e.transform_sets for cm in target_maps for e in cm.entries):
                    return state.flat_props.get(f"IKE/Crypto Transform Sets/{ts_name}/{field_name}", "")
                return ""
        return ""
    if path_key.startswith("DHCP Server/Excluded Addresses/"):
        if path_key in state.flat_props:
            return state.flat_props[path_key]
        if expected:
            try:
                exp_ip = ipaddress.IPv4Address(expected)
            except ValueError:
                exp_ip = None
            if exp_ip is not None:
                for lo, hi in state.dhcp_excluded:
                    try:
                        if ipaddress.IPv4Address(lo) <= exp_ip <= ipaddress.IPv4Address(hi):
                            return expected
                    except ValueError:
                        continue
        return ""
    if path_key.startswith("Parser View/Views/") and "/Commands/" in path_key:
        if path_key in state.flat_props:
            val = state.flat_props[path_key]
            if expected and val.strip() == expected.strip():
                return expected
            return val
        return ""
    if path_key in state.flat_props:
        return state.flat_props[path_key]
    if path_key.startswith("Routes/Static/"):
        parts = path_key.split("/")
        if len(parts) == 5:
            net_addr, mask, nh = parts[2], parts[3], parts[4]
            if (net_addr, mask, nh) in state.static_routes:
                return nh
            for s_net, s_mask, s_nh in state.static_routes:
                if s_net == net_addr and s_mask == mask:
                    return s_nh
        return ""
    if path_key.startswith("DHCP/Pools/"):
        pname = path_key[len("DHCP/Pools/") :]
        if pname in state.dhcp_pools:
            pnet, pmask, pgw = state.dhcp_pools[pname]
            return f"{pnet}/{pmask} gw={pgw}"
        return ""
    if path_key.startswith("DNS/Records/"):
        rname = path_key[len("DNS/Records/") :]
        return state.dns_records.get(rname, "")
    if path_key.startswith("AAA/Clients/"):
        cip = path_key[len("AAA/Clients/") :]
        return state.aaa_clients.get(cip, "")
    # No leaf-key fallback: a top-level key (no "/") was already looked up above,
    # and a nested one the student lacks (e.g. "Ports/Gi0/1.10/Subnet Mask") must
    # stay missing -- its leaf ("Subnet Mask") would read another interface.
    # tools/scoring.py trees only use top-level keys or full "Ports/<iface>/..." paths.
    return ""


# --------------------------------------------------------------------------- #
# public grading entry points
# --------------------------------------------------------------------------- #
def grade_lab(
    submission: Lab,
    *,
    against: Lab | None = None,
    target_name: str = "<memory>",
    pass_threshold: float = 100.0,
    categories: Iterable[str] | None = None,
) -> GradeReport:
    """Grade a parsed :class:`~pkt_core.models.Lab` submission.

    Parameters
    ----------
    submission:
        The student's :class:`~pkt_core.models.Lab` (either a ``.pka`` activity
        or a ``.pkt`` topology).
    against:
        Optional reference :class:`~pkt_core.models.Lab`. When provided:
        - If ``against`` is a ``.pka`` activity, its ``<COMPARISONS>`` tree and
          answer network are used as the authoritative rubric (preventing
          student rubric tampering).
        - If ``against`` is a ``.pkt`` topology, its network is used as the
          solution network.
    target_name:
        Label recorded on :attr:`GradeReport.target`.
    pass_threshold:
        Minimum score percentage (``0.0``–``100.0``) required for
        :attr:`GradeReport.passed` to be ``True`` (default ``100.0``).
    categories:
        Optional filter of component categories (e.g. ``{"Ip", "Routing"}``).
    """
    t0 = time.perf_counter()

    rubric_lab = against if against is not None else submission
    student_net = submission.working_network

    allowed_cats: frozenset[str] | None = None
    if categories is not None:
        allowed_cats = frozenset(c.strip().lower() for c in categories if c.strip())

    student_states = _extract_network_state(student_net)

    # Determine answer network & initial network
    if rubric_lab.is_activity:
        answer_net = rubric_lab.answer_network
        initial_net = rubric_lab.initial_network
        mode = "pka-master" if against is not None else "pka-embedded"
    else:
        answer_net = rubric_lab.working_network if against is not None else None
        initial_net = None
        mode = "pkt-against-solution" if against is not None else "pkt-self"

    answer_states = _extract_network_state(answer_net) if answer_net is not None else {}
    initial_states = _extract_network_state(initial_net) if initial_net is not None else None

    # 1. Try explicit <COMPARISONS> tree checks first
    tree_checks, has_explicit_ct = (
        _collect_Explicit_tree_checks(
            rubric_lab.scoring_tree,
            rubric_lab.initial_scoring_tree,
        )
        if rubric_lab.is_activity
        else ([], False)
    )

    items: list[GradeItem] = []

    if answer_states and not has_explicit_ct:
        # Derive comprehensive rubric from answer network (and merge any explicit tree point weights/feedback)
        tree_meta: dict[tuple[str, str], tuple[int, str]] = {
            (dname, rel): (pts, fb) for dname, rel, _lbl, _exp, pts, fb, _cat in tree_checks
        }
        rubric_checks = _derive_rubric_checks(answer_states, initial_states)
        for dname, cat, label, path_key, expected, default_pts in rubric_checks:
            if allowed_cats is not None and cat.lower() not in allowed_cats:
                continue
            pts, fb = tree_meta.get((dname, path_key), (default_pts, ""))
            st = student_states.get(dname)
            actual = _lookup_actual_value(st, path_key, expected=expected, label=label)
            ok = actual == expected
            items.append(
                GradeItem(
                    device=dname,
                    category=cat,
                    item=label,
                    path=f"{dname}/{path_key}",
                    expected=expected,
                    actual=actual,
                    passed=ok,
                    points_earned=pts if ok else 0,
                    points_possible=pts,
                    feedback="" if ok else fb,
                )
            )
    elif tree_checks:
        for dname, rel_path, label, expected, pts, fb, cat in tree_checks:
            if allowed_cats is not None and cat.lower() not in allowed_cats:
                continue
            st = student_states.get(dname)
            actual = _lookup_actual_value(st, rel_path, expected=expected, label=label)
            ok = actual == expected
            items.append(
                GradeItem(
                    device=dname,
                    category=cat,
                    item=label,
                    path=f"{dname}/{rel_path}",
                    expected=expected,
                    actual=actual,
                    passed=ok,
                    points_earned=pts if ok else 0,
                    points_possible=pts,
                    feedback="" if ok else fb,
                )
            )
    else:
        raise ValueError(
            f"{target_name}: plain .pkt files do not embed an answer network; "
            "pass against=<solution_lab> (or --against solution.pkt)"
        )

    # Aggregate per-device scores
    by_dev: dict[str, list[GradeItem]] = {}
    for it in items:
        by_dev.setdefault(it.device, []).append(it)

    dev_scores: list[DeviceScore] = []
    for dname, ditems in by_dev.items():
        model = (
            (answer_states[dname].model if dname in answer_states else "")
            or (student_states[dname].model if dname in student_states else "?")
        )
        dev_scores.append(
            DeviceScore(
                device=dname,
                model=model,
                points_earned=sum(i.points_earned for i in ditems),
                points_possible=sum(i.points_possible for i in ditems),
                items_passed=sum(1 for i in ditems if i.passed),
                items_total=len(ditems),
            )
        )

    total_earned = sum(i.points_earned for i in items)
    total_possible = sum(i.points_possible for i in items)
    pct = 100.0 if total_possible <= 0 else (total_earned / total_possible) * 100.0
    is_pass = pct + 1e-9 >= pass_threshold

    feedback = ""
    if rubric_lab.is_activity:
        feedback = rubric_lab.complete_feedback if is_pass else rubric_lab.incomplete_feedback

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return GradeReport(
        target=target_name,
        mode=mode,
        points_earned=total_earned,
        points_possible=total_possible,
        items=tuple(items),
        devices=tuple(dev_scores),
        pass_threshold=pass_threshold,
        feedback=feedback,
        elapsed_ms=elapsed_ms,
    )


_PKT_BLOCK_RE = re.compile(rb"<PACKETTRACER5\b[^>]*>.*?</PACKETTRACER5>", re.S)
_ALWAYS_TAGS: tuple[bytes, ...] = (
    b"VERSION",
    b"OVERALL_INCOMPLETE_FEEDBACK",
    b"OVERALL_COMPLETE_FEEDBACK",
    b"COMPONENT_LIST",
)
_EXPLICIT_CT_RE = re.compile(rb'checkType=["\'][1-9]')
_NONEMPTY_FB_RE = re.compile(rb'incorrectFeedback=["\'][^"\']+["\']')


def _slim_pkt_block(pkt_bytes: bytes) -> bytes:
    """Keep only ``<VERSION>`` and the outer ``<NETWORK>...</NETWORK>`` inside a
    ``<PACKETTRACER5>`` block, skipping megabytes of ``<PHYSICALWORKSPACE>``,
    ``<SCRIPT_MODULE>``, and ``<OPTIONS>`` that grading never reads.
    """
    a = pkt_bytes.find(b"<NETWORK>")
    b = pkt_bytes.rfind(b"</NETWORK>")
    if a < 0 or b < 0 or b < a:
        return pkt_bytes
    ver = b""
    va = pkt_bytes.find(b"<VERSION>")
    if 0 <= va < a:
        vb = pkt_bytes.find(b"</VERSION>", va)
        if vb > va:
            ver = pkt_bytes[va : vb + len(b"</VERSION>")]
    return b"<PACKETTRACER5>" + ver + pkt_bytes[a : b + len(b"</NETWORK>")] + b"</PACKETTRACER5>"


def _extract_tag_slice(xml: bytes, tag: bytes) -> bytes:
    open_t = b"<" + tag
    close_t = b"</" + tag + b">"
    sa = xml.find(open_t)
    if sa >= 0:
        after = sa + len(open_t)
        if xml[after : after + 1] in (b">", b" ", b"\t", b"\r", b"\n"):
            sb = xml.find(close_t, after)
            if sb > sa:
                return xml[sa : sb + len(close_t)]
    return b""


def _slim_xml_for_grading(xml: bytes) -> bytes:
    """Extract only the XML sections needed for grading."""
    if b"<PACKETTRACER5_ACTIVITY" in xml[:256]:
        parts: list[bytes] = [b"<PACKETTRACER5_ACTIVITY>"]
        pkt_blocks = [m.group(0) for m in _PKT_BLOCK_RE.finditer(xml)]
        for blk in pkt_blocks:
            parts.append(_slim_pkt_block(blk))
        for tag in _ALWAYS_TAGS:
            seg = _extract_tag_slice(xml, tag)
            if seg:
                parts.append(seg)
        comp_seg = _extract_tag_slice(xml, b"COMPARISONS")
        has_answer_devices = len(pkt_blocks) >= 3 and b"<DEVICE>" in pkt_blocks[2]
        if comp_seg and (
            not has_answer_devices
            or _EXPLICIT_CT_RE.search(comp_seg) is not None
            or _NONEMPTY_FB_RE.search(comp_seg) is not None
        ):
            parts.append(comp_seg)
            init_seg = _extract_tag_slice(xml, b"INITIALSETUP")
            if init_seg:
                parts.append(init_seg)
        parts.append(b"</PACKETTRACER5_ACTIVITY>")
        return b"".join(parts)
    if b"<PACKETTRACER5" in xml[:256]:
        return _slim_pkt_block(xml)
    return xml


def _load_lab_bytes(raw: bytes) -> Lab:
    stripped = raw.lstrip()
    if stripped.startswith(b"<"):
        xml = raw
    else:
        xml = decode_bytes(raw).xml
    return Lab.from_bytes(_slim_xml_for_grading(xml))


def grade_bytes(
    data: bytes,
    *,
    against: bytes | Lab | None = None,
    target_name: str = "<bytes>",
    pass_threshold: float = 100.0,
    categories: Iterable[str] | None = None,
) -> GradeReport:
    """Decode and grade raw ``.pka`` / ``.pkt`` / XML bytes."""
    sub_lab = _load_lab_bytes(data)
    ref_lab = _load_lab_bytes(against) if isinstance(against, bytes) else against
    return grade_lab(
        sub_lab,
        against=ref_lab,
        target_name=target_name,
        pass_threshold=pass_threshold,
        categories=categories,
    )


def grade_file(
    path: str | os.PathLike[str],
    *,
    against: str | os.PathLike[str] | Lab | None = None,
    pass_threshold: float = 100.0,
    categories: Iterable[str] | None = None,
) -> GradeReport:
    """Decode and grade a ``.pka`` or ``.pkt`` file on disk."""
    p = Path(path)
    t0 = time.perf_counter()
    sub_lab = _load_lab_bytes(p.read_bytes())
    ref_lab: Lab | None
    if isinstance(against, (str, os.PathLike)):
        ref_lab = _load_lab_bytes(Path(against).read_bytes())
    else:
        ref_lab = against
    rep = grade_lab(
        sub_lab,
        against=ref_lab,
        target_name=str(p),
        pass_threshold=pass_threshold,
        categories=categories,
    )
    total_ms = (time.perf_counter() - t0) * 1000.0
    return GradeReport(
        target=rep.target,
        mode=rep.mode,
        points_earned=rep.points_earned,
        points_possible=rep.points_possible,
        items=rep.items,
        devices=rep.devices,
        pass_threshold=rep.pass_threshold,
        feedback=rep.feedback,
        elapsed_ms=total_ms,
    )


def grade_batch(
    paths: Sequence[str | os.PathLike[str]],
    *,
    against: str | os.PathLike[str] | Lab | None = None,
    pass_threshold: float = 100.0,
    categories: Iterable[str] | None = None,
    max_workers: int | None = None,
) -> list[GradeReport]:
    """Grade a batch of ``.pka`` / ``.pkt`` submissions concurrently.

    If ``against`` is a file path, it is decoded and parsed *once* and shared
    across all worker threads so batch grading scales linearly.
    """
    if not paths:
        return []
    ref_lab: Lab | None
    if isinstance(against, (str, os.PathLike)):
        ref_lab = _load_lab_bytes(Path(against).read_bytes())
    else:
        ref_lab = against

    cat_tuple = tuple(categories) if categories is not None else None

    def _one(p: str | os.PathLike[str]) -> GradeReport:
        return grade_file(
            p,
            against=ref_lab,
            pass_threshold=pass_threshold,
            categories=cat_tuple,
        )

    if len(paths) == 1:
        return [_one(paths[0])]

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        return list(pool.map(_one, paths))
