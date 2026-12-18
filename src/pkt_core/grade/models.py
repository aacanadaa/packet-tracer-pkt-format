# SPDX-License-Identifier: GPL-3.0-or-later
"""Data models and internal device-state structures for :mod:`pkt_core.grade`."""

from __future__ import annotations

from dataclasses import dataclass, field
from html import unescape as _html_unescape
import re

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
    error: str = ""

    @property
    def percentage(self) -> float:
        if self.error:
            return 0.0
        if self.points_possible <= 0:
            return 100.0
        return round((self.points_earned / self.points_possible) * 100.0, 2)

    @property
    def passed(self) -> bool:
        if self.error:
            return False
        if self.points_possible <= 0:
            return len(self.items) > 0
        if self.pass_threshold >= 100.0:
            return self.points_earned >= self.points_possible
        raw_pct = (self.points_earned / self.points_possible) * 100.0
        return raw_pct + 1e-9 >= self.pass_threshold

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
        payload: dict[str, object] = {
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
        if self.error:
            payload["error"] = self.error
        return payload

    def summary(self, *, show_passed: bool = False) -> str:
        if self.error:
            return f"{self.target}: ERROR  {self.error} ({self.elapsed_ms:.1f} ms)"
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
    ipv6_link_local: str = ""
    ipv6_addresses: list[str] = field(default_factory=list)
    ipv6_enabled: bool = False
    secondary_ips: list[tuple[str, str]] = field(default_factory=list)
    shutdown: bool = True
    has_shutdown_cmd: bool = False
    description: str = ""
    switchport_mode: str = ""
    access_vlan: str = "1"
    native_vlan: str = "1"
    voice_vlan: str = "0"
    trunk_allowed_vlans: str = ""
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
    ipv6_default_gateway: str = ""
    ipv6_dns_server: str = ""
    ipv6_static_routes: set[tuple[str, str]] = field(default_factory=set)
    bgp_as: str = ""
    bgp_router_id: str = ""
    bgp_neighbors: dict[str, str] = field(default_factory=dict)
    bgp_networks: set[tuple[str, str]] = field(default_factory=set)
    eigrp_networks: dict[str, set[tuple[str, str]]] = field(default_factory=dict)
    vtp_domain: str = ""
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

