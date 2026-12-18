# SPDX-License-Identifier: GPL-3.0-or-later
"""Scoring-tree evaluation, rubric derivation, and batch grading for :mod:`pkt_core.grade`."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace as _dc_replace
import ipaddress
import os
from pathlib import Path
import re
import time
from typing import Iterable, Mapping, Sequence

from pkt_core.codec.container import decode_bytes, root_tag
from pkt_core.errors import PacketTracerError
from pkt_core.grade.dhcp import _END_DEVICE_KINDS
from pkt_core.grade.extractors import _extract_network_state
from pkt_core.grade.models import (
    DeviceScore,
    GradeItem,
    GradeReport,
    _DeviceState,
)
from pkt_core.models.lab import Lab
from pkt_core.models.schema import ScoringNode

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


def _canonical_ipv6_token(tok: str) -> str:
    """Normalise an IPv6 address or prefix/interface token to compressed lowercase form."""
    t = tok.strip()
    if ":" not in t:
        return t
    try:
        if "/" in t:
            return str(ipaddress.IPv6Interface(t))
        return str(ipaddress.IPv6Address(t))
    except ValueError:
        return t.lower()


def _canonical_ipv6_value(value: str) -> str:
    """Normalise single or whitespace/newline-separated IPv6 tokens."""
    lines = value.splitlines()
    if len(lines) > 1:
        return "\n".join(
            " ".join(_canonical_ipv6_token(p) for p in ln.split()) for ln in lines
        )
    parts = value.split()
    if len(parts) > 1:
        return " ".join(_canonical_ipv6_token(p) for p in parts)
    return _canonical_ipv6_token(value)


def _values_equal(path_key: str, expected: str, actual: str) -> bool:
    if actual == expected:
        return True
    if not expected or not actual or actual == "<missing device>":
        return False
    low_key = path_key.lower()
    if (
        "ipv6" in low_key
        or low_key.endswith("/link local")
        or path_key.startswith("Routesv6/")
        or (":" in expected and ":" in actual)
    ):
        return _canonical_ipv6_value(actual) == _canonical_ipv6_value(expected)
    return False


def _category_matches(cat: str, allowed_cats: frozenset[str] | None) -> bool:
    if allowed_cats is None:
        return True
    parts = {c.strip().lower() for c in cat.split(",") if c.strip()}
    return bool(parts & allowed_cats)


# --------------------------------------------------------------------------- #
# rubric & <COMPARISONS> evaluation
# --------------------------------------------------------------------------- #
def _category_for_path(rel_path: str) -> str:
    if rel_path.startswith("Ports/"):
        if "/Link to " in rel_path:
            return "Physical"
        if rel_path.endswith("/NAT"):
            return "Nat"
        if "/OSPF " in rel_path:
            return "Routing"
        if any(
            k in rel_path
            for k in (
                "VLAN",
                "Port Mode",
                "Dynamic Mode",
                "Trunk",
                "Encapsulation Dot1Q",
                "PortFast",
                "Bpdu",
            )
        ):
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
        if ans.ipv6_default_gateway:
            _add(
                "Ip",
                "Default Gateway IPv6",
                "Default Gateway IPv6",
                ans.ipv6_default_gateway,
                init.ipv6_default_gateway if init else None,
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
        if ans.ipv6_dns_server:
            _add(
                "Ip",
                "DNS Server IPv6",
                "DNS Server IPv6",
                ans.ipv6_dns_server,
                init.ipv6_dns_server if init else None,
            )

        # 5b. Global IPv6 unicast routing & VTP domain
        if ans.ipv6_unicast_routing:
            _add(
                "Routing",
                "IPv6 Unicast Routing",
                "Routesv6/Ipv6 Unicast Routing",
                "1",
                ("1" if init.ipv6_unicast_routing else "0") if init else None,
            )
        if ans.vtp_domain:
            _add(
                "Switching",
                "VTP Domain Name",
                "VTP/Domain Name",
                ans.vtp_domain,
                init.vtp_domain if init else None,
            )

        # 6. Interfaces (IP, IPv6, mask, admin status, switchport mode/VLANs, dot1Q, OSPF, clock rate, ACLs)
        is_end_dev = ans.kind.lower() in _END_DEVICE_KINDS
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
            if st.ipv6:
                _add(
                    "Ip",
                    f"{iname} IPv6 Address",
                    f"{prefix}/Ipv6 Address",
                    st.ipv6,
                    init_if.ipv6 if init_if else None,
                )
            if st.ipv6_link_local and not is_end_dev:
                _add(
                    "Ip",
                    f"{iname} IPv6 Link-Local",
                    f"{prefix}/Link Local",
                    st.ipv6_link_local,
                    init_if.ipv6_link_local if init_if else None,
                )
            if not st.shutdown and (st.ip or st.ipv6 or st.switchport_mode or iname in ans.peers):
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
            if st.trunk_allowed_vlans:
                _add(
                    "Switching",
                    f"{iname} Trunk Allowed VLANs",
                    f"{prefix}/Trunk Allowed VLANs",
                    st.trunk_allowed_vlans,
                    init_if.trunk_allowed_vlans if init_if else None,
                )
            if st.encap_dot1q:
                _add(
                    "Switching",
                    f"{iname} Encapsulation Dot1Q",
                    f"{prefix}/Encapsulation Dot1Q",
                    st.encap_dot1q,
                    init_if.encap_dot1q if init_if else None,
                )
            if st.ospf_process and st.ospf_area:
                _add(
                    "Routing",
                    f"{iname} OSPF Area",
                    f"{prefix}/OSPF Area",
                    st.ospf_area,
                    init_if.ospf_area if init_if else None,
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

        # 9. Static routes (IPv4 and IPv6)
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
        for prefix6, nh6 in sorted(ans.ipv6_static_routes):
            rk6 = f"Routesv6/Static/{prefix6} via {nh6}"
            has_init6 = (init is not None) and any(
                _canonical_ipv6_value(p) == _canonical_ipv6_value(prefix6)
                and _canonical_ipv6_value(n) == _canonical_ipv6_value(nh6)
                for p, n in init.ipv6_static_routes
            )
            _add(
                "Routing",
                f"IPv6 Static Route {prefix6} via {nh6}",
                rk6,
                nh6,
                nh6 if has_init6 else None,
            )

        # 10. OSPF, BGP, and EIGRP routing stanzas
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

        if ans.bgp_as:
            _add(
                "Routing",
                f"BGP AS {ans.bgp_as}",
                "BGP/Autonomous System",
                ans.bgp_as,
                init.bgp_as if init else None,
            )
            if ans.bgp_router_id:
                _add(
                    "Routing",
                    "BGP Router ID",
                    "BGP/Router ID",
                    ans.bgp_router_id,
                    init.bgp_router_id if init else None,
                )
            for nbr_ip, remote_as in sorted(ans.bgp_neighbors.items()):
                _add(
                    "Routing",
                    f"BGP Neighbor {nbr_ip} remote-as {remote_as}",
                    f"BGP/Neighbors/{nbr_ip}",
                    remote_as,
                    init.bgp_neighbors.get(nbr_ip) if init else None,
                )
            for bnet, bmask in sorted(ans.bgp_networks):
                bval = f"{bnet} {bmask}".strip()
                has_init_bn = (init is not None) and ((bnet, bmask) in init.bgp_networks)
                _add(
                    "Routing",
                    f"BGP network {bval}",
                    f"BGP/Networks/{bnet}/{bmask}",
                    bval,
                    bval if has_init_bn else None,
                )

        for asn, enets in sorted(ans.eigrp_networks.items()):
            init_enets = init.eigrp_networks.get(asn, set()) if init else set()
            _add(
                "Routing",
                f"EIGRP AS {asn}",
                f"EIGRP/{asn}/Autonomous System",
                asn,
                asn if (init is not None and asn in init.eigrp_networks) else None,
            )
            for enet, ewild in sorted(enets):
                eval_str = f"{enet} {ewild}".strip()
                _add(
                    "Routing",
                    f"EIGRP {asn} network {eval_str}",
                    f"EIGRP/{asn}/Networks/{enet}/{ewild}",
                    eval_str,
                    eval_str if (enet, ewild) in init_enets else None,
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
    if path_key.startswith("Ports/") and (
        path_key.endswith("/Ipv6 Address") or path_key.endswith("/Ipv6 Addresses")
    ):
        iface_name = path_key[len("Ports/") :].rsplit("/", 1)[0]
        ist = state.interfaces.get(iface_name)
        if ist is not None and ist.ipv6_addresses:
            if expected:
                exp_canon = _canonical_ipv6_value(expected)
                for candidate in ist.ipv6_addresses:
                    if _canonical_ipv6_value(candidate) == exp_canon:
                        return candidate
            return state.flat_props.get(path_key, ist.ipv6)
    if path_key in state.flat_props:
        return state.flat_props[path_key]
    if path_key.startswith("Routes/Static/"):
        parts = path_key.split("/", 4)
        if len(parts) == 5:
            net_addr, mask, nh = parts[2], parts[3], parts[4]
            if (net_addr, mask, nh) in state.static_routes:
                return nh
            for s_net, s_mask, s_nh in state.static_routes:
                if s_net == net_addr and s_mask == mask:
                    return s_nh
        return ""
    if path_key.startswith("Routesv6/Static/"):
        rest = path_key[len("Routesv6/Static/") :]
        pref6, sep, nh6 = rest.partition(" via ")
        if sep:
            c_pref = _canonical_ipv6_value(pref6)
            c_nh = _canonical_ipv6_value(nh6)
            for s_pref, s_nh in state.ipv6_static_routes:
                if _canonical_ipv6_value(s_pref) == c_pref and _canonical_ipv6_value(s_nh) == c_nh:
                    return s_nh
            for s_pref, s_nh in state.ipv6_static_routes:
                if _canonical_ipv6_value(s_pref) == c_pref:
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
            if not _category_matches(cat, allowed_cats):
                continue
            pts, fb = tree_meta.get((dname, path_key), (default_pts, ""))
            st = student_states.get(dname)
            actual = _lookup_actual_value(st, path_key, expected=expected, label=label)
            ok = _values_equal(path_key, expected, actual)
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
            if not _category_matches(cat, allowed_cats):
                continue
            st = student_states.get(dname)
            actual = _lookup_actual_value(st, rel_path, expected=expected, label=label)
            ok = _values_equal(rel_path, expected, actual)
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
    error_msg = ""
    if allowed_cats is not None and not items:
        error_msg = f"no assessment items matched categories: {', '.join(sorted(allowed_cats))}"

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    rep = GradeReport(
        target=target_name,
        mode=mode,
        points_earned=total_earned,
        points_possible=total_possible,
        items=tuple(items),
        devices=tuple(dev_scores),
        pass_threshold=pass_threshold,
        feedback="",
        elapsed_ms=elapsed_ms,
        error=error_msg,
    )
    if rubric_lab.is_activity and not error_msg:
        fb = rubric_lab.complete_feedback if rep.passed else rubric_lab.incomplete_feedback
        rep = _dc_replace(rep, feedback=fb)
    return rep


_PKT_BLOCK_RE = re.compile(rb"<PACKETTRACER5\b[^>]*>.*?</PACKETTRACER5>", re.S)
_ALWAYS_TAGS: tuple[bytes, ...] = (
    b"VERSION",
    b"OVERALL_INCOMPLETE_FEEDBACK",
    b"OVERALL_COMPLETE_FEEDBACK",
    b"COMPONENT_LIST",
)
_EXPLICIT_CT_RE = re.compile(rb'checkType=["\'][1-9]')
_NONEMPTY_FB_RE = re.compile(rb'incorrectFeedback=["\'][^"\']+["\']')
_NONDEFAULT_PTS_RE = re.compile(rb"<POINTS>\s*(?!0\s*</POINTS>|1\s*</POINTS>)\d+\s*</POINTS>")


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
    pos = 0
    while True:
        sa = xml.find(open_t, pos)
        if sa < 0:
            return b""
        after = sa + len(open_t)
        if xml[after : after + 1] in (b">", b" ", b"\t", b"\r", b"\n"):
            sb = xml.find(close_t, after)
            if sb > sa:
                return xml[sa : sb + len(close_t)]
            return b""
        pos = after


def _slim_xml_for_grading(xml: bytes) -> bytes:
    """Extract only the XML sections needed for grading."""
    rt = root_tag(xml).upper()
    if rt.endswith("_ACTIVITY"):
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
            or _NONDEFAULT_PTS_RE.search(comp_seg) is not None
        ):
            parts.append(comp_seg)
            init_seg = _extract_tag_slice(xml, b"INITIALSETUP")
            if init_seg:
                parts.append(init_seg)
        parts.append(b"</PACKETTRACER5_ACTIVITY>")
        return b"".join(parts)
    if rt == "PACKETTRACER5":
        return _slim_pkt_block(xml)
    return xml


_XML_PREFIXES: tuple[bytes, ...] = (b"<?xml", b"<PACKETTRACER", b"<!--")


def _looks_like_pt_xml(raw: bytes, *, source_name: str = "") -> bool:
    """Return True if ``raw`` is plaintext Packet Tracer XML rather than an encrypted container.

    Encrypted Twofish-EAX containers have no magic header, so roughly 1 in 256
    valid ``.pkt``/``.pka`` files starts with byte ``0x3C`` (``b"<"``). Check
    for a real XML/Packet Tracer prefix (after an optional UTF-8 BOM) or an
    explicit ``.xml`` filename instead of testing ``startswith(b"<")``.
    """
    if source_name.lower().endswith(".xml"):
        return True
    stripped = raw.removeprefix(b"\xef\xbb\xbf").lstrip()
    return stripped.startswith(_XML_PREFIXES)


def _load_lab_bytes(raw: bytes, *, source_name: str = "") -> Lab:
    if _looks_like_pt_xml(raw, source_name=source_name):
        xml = raw
    else:
        try:
            xml = decode_bytes(raw).xml
        except PacketTracerError as exc:
            if source_name and source_name not in str(exc):
                raise type(exc)(f"{source_name}: {exc}") from exc
            raise
    try:
        return Lab.from_bytes(_slim_xml_for_grading(xml))
    except PacketTracerError as exc:
        if source_name and source_name not in str(exc):
            raise type(exc)(f"{source_name}: {exc}") from exc
        raise


def grade_bytes(
    data: bytes,
    *,
    against: bytes | Lab | None = None,
    target_name: str = "<bytes>",
    pass_threshold: float = 100.0,
    categories: Iterable[str] | None = None,
) -> GradeReport:
    """Decode and grade raw ``.pka`` / ``.pkt`` / XML bytes."""
    sub_lab = _load_lab_bytes(data, source_name=target_name)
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
    sub_lab = _load_lab_bytes(p.read_bytes(), source_name=str(p))
    ref_lab: Lab | None
    if isinstance(against, (str, os.PathLike)):
        ref_path = Path(against)
        ref_lab = _load_lab_bytes(ref_path.read_bytes(), source_name=str(ref_path))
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
    return _dc_replace(rep, elapsed_ms=total_ms)


def grade_batch(
    paths: Sequence[str | os.PathLike[str]],
    *,
    against: str | os.PathLike[str] | Lab | None = None,
    pass_threshold: float = 100.0,
    categories: Iterable[str] | None = None,
    max_workers: int | None = None,
    continue_on_error: bool = False,
) -> list[GradeReport]:
    """Grade a batch of ``.pka`` / ``.pkt`` submissions concurrently.

    If ``against`` is a file path, it is decoded and parsed *once* and shared
    across all worker threads so batch grading scales linearly.

    When ``continue_on_error=True``, per-file decode/parse/validation errors
    produce an error :class:`GradeReport` (with ``passed=False`` and ``error``
    populated) instead of aborting the entire batch.
    """
    if not paths:
        return []
    ref_lab: Lab | None
    if isinstance(against, (str, os.PathLike)):
        ref_path = Path(against)
        ref_lab = _load_lab_bytes(ref_path.read_bytes(), source_name=str(ref_path))
    else:
        ref_lab = against

    cat_tuple = tuple(categories) if categories is not None else None

    def _one(p: str | os.PathLike[str]) -> GradeReport:
        if not continue_on_error:
            return grade_file(
                p,
                against=ref_lab,
                pass_threshold=pass_threshold,
                categories=cat_tuple,
            )
        t0 = time.perf_counter()
        try:
            return grade_file(
                p,
                against=ref_lab,
                pass_threshold=pass_threshold,
                categories=cat_tuple,
            )
        except (PacketTracerError, OSError, ValueError) as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return GradeReport(
                target=str(p),
                mode="error",
                points_earned=0,
                points_possible=0,
                items=(),
                devices=(),
                pass_threshold=pass_threshold,
                elapsed_ms=elapsed_ms,
                error=f"{type(exc).__name__}: {exc}",
            )

    if len(paths) == 1:
        return [_one(paths[0])]

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        return list(pool.map(_one, paths))
