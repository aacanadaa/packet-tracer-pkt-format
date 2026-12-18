# SPDX-License-Identifier: GPL-3.0-or-later
"""L2 BFS and ``ip helper-address`` DHCP client resolution for :mod:`pkt_core.grade`."""

from __future__ import annotations

from collections import deque
import ipaddress
from typing import Sequence

from pkt_core.grade.models import _DeviceState, _IfaceState

#: Host kinds whose NICs Packet Tracer names without a slot (``FastEthernet0``).
_END_DEVICE_KINDS: frozenset[str] = frozenset(
    {"pc", "laptop", "server", "tabletpc", "pda", "printer"}
)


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



def _vlan_allowed_on_trunk(allowed_expr: str, vlan: str) -> bool:
    """Return True if ``vlan`` is allowed by a ``switchport trunk allowed vlan`` spec."""
    expr = allowed_expr.strip().lower()
    if not expr or expr == "all":
        return True
    if expr == "none":
        return False
    try:
        target = int(vlan)
    except ValueError:
        return True
    for part in expr.split(","):
        tok = part.strip()
        if not tok:
            continue
        if "-" in tok:
            lo_s, _, hi_s = tok.partition("-")
            try:
                if int(lo_s) <= target <= int(hi_s):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(tok) == target:
                    return True
            except ValueError:
                continue
    return False


def _matching_router_ifaces(
    r_st: _DeviceState,
    ingress_port: str,
    ing_if: _IfaceState | None,
    vlan: str | None,
) -> list[_IfaceState]:
    """Return active L3 interface(s) on a router handling ``ingress_port`` and ``vlan``."""
    matched: list[_IfaceState] = []
    if ing_if is not None and ing_if.shutdown:
        return matched
    sub_prefix = f"{ingress_port}."
    sub_ifaces = [
        st
        for name, st in r_st.interfaces.items()
        if name.startswith(sub_prefix)
        and not st.shutdown
        and bool(st.ip)
        and st.ip != "0.0.0.0"
    ]
    if vlan is not None:
        for sub in sub_ifaces:
            if sub.encap_dot1q == vlan:
                matched.append(sub)
        if matched:
            return matched
    if ing_if is not None and bool(ing_if.ip) and ing_if.ip != "0.0.0.0":
        matched.append(ing_if)
    elif vlan is None and sub_ifaces:
        matched.extend(sub_ifaces)
    return matched


def resolve_dhcp_clients(out: dict[str, _DeviceState]) -> None:
    """Resolve DHCP-obtained default gateway and DNS server for DHCP-enabled end devices."""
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
        queue: deque[tuple[str, str, str | None]] = deque()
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
            queue.append((peer_dev, peer_port, None))

        visited: set[tuple[str, str | None]] = {(st.name, None)}
        l2_routers: list[tuple[_DeviceState, _IfaceState]] = []
        l2_servers: list[_DeviceState] = []
        while queue:
            cur_dev, ingress_port, cur_vlan = queue.popleft()
            cur_st = out[cur_dev]
            ckind = cur_st.kind.lower()
            ing_if = cur_st.interfaces.get(ingress_port)
            if ckind == "router":
                for r_if in _matching_router_ifaces(cur_st, ingress_port, ing_if, cur_vlan):
                    l2_routers.append((cur_st, r_if))
                continue
            if (
                ckind == "multilayerswitch"
                and ing_if is not None
                and bool(ing_if.ip)
                and ing_if.ip != "0.0.0.0"
            ):
                if not ing_if.shutdown:
                    l2_routers.append((cur_st, ing_if))
                continue
            if ckind == "server":
                if cur_st not in l2_servers:
                    l2_servers.append(cur_st)
                continue
            if ckind not in ("switch", "multilayerswitch", "hub", "bridge", "accesspoint"):
                continue

            active_vlan: str | None = cur_vlan
            if ckind in ("switch", "multilayerswitch") and ing_if is not None:
                if ing_if.switchport_mode == "trunk":
                    active_vlan = cur_vlan if cur_vlan is not None else ing_if.native_vlan
                    if (
                        active_vlan is not None
                        and ing_if.trunk_allowed_vlans
                        and not _vlan_allowed_on_trunk(ing_if.trunk_allowed_vlans, active_vlan)
                    ):
                        continue
                else:
                    port_vlan = ing_if.access_vlan or "1"
                    if cur_vlan is not None and port_vlan != cur_vlan:
                        continue
                    active_vlan = port_vlan

            visit_key = (cur_dev, active_vlan)
            if visit_key in visited:
                continue
            visited.add(visit_key)

            # Multilayer switch SVI acting as L3 gateway / DHCP relay for active_vlan
            if ckind == "multilayerswitch" and active_vlan is not None:
                svi = cur_st.interfaces.get(f"Vlan{active_vlan}")
                if (
                    svi is not None
                    and not svi.shutdown
                    and bool(svi.ip)
                    and svi.ip != "0.0.0.0"
                ):
                    l2_routers.append((cur_st, svi))

            for pname, (ndev, nport, _ct) in cur_st.peers.items():
                if pname == ingress_port:
                    continue
                pif = cur_st.interfaces.get(pname)
                if pif is not None and pif.shutdown:
                    continue
                if (
                    ckind == "multilayerswitch"
                    and pif is not None
                    and bool(pif.ip)
                    and pif.ip != "0.0.0.0"
                ):
                    continue

                next_vlan: str | None = active_vlan
                if ckind in ("switch", "multilayerswitch") and active_vlan is not None:
                    if pif is not None and pif.switchport_mode == "trunk":
                        if pif.trunk_allowed_vlans and not _vlan_allowed_on_trunk(
                            pif.trunk_allowed_vlans, active_vlan
                        ):
                            continue
                        next_vlan = active_vlan
                    else:
                        egress_vlan = (pif.access_vlan if pif is not None else "1") or "1"
                        if egress_vlan != active_vlan:
                            continue
                        # Untagged access port: frame leaves without an 802.1Q tag
                        next_vlan = None

                nst = out.get(ndev)
                if nst is None or not nst.powered:
                    continue
                nif = nst.interfaces.get(nport)
                if nif is not None and nif.shutdown:
                    continue
                if (ndev, next_vlan) in visited and nst.kind.lower() not in ("router", "server"):
                    continue
                queue.append((ndev, nport, next_vlan))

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
                    if srv_st.kind.lower() == "server" and not srv_st.server_dhcp_enabled:
                        continue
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
            for nic_name in st.interfaces:
                st.flat_props[f"Ports/{nic_name}/Default Gateway"] = resolved_gw
            if "Ports/FastEthernet0/Default Gateway" in st.flat_props:
                st.flat_props["Ports/FastEthernet0/Default Gateway"] = resolved_gw
            if resolved_dns and st.dns_server in ("", "0.0.0.0"):
                st.dns_server = resolved_dns
                st.flat_props["DNS Server"] = resolved_dns

