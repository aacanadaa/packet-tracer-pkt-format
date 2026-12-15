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



def resolve_dhcp_clients(out: dict[str, _DeviceState]) -> None:
    """Resolve DHCP-obtained default gateway and DNS server for DHCP-enabled end devices."""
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

