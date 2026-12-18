# SPDX-License-Identifier: GPL-3.0-or-later
"""Network and device state extractors for :mod:`pkt_core.grade`."""

from __future__ import annotations

import re
from typing import Mapping, Sequence

from pkt_core.grade.dhcp import _END_DEVICE_KINDS, resolve_dhcp_clients
from pkt_core.grade.models import (
    _CryptoMap,
    _CryptoMapEntry,
    _DeviceState,
    _DhcpPoolInfo,
    _IfaceState,
    _ParserView,
)
from pkt_core.models.lab import Network
from pkt_core.models.network import Device
from pkt_core.xml.nodes import unescape_xml_text

_IFACE_RE = re.compile(r"^interface\s+(\S+)\s*$", re.I)
_IP_ADDR_RE = re.compile(
    r"^ip\s+address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(?:\s+(secondary))?\s*$",
    re.I,
)
_IPV6_ADDR_RE = re.compile(
    r"^ipv6\s+address\s+(\S+)(?:\s+(eui-64|link-local))?\s*$",
    re.I,
)
_HOSTNAME_RE = re.compile(r"^hostname\s+(\S+)\s*$", re.I)
_DEFAULT_GW_RE = re.compile(r"^ip\s+default-gateway\s+(\S+)\s*$", re.I)
_IPV4_LIT_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
_IP_ROUTE_RE = re.compile(
    r"^ip\s+route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)(?:\s+(.*))?$",
    re.I,
)
_IPV6_ROUTE_RE = re.compile(
    r"^ipv6\s+route\s+(\S+)\s+(\S+)(?:\s+(.*))?$",
    re.I,
)
_VLAN_DECL_RE = re.compile(r"^vlan\s+(\d+)\s*$", re.I)
_ROUTER_PROTO_RE = re.compile(r"^router\s+(\S+)(?:\s+(\S+))?\s*$", re.I)
_OSPF_NET_RE = re.compile(
    r"^network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+area\s+(\S+)\s*$",
    re.I,
)
_BGP_NEIGHBOR_RE = re.compile(r"^neighbor\s+(\S+)\s+remote-as\s+(\d+)\s*$", re.I)
_BGP_NETWORK_RE = re.compile(
    r"^network\s+(\d+\.\d+\.\d+\.\d+)(?:\s+mask\s+(\d+\.\d+\.\d+\.\d+))?\s*$",
    re.I,
)
_EIGRP_NET_RE = re.compile(
    r"^network\s+(\d+\.\d+\.\d+\.\d+)(?:\s+(\d+\.\d+\.\d+\.\d+))?\s*$",
    re.I,
)
_SW_MODE_RE = re.compile(r"^switchport\s+mode\s+(\S+)\s*$", re.I)
_SW_ACCESS_RE = re.compile(r"^switchport\s+access\s+vlan\s+(\d+)\s*$", re.I)
_SW_NATIVE_RE = re.compile(r"^switchport\s+trunk\s+native\s+vlan\s+(\d+)\s*$", re.I)
_SW_VOICE_RE = re.compile(r"^switchport\s+voice\s+vlan\s+(\d+)\s*$", re.I)
_SW_TRUNK_ALLOWED_RE = re.compile(
    r"^switchport\s+trunk\s+allowed\s+vlan\s+(add\s+)?(.+)$",
    re.I,
)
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

_PORT_CANON_RE: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(?:ten(?:g(?:ig(?:abitethernet)?)?)?|te)(\d.*)$", re.I), "TenGigabitEthernet"),
    (re.compile(r"^(?:gig(?:abitethernet)?|gi)(\d.*)$", re.I), "GigabitEthernet"),
    (re.compile(r"^(?:fast(?:ethernet)?|fa)(\d.*)$", re.I), "FastEthernet"),
    (re.compile(r"^(?:eth(?:ernet)?)(\d.*)$", re.I), "Ethernet"),
    (re.compile(r"^(?:ser(?:ial)?|se)(\d.*)$", re.I), "Serial"),
    (re.compile(r"^(?:loop(?:back)?|lo)(\d.*)$", re.I), "Loopback"),
    (re.compile(r"^(?:vl(?:an?)?)(\d.*)$", re.I), "Vlan"),
    (re.compile(r"^(?:po(?:rt-channel)?)(\d.*)$", re.I), "Port-channel"),
    (re.compile(r"^(?:tu(?:nnel)?)(\d.*)$", re.I), "Tunnel"),
)


def _canonical_port_name(raw: str) -> str:
    s = raw.strip()
    for pat, full in _PORT_CANON_RE:
        m = pat.match(s)
        if m:
            return full + m.group(1)
    return s


def _declared_interfaces(rc_lines: Sequence[bytes]) -> set[str]:
    """Canonical names of the ``interface`` stanzas in a running config."""
    names: set[str] = set()
    for raw_line in rc_lines:
        if raw_line.startswith(b" "):
            continue
        m = _IFACE_RE.match(unescape_xml_text(raw_line.decode("utf-8", "replace")).strip())
        if m:
            names.add(_canonical_port_name(m.group(1)))
    return names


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


    resolve_dhcp_clients(out)
    return out


def _extract_port_ipv6_addrs(port_el: object) -> list[str]:
    """Extract global IPv6 address strings from a ``<PORT>`` element's ``<IPV6_ADDRESSES>``."""
    from pkt_core.xml.nodes import XmlElement

    if not isinstance(port_el, XmlElement):
        return []
    box = port_el.find("IPV6_ADDRESSES")
    if box is None:
        return []
    addrs: list[str] = []
    for entry in box.find_all("IPV6_ADDRESS"):
        addr_el = entry.find("ADDRESS")
        pref_el = entry.find("PREFIX")
        addr_val = addr_el.text.strip() if addr_el is not None else entry.text.strip()
        pref_val = pref_el.text.strip() if pref_el is not None else ""
        if addr_val:
            full = f"{addr_val}/{pref_val}" if (pref_val and "/" not in addr_val) else addr_val
            if full not in addrs:
                addrs.append(full)
    if not addrs:
        raw_txt = box.text.strip()
        if raw_txt:
            for tok in re.split(r"[\s,;]+", raw_txt):
                if tok and ":" in tok and tok not in addrs:
                    addrs.append(tok)
    return addrs


def _parse_ipv4_route_nexthop(first_tok: str, rest: str | None) -> str:
    """Normalise an IOS ``ip route`` next-hop (IP, exit interface, or both)."""
    if _IPV4_LIT_RE.match(first_tok):
        return first_tok
    iface = _canonical_port_name(first_tok)
    if rest:
        extra = rest.strip().split()
        if extra and _IPV4_LIT_RE.match(extra[0]):
            return f"{iface} {extra[0]}"
    return iface


def _parse_ipv6_route_nexthop(first_tok: str, rest: str | None) -> str:
    """Normalise an IOS ``ipv6 route`` next-hop (IPv6 addr, exit interface, or both)."""
    if ":" in first_tok:
        return first_tok
    iface = _canonical_port_name(first_tok)
    if rest:
        extra = rest.strip().split()
        if extra and ":" in extra[0]:
            return f"{iface} {extra[0]}"
    return iface


def _extract_device_state(
    dev: Device,
    peers: Mapping[str, tuple[str, str, str]],
) -> _DeviceState:
    ifaces: dict[str, _IfaceState] = {}
    vlans: dict[str, str] = {"1": "default"}
    static_routes: set[tuple[str, str, str]] = set()
    ipv6_static_routes: set[tuple[str, str]] = set()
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
    ipv6_default_gw = ""
    ipv6_dns_srv = ""
    dns_srv = ""
    vtp_domain = ""
    server_dhcp_enabled = False
    if dev.engine is not None:
        gw_el = dev.engine.find("GATEWAY")
        if gw_el is not None:
            has_eng_gw_tag = True
            eng_gw = gw_el.text.strip()
        gw6_el = dev.engine.find("GATEWAYV6")
        if gw6_el is not None:
            gw6_val = gw6_el.text.strip()
            if gw6_val and gw6_val != "::":
                ipv6_default_gw = gw6_val
        dns_cli_el = dev.engine.find("DNS_CLIENT")
        if dns_cli_el is not None:
            srv_ip_el = dns_cli_el.find("SERVER_IP")
            if srv_ip_el is not None:
                val = srv_ip_el.text.strip()
                if val and val != "0.0.0.0":
                    dns_srv = val
            srv_v6_el = dns_cli_el.find("SERVER_IPV6")
            if srv_v6_el is not None:
                val6 = srv_v6_el.text.strip()
                if val6 and val6 != "::":
                    ipv6_dns_srv = val6
        vlans_el = dev.engine.find("VLANS")
        if vlans_el is not None:
            for v_el in vlans_el.find_all("VLAN"):
                vnum = (v_el.get("number") or "").strip()
                if vnum:
                    vname = (v_el.get("name") or "").strip()
                    vlans[vnum] = vname or f"VLAN{vnum.zfill(4)}"
        vtp_el = dev.engine.find("VTP")
        if vtp_el is not None:
            dom_el = vtp_el.find("DOMAIN_NAME")
            if dom_el is not None:
                dom_val = dom_el.text.strip()
                if dom_val:
                    vtp_domain = dom_val
        for el in dev.engine.iter_elements():
            if el.tag == "DHCP_SERVER":
                en = el.find("ENABLED")
                if en is not None and en.text.strip() == "1":
                    server_dhcp_enabled = True
                    break
    default_gw = eng_gw if has_eng_gw_tag else dev.gateway
    enable_secret = False
    enable_secret_val = ""
    ip_routing = dev.kind.lower() in ("router", "multilayerswitch")
    ipv6_routing = False
    svc_pwd_enc = False
    aaa_new_model = False
    ntp_auth = False
    ntp_cal = False
    ssh_ver = ""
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
    bgp_neighbors: dict[str, str] = {}
    bgp_networks: set[tuple[str, str]] = set()
    eigrp_networks: dict[str, set[tuple[str, str]]] = {}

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
        port_v6_addrs = _extract_port_ipv6_addrs(p.element) if is_end_device else []
        has_v6 = bool(port_v6_addrs)
        if guess_name and (has_ip or has_v6 or (is_end_device and cfg.dhcp_enabled)):
            st = ifaces.setdefault(guess_name, _IfaceState(name=guess_name))
            if has_ip:
                st.ip = cfg.ip_address
                st.mask = cfg.subnet_mask
            if port_v6_addrs:
                st.ipv6 = port_v6_addrs[0]
                st.ipv6_addresses = list(port_v6_addrs)
                st.ipv6_enabled = True
            if is_end_device and cfg.ipv6_enabled:
                st.ipv6_enabled = True
            if is_end_device and cfg.ipv6_link_local:
                st.ipv6_link_local = cfg.ipv6_link_local
            st.shutdown = not p.power
            st.dhcp_enabled = cfg.dhcp_enabled
            if host_nic is None:
                host_nic = st
        if not has_eng_gw_tag and cfg.gateway and cfg.gateway != "0.0.0.0" and not default_gw:
            default_gw = cfg.gateway
        if cfg.dns and cfg.dns != "0.0.0.0" and not dns_srv:
            dns_srv = cfg.dns
        if is_end_device:
            pgw6_el = p.element.find("IPV6_PORT_GATEWAY")
            if pgw6_el is not None and not ipv6_default_gw:
                val = pgw6_el.text.strip()
                if val and val != "::":
                    ipv6_default_gw = val
            pdns6_el = p.element.find("IPV6_PORT_DNS")
            if pdns6_el is not None and not ipv6_dns_srv:
                val = pdns6_el.text.strip()
                if val and val != "::":
                    ipv6_dns_srv = val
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
            line = unescape_xml_text(raw_line.decode("utf-8", "replace"))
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
                    nh = _parse_ipv4_route_nexthop(m.group(3), m.group(4))
                    static_routes.add((m.group(1), m.group(2), nh))
                    continue
                m = _IPV6_ROUTE_RE.match(s)
                if m:
                    nh6 = _parse_ipv6_route_nexthop(m.group(2), m.group(3))
                    ipv6_static_routes.add((m.group(1), nh6))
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
                    elif cur_router_proto == "eigrp":
                        eigrp_networks.setdefault(cur_router_id, set())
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
                    if m.group(3):
                        cur_iface.secondary_ips.append((m.group(1), m.group(2)))
                    else:
                        cur_iface.ip = m.group(1)
                        cur_iface.mask = m.group(2)
                    continue
                if low_s == "ipv6 enable":
                    cur_iface.ipv6_enabled = True
                    continue
                m = _IPV6_ADDR_RE.match(s)
                if m:
                    addr = m.group(1)
                    flag = (m.group(2) or "").lower()
                    cur_iface.ipv6_enabled = True
                    if flag == "link-local" or addr.upper().startswith("FE80:"):
                        cur_iface.ipv6_link_local = addr
                    else:
                        if not cur_iface.ipv6:
                            cur_iface.ipv6 = addr
                        if addr not in cur_iface.ipv6_addresses:
                            cur_iface.ipv6_addresses.append(addr)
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
                m = _SW_TRUNK_ALLOWED_RE.match(s)
                if m:
                    spec = m.group(2).strip()
                    if m.group(1) and cur_iface.trunk_allowed_vlans:
                        cur_iface.trunk_allowed_vlans = f"{cur_iface.trunk_allowed_vlans},{spec}"
                    else:
                        cur_iface.trunk_allowed_vlans = spec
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
                        ospf_pids.add(parts[2])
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
                if low_s == "default-information originate" or low_s.startswith(
                    "default-information originate "
                ):
                    ospf_default_info[cur_router_id] = True
                    continue
            elif cur_router_proto == "bgp":
                low_s = s.lower()
                m = _ROUTER_ID_RE.match(s)
                if m:
                    bgp_router_id = m.group(1)
                elif (mnbr := _BGP_NEIGHBOR_RE.match(s)) is not None:
                    bgp_neighbors[mnbr.group(1)] = mnbr.group(2)
                elif (mnet := _BGP_NETWORK_RE.match(s)) is not None:
                    bgp_networks.add((mnet.group(1), mnet.group(2) or ""))
                elif low_s == "bgp log-neighbor-changes":
                    bgp_log_nbr = True
                elif low_s == "no bgp log-neighbor-changes":
                    bgp_log_nbr = False
                elif low_s == "no synchronization":
                    bgp_no_sync = True
                elif low_s == "synchronization":
                    bgp_no_sync = False
            elif cur_router_proto == "eigrp":
                m = _EIGRP_NET_RE.match(s)
                if m:
                    eigrp_networks.setdefault(cur_router_id, set()).add(
                        (m.group(1), m.group(2) or "")
                    )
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
    # `no shutdown`: a declared interface is up unless shut down (or, for SVIs,
    # configured with an IPv4/IPv6 address and no `shutdown`).
    # Every interface on these kinds is config-declared (see the guessing above).
    if kind in ("router", "switch", "multilayerswitch", "asa"):
        for st in ifaces.values():
            if not st.has_shutdown_cmd and (
                not st.name.lower().startswith("vlan")
                or bool(st.ip)
                or bool(st.ipv6)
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
    if ipv6_default_gw:
        flat["Default Gateway IPv6"] = ipv6_default_gw
    if ipv6_dns_srv:
        flat["DNS Server IPv6"] = ipv6_dns_srv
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
        for nbr_ip, remote_as in bgp_neighbors.items():
            flat[f"BGP/Neighbors/{nbr_ip}"] = remote_as
        for bnet, bmask in bgp_networks:
            flat[f"BGP/Networks/{bnet}/{bmask}"] = f"{bnet} {bmask}".strip()
    for asn, enets in eigrp_networks.items():
        flat[f"EIGRP/{asn}/Autonomous System"] = asn
        for enet, ewild in enets:
            flat[f"EIGRP/{asn}/Networks/{enet}/{ewild}"] = f"{enet} {ewild}".strip()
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
        flat[f"{prefix}/IPv6 Enable"] = "1" if st.ipv6_enabled else "0"
        if st.ipv6:
            flat[f"{prefix}/Ipv6 Address"] = st.ipv6
        if st.ipv6_addresses:
            flat[f"{prefix}/Ipv6 Addresses"] = "\n".join(st.ipv6_addresses)
        if st.ipv6_link_local:
            flat[f"{prefix}/Link Local"] = st.ipv6_link_local
        if st.encap_dot1q:
            flat[f"{prefix}/Encapsulation Dot1Q"] = st.encap_dot1q
        if st.trunk_allowed_vlans:
            flat[f"{prefix}/Trunk Allowed VLANs"] = st.trunk_allowed_vlans
        if st.ospf_process:
            flat[f"{prefix}/OSPF Process"] = st.ospf_process
            flat[f"{prefix}/OSPF Area"] = st.ospf_area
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
        ipv6_default_gateway=ipv6_default_gw,
        ipv6_dns_server=ipv6_dns_srv,
        ipv6_static_routes=ipv6_static_routes,
        bgp_as=bgp_as,
        bgp_router_id=bgp_router_id,
        bgp_neighbors=bgp_neighbors,
        bgp_networks=bgp_networks,
        eigrp_networks=eigrp_networks,
        vtp_domain=vtp_domain,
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


