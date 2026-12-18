# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 aacanadaa
# This file is part of packet-tracer-pkt-format (GPL-3.0-or-later).
"""Regression tests for Cisco Packet Tracer 9.0.1 compatibility fixes."""
from __future__ import annotations

import base64
import gzip
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from pkt_core.audit import validate_lab
from pkt_core.grade import _extract_network_state, grade_lab
from pkt_core.models import Lab

REPO = Path(__file__).resolve().parent.parent
TOOLS = REPO / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import activity  # noqa: E402
import scoring  # noqa: E402


def _wrap_pkt(devices_xml: str) -> bytes:
    xml = (
        "<PACKETTRACER5>"
        "<VERSION>9.0.1.0858</VERSION>"
        f"<NETWORK><DEVICES>{devices_xml}</DEVICES><LINKS/></NETWORK>"
        "</PACKETTRACER5>"
    )
    return xml.encode("utf-8")


def _wrap_pka(init_net_xml: str, ans_net_xml: str, init_tree: str, comp_tree: str) -> bytes:
    return (
        "<PACKETTRACER5_ACTIVITY>"
        "<VERSION>9.0.1.0858</VERSION>"
        f"{init_net_xml}"
        f"{init_net_xml}"
        f"{ans_net_xml}"
        f"{comp_tree}"
        f"{init_tree}"
        '<LOCKINGTREE enabled="no"/>'
        "<OPTIONS/>"
        '<ACTIVITY ENABLED="no" PASS="" TIMERTYPE="0"/>'
        "</PACKETTRACER5_ACTIVITY>"
    ).encode("utf-8")


def test_scoring_from_shapes_formats_newlines_check_types_and_tail_scaffold() -> None:
    shapes = json.loads(gzip.decompress((TOOLS / "device_shapes.json").read_bytes()).decode("utf-8"))
    spec = [
        {
            "name": "R9",
            "model": "2911",
            "overrides": {
                "Host Name": "R9",
                "Power": "1",
                "Ports/GigabitEthernet0/0/IP Address": "192.168.9.1",
                "Ports/GigabitEthernet0/0/Subnet Mask": "255.255.255.0",
                "Ports/GigabitEthernet0/0/Port Up": "1",
            },
        },
        {
            "name": "SW9",
            "model": "2960-24TT",
            "overrides": {
                "Ports/FastEthernet0/1/Dynamic Mode": "3",
                "Ports/Vlan1/IP Address": "1.1.1.2",
            },
        },
        {
            "name": "PC9",
            "model": "PC-PT",
            "overrides": {
                "Ports/FastEthernet0/IP Address": "192.168.9.10",
                "Default Gateway": "192.168.9.1",
            },
        },
    ]

    init_xml, comp_xml = scoring.from_shapes(spec, shapes=shapes)
    assert "</NODE><NODE>" not in init_xml
    assert "</NODE><NODE>" not in comp_xml
    assert "<COMPONENTS />" not in comp_xml
    assert "<POINTS />" not in comp_xml

    comp_root = ET.fromstring(comp_xml).find("NODE")
    assert comp_root is not None
    assert comp_root.find("NAME").get("checkType") == "1"

    top_names = [ch.findtext("NAME") for ch in comp_root.findall("NODE")]
    dev_idx = max(top_names.index("R9"), top_names.index("SW9"), top_names.index("PC9"))
    for tail_name in ("Remote Network", "Remote Networks", "Encircling Tests"):
        if tail_name in top_names:
            assert top_names.index(tail_name) > dev_idx

    r9_node = next(ch for ch in comp_root.findall("NODE") if ch.findtext("NAME") == "R9")
    assert r9_node.find("NAME").get("checkType") == "1"
    # Device-level Power="1" override must NOT mark a port Power leaf as checked unless explicitly targeted.
    for node in r9_node.iter("NODE"):
        if (node.findtext("ID") or "") == "GigabitEthernet0/0":
            for child in node.findall("NODE"):
                if (child.findtext("ID") or "") == "Power":
                    assert child.find("NAME").get("checkType") == "0"


def test_scoring_from_template_formats_newlines_and_tail_scaffold() -> None:
    tmpl = (
        "<PACKETTRACER5_ACTIVITY>"
        "<INITIALSETUP><NODE><NAME checkType=\"0\">Network</NAME><ID>Network</ID>"
        "<NODE><NAME checkType=\"0\">R_SRC</NAME><ID>R_SRC</ID>"
        "<NODE><NAME checkType=\"0\" nodeValue=\"R_SRC\">Host Name</NAME><ID>Host Name</ID></NODE>"
        "</NODE></NODE></INITIALSETUP>"
        "<COMPARISONS><NODE><NAME checkType=\"0\">Network</NAME><ID>Network</ID>"
        "<NODE><NAME checkType=\"0\">Instruction</NAME><ID>Instruction</ID></NODE>"
        "<NODE><NAME checkType=\"0\">Remote Networks</NAME><ID>Remote Networks</ID></NODE>"
        "<NODE><NAME checkType=\"0\">Encircling Tests</NAME><ID>Encircling Tests</ID></NODE>"
        "<NODE><NAME checkType=\"0\">R_SRC</NAME><ID>R_SRC</ID>"
        "<NODE><NAME checkType=\"0\" nodeValue=\"R_SRC\">Host Name</NAME><ID>Host Name</ID></NODE>"
        "</NODE></NODE></COMPARISONS>"
        "</PACKETTRACER5_ACTIVITY>"
    )
    init_xml, comp_xml = scoring.from_template(
        tmpl,
        devices=["R_SRC"],
        rename={"R_SRC": "R_DST"},
        overrides={"R_DST": {"Host Name": "R_DST"}},
    )
    assert "</NODE><NODE>" not in init_xml
    assert "</NODE><NODE>" not in comp_xml
    net = ET.fromstring(comp_xml).find("NODE")
    assert net is not None
    top_names = [ch.findtext("NAME") for ch in net.findall("NODE")]
    assert top_names == ["Instruction", "R_DST", "Remote Networks", "Encircling Tests"]


def test_scoring_derive_values_stops_at_end_maps_modes_and_prefers_engine_gateway() -> None:
    net_xml = _wrap_pkt(
        "<DEVICE><ENGINE><NAME>SW1</NAME><TYPE model=\"2960-24TT\">switch</TYPE><POWER>true</POWER>"
        "<RUNNINGCONFIG>"
        "<LINE>hostname GOOD-SW</LINE>"
        "<LINE>interface GigabitEthernet0/0</LINE>"
        "<LINE> ip address 10.0.0.1 255.255.255.0</LINE>"
        "<LINE> no shutdown</LINE>"
        "<LINE>interface FastEthernet0/1</LINE>"
        "<LINE> switchport mode access</LINE>"
        "<LINE>interface FastEthernet0/2</LINE>"
        "<LINE> switchport mode trunk</LINE>"
        "<LINE>end</LINE>"
        "<LINE>hostname AFTER-END</LINE>"
        "<LINE>interface GigabitEthernet0/0</LINE>"
        "<LINE> ip address 10.99.99.99 255.255.255.0</LINE>"
        "</RUNNINGCONFIG></ENGINE></DEVICE>"
        "<DEVICE><ENGINE><NAME>SRV1</NAME><TYPE model=\"Server-PT\">server</TYPE><POWER>true</POWER>"
        "<GATEWAY>10.1.1.1</GATEWAY>"
        "<MODULE><PORT><IP>10.1.1.10</IP><SUBNET>255.255.255.0</SUBNET>"
        "<PORT_GATEWAY>10.9.9.9</PORT_GATEWAY></PORT></MODULE>"
        "</ENGINE></DEVICE>"
    )
    vals = scoring.derive_values(net_xml)
    sw = vals["SW1"]
    assert sw["Host Name"] == "GOOD-SW"
    assert sw["Ports/GigabitEthernet0/0/IP Address"] == "10.0.0.1"
    assert sw["Ports/FastEthernet0/1/Dynamic Mode"] == "3"
    assert sw["Ports/FastEthernet0/2/Dynamic Mode"] == "2"
    assert vals["SRV1"]["Default Gateway"] == "10.1.1.1"


def test_activity_set_load_init_tree() -> None:
    act = activity.Activity(TOOLS / "activity_skeleton.xml")
    act.set_load_init_tree(False)
    assert "<LOAD_INIT_TREE>false</LOAD_INIT_TREE>" in act.xml
    act.set_load_init_tree(True)
    assert "<LOAD_INIT_TREE>true</LOAD_INIT_TREE>" in act.xml


def test_audit_config_after_end() -> None:
    bad_lab = Lab.from_bytes(
        _wrap_pkt(
            "<DEVICE><ENGINE><NAME>SW1</NAME><TYPE model=\"3650-24PS\">multilayerswitch</TYPE>"
            "<POWER>true</POWER><RUNNINGCONFIG>"
            "<LINE>hostname SW1</LINE><LINE>end</LINE><LINE>router bgp 65010</LINE>"
            "</RUNNINGCONFIG></ENGINE></DEVICE>"
        )
    )
    report = validate_lab(bad_lab)
    assert any(f.severity == "fail" and f.code == "config-after-end" for f in report.findings)

    ok_lab = Lab.from_bytes(
        _wrap_pkt(
            "<DEVICE><ENGINE><NAME>SW1</NAME><TYPE model=\"3650-24PS\">multilayerswitch</TYPE>"
            "<POWER>true</POWER><RUNNINGCONFIG>"
            "<LINE>hostname SW1</LINE><LINE>end</LINE><LINE>!</LINE>"
            "</RUNNINGCONFIG></ENGINE></DEVICE>"
        )
    )
    report_ok = validate_lab(ok_lab)
    assert not any(f.code == "config-after-end" for f in report_ok.findings)


def test_audit_end_device_gateway_mismatch() -> None:
    for eng_gw in ("", "0.0.0.0", "10.0.0.2"):
        lab = Lab.from_bytes(
            _wrap_pkt(
                f"<DEVICE><ENGINE><NAME>SRV1</NAME><TYPE model=\"Server-PT\">server</TYPE>"
                f"<POWER>true</POWER><GATEWAY>{eng_gw}</GATEWAY>"
                "<MODULE><PORT><IP>10.0.0.10</IP><SUBNET>255.255.255.0</SUBNET>"
                "<PORT_GATEWAY>10.0.0.1</PORT_GATEWAY></PORT></MODULE>"
                "</ENGINE></DEVICE>"
            )
        )
        rep = validate_lab(lab)
        assert any(
            f.severity == "warn" and f.code == "end-device-gateway-mismatch"
            for f in rep.findings
        ), f"Expected warning for eng_gw={eng_gw!r}"

    matched_lab = Lab.from_bytes(
        _wrap_pkt(
            "<DEVICE><ENGINE><NAME>SRV1</NAME><TYPE model=\"Server-PT\">server</TYPE>"
            "<POWER>true</POWER><GATEWAY>10.0.0.1</GATEWAY>"
            "<MODULE><PORT><IP>10.0.0.10</IP><SUBNET>255.255.255.0</SUBNET>"
            "<PORT_GATEWAY>10.0.0.1</PORT_GATEWAY></PORT></MODULE>"
            "</ENGINE></DEVICE>"
        )
    )
    assert not any(f.code == "end-device-gateway-mismatch" for f in validate_lab(matched_lab).findings)


def test_audit_scoring_adjacent_nodes() -> None:
    net = "<PACKETTRACER5><NETWORK><DEVICES/><LINKS/></NETWORK></PACKETTRACER5>"
    bad_comp = (
        "<COMPARISONS><NODE><NAME>Network</NAME>"
        "<NODE><NAME>A</NAME></NODE><NODE><NAME>B</NAME></NODE>"
        "</NODE></COMPARISONS>"
    )
    good_init = "<INITIALSETUP><NODE><NAME>Network</NAME></NODE></INITIALSETUP>"
    bad_pka = Lab.from_bytes(_wrap_pka(net, net, good_init, bad_comp))
    assert any(
        f.severity == "fail" and f.code == "scoring-adjacent-nodes"
        for f in validate_lab(bad_pka).findings
    )

    good_comp = (
        "<COMPARISONS><NODE><NAME>Network</NAME>\n"
        "<NODE><NAME>A</NAME></NODE>\n<NODE><NAME>B</NAME></NODE>\n"
        "</NODE></COMPARISONS>"
    )
    good_pka = Lab.from_bytes(_wrap_pka(net, net, good_init, good_comp))
    assert not any(f.code == "scoring-adjacent-nodes" for f in validate_lab(good_pka).findings)


def test_grade_engine_gateway_strict_precedence() -> None:
    ans_net = _wrap_pkt(
        "<DEVICE><ENGINE><NAME>SRV1</NAME><TYPE model=\"Server-PT\">server</TYPE>"
        "<POWER>true</POWER><GATEWAY>10.10.10.1</GATEWAY>"
        "<MODULE><PORT><TYPE>eCopperFastEthernet</TYPE>"
        "<IP>10.10.10.10</IP><SUBNET>255.255.255.0</SUBNET>"
        "<PORT_GATEWAY>10.10.10.1</PORT_GATEWAY></PORT></MODULE>"
        "</ENGINE></DEVICE>"
    ).decode("utf-8")

    for bad_eng_gw in ("", "0.0.0.0"):
        stu_net = _wrap_pkt(
            f"<DEVICE><ENGINE><NAME>SRV1</NAME><TYPE model=\"Server-PT\">server</TYPE>"
            f"<POWER>true</POWER><GATEWAY>{bad_eng_gw}</GATEWAY>"
            "<MODULE><PORT><TYPE>eCopperFastEthernet</TYPE>"
            "<IP>10.10.10.10</IP><SUBNET>255.255.255.0</SUBNET>"
            "<PORT_GATEWAY>10.10.10.1</PORT_GATEWAY></PORT></MODULE>"
            "</ENGINE></DEVICE>"
        ).decode("utf-8")
        init_tree = "<INITIALSETUP><NODE><NAME>Network</NAME></NODE></INITIALSETUP>"
        comp_tree = "<COMPARISONS><NODE><NAME>Network</NAME></NODE></COMPARISONS>"
        stu_lab = Lab.from_bytes(_wrap_pka(stu_net, ans_net, init_tree, comp_tree))
        rep = grade_lab(stu_lab, against=stu_lab)
        gw_items = [it for it in rep.items if it.item == "Default Gateway"]
        assert gw_items and not gw_items[0].passed
        assert gw_items[0].actual == bad_eng_gw


def test_grade_stops_at_end_dynamic_mode_vlan_svi_and_ios_extractors() -> None:
    lab = Lab.from_bytes(
        _wrap_pkt(
            "<DEVICE><ENGINE><NAME>CORE1</NAME><TYPE model=\"3650-24PS\">multilayerswitch</TYPE>"
            "<POWER>true</POWER>"
            "<MODULE><PORT><TYPE>eCopperFastEthernet</TYPE></PORT></MODULE>"
            "<RUNNINGCONFIG>"
            "<LINE>hostname CORE1</LINE>"
            "<LINE>service password-encryption</LINE>"
            "<LINE>aaa new-model</LINE>"
            "<LINE>ntp authenticate</LINE>"
            "<LINE>ntp update-calendar</LINE>"
            "<LINE>ip ssh version 2</LINE>"
            "<LINE>vtp domain CORP</LINE>"
            "<LINE>spanning-tree mode rapid-pvst</LINE>"
            "<LINE>interface FastEthernet0/1</LINE>"
            "<LINE> switchport mode access</LINE>"
            "<LINE>interface FastEthernet0/2</LINE>"
            "<LINE> switchport mode trunk</LINE>"
            "<LINE>interface FastEthernet0/3</LINE>"
            "<LINE>interface Vlan1</LINE>"
            "<LINE> ip address 10.1.1.1 255.255.255.0</LINE>"
            "<LINE>interface Vlan10</LINE>"
            "<LINE> ip address 10.10.10.1 255.255.255.0</LINE>"
            "<LINE> no shutdown</LINE>"
            "<LINE>interface Vlan20</LINE>"
            "<LINE> ip address 10.20.20.1 255.255.255.0</LINE>"
            "<LINE>interface Vlan25</LINE>"
            "<LINE>interface Vlan30</LINE>"
            "<LINE> ip address 10.30.30.1 255.255.255.0</LINE>"
            "<LINE> shutdown</LINE>"
            "<LINE>router ospf 1</LINE>"
            "<LINE> router-id 1.1.1.1</LINE>"
            "<LINE> auto-cost reference-bandwidth 10000</LINE>"
            "<LINE>router bgp 65010</LINE>"
            "<LINE> bgp router-id 2.2.2.2</LINE>"
            "<LINE> bgp log-neighbor-changes</LINE>"
            "<LINE> no synchronization</LINE>"
            "<LINE>end</LINE>"
            "<LINE>hostname BOGUS-AFTER-END</LINE>"
            "<LINE>router bgp 65099</LINE>"
            "</RUNNINGCONFIG></ENGINE></DEVICE>"
        )
    )
    assert lab.network is not None
    st = _extract_network_state(lab.network)["CORE1"]
    f = st.flat_props
    assert f["Host Name"] == "CORE1"
    assert f["Service Password Encryption"] == "1"
    assert f["AAA/New-model"] == "1"
    assert f["NTP/NTP Authenticate"] == "1"
    assert f["NTP/Update Calendar"] == "1"
    assert f["SSH Server/SSH Server Version"] == "2"
    assert f["VTP/Domain Name"] == "CORP"
    assert f["STP/RSTP"] == "1"
    assert f["OSPF/1/Router ID"] == "1.1.1.1"
    assert f["OSPF/1/Auto Cost"] == "10000"
    assert f["BGP/Autonomous System"] == "65010"
    assert f["BGP/Router ID"] == "2.2.2.2"
    assert f["BGP/Log Neighbor Changes"] == "1"
    assert f["BGP/Synchronization"] == "0"
    assert f["Ports/FastEthernet0/1/Dynamic Mode"] == "3"
    assert f["Ports/FastEthernet0/1/Port Mode"] == "1"
    assert f["Ports/FastEthernet0/2/Dynamic Mode"] == "2"
    assert f["Ports/FastEthernet0/2/Port Mode"] == "0"
    assert f["Ports/FastEthernet0/3/Dynamic Mode"] == "1"
    assert f["Ports/FastEthernet0/3/Port Mode"] == "1"
    assert f["Ports/Vlan1/Port Up"] == "1"
    assert f["Ports/Vlan10/Port Up"] == "1"
    assert f["Ports/Vlan20/Port Up"] == "1"
    assert f["Ports/Vlan25/Port Up"] == "0"
    assert f["Ports/Vlan30/Port Up"] == "0"


def test_scoring_server_default_gateway_does_not_clobber_dhcp_pool() -> None:
    shapes = json.loads(gzip.decompress((TOOLS / "device_shapes.json").read_bytes()).decode("utf-8"))
    spec = [
        {
            "name": "SRV1",
            "model": "Server-PT",
            "overrides": {
                "Ports/FastEthernet0/IP Address": "10.10.30.10",
                "Ports/FastEthernet0/Subnet Mask": "255.255.255.0",
                "Default Gateway": "10.10.30.1",
            },
        }
    ]
    _, comp_xml = scoring.from_shapes(spec, shapes=shapes)
    root = ET.fromstring(comp_xml).find("NODE")
    assert root is not None
    checked_paths: list[str] = []

    def walk(n: ET.Element, p: str = "") -> None:
        cid = n.findtext("ID") or n.findtext("NAME") or ""
        np = f"{p}/{cid}" if p else cid
        ch = [c for c in n if c.tag == "NODE"]
        nm = n.find("NAME")
        if not ch and nm is not None and nm.get("checkType", "0") != "0":
            checked_paths.append(np)
        for c in ch:
            walk(c, np)

    walk(root)
    assert "Network/SRV1/Default Gateway" in checked_paths
    assert not any("DHCP Server List" in p for p in checked_paths)


def test_grade_switch_port_down_when_peer_port_shutdown() -> None:
    xml = (
        "<PACKETTRACER5><VERSION>9.0.1.0858</VERSION><NETWORK><DEVICES>"
        "<DEVICE><ENGINE><NAME>SW1</NAME><SAVE_REF_ID>save-ref-id:1</SAVE_REF_ID>"
        "<TYPE model=\"3650-24PS\">multilayerswitch</TYPE><POWER>true</POWER>"
        "<RUNNINGCONFIG><LINE>hostname SW1</LINE>"
        "<LINE>interface GigabitEthernet1/0/1</LINE><LINE>end</LINE></RUNNINGCONFIG></ENGINE></DEVICE>"
        "<DEVICE><ENGINE><NAME>R1</NAME><SAVE_REF_ID>save-ref-id:2</SAVE_REF_ID>"
        "<TYPE model=\"2911\">router</TYPE><POWER>true</POWER>"
        "<RUNNINGCONFIG><LINE>hostname R1</LINE>"
        "<LINE>interface GigabitEthernet0/0</LINE><LINE> shutdown</LINE><LINE>end</LINE></RUNNINGCONFIG></ENGINE></DEVICE>"
        "</DEVICES><LINKS><LINK><TYPE>eCopper</TYPE><CABLE>"
        "<FROM>save-ref-id:1</FROM><PORT>GigabitEthernet1/0/1</PORT>"
        "<TO>save-ref-id:2</TO><PORT>GigabitEthernet0/0</PORT>"
        "</CABLE></LINK></LINKS></NETWORK></PACKETTRACER5>"
    ).encode("utf-8")
    lab = Lab.from_bytes(xml)
    assert lab.network is not None
    states = _extract_network_state(lab.network)
    assert states["SW1"].flat_props["Ports/GigabitEthernet1/0/1/Port Up"] == "0"


def test_grade_explicit_comparisons_with_components_category() -> None:
    ans_net = _wrap_pkt(
        "<DEVICE><ENGINE><NAME>SW1</NAME><TYPE model=\"2960-24TT\">switch</TYPE>"
        "<POWER>true</POWER><RUNNINGCONFIG>"
        "<LINE>hostname SW1</LINE>"
        "<LINE>vtp domain CORP</LINE>"
        "<LINE>interface FastEthernet0/1</LINE>"
        "<LINE> switchport mode access</LINE>"
        "<LINE>end</LINE></RUNNINGCONFIG></ENGINE></DEVICE>"
    ).decode("utf-8")
    init_tree = "<INITIALSETUP><NODE><NAME>Network</NAME><ID>Network</ID></NODE></INITIALSETUP>"
    comp_tree = (
        "<COMPARISONS><NODE><NAME checkType=\"1\">Network</NAME><ID>Network</ID>"
        "<NODE><NAME checkType=\"1\">SW1</NAME><ID>SW1</ID>"
        "<NODE><NAME checkType=\"1\">VTP</NAME><ID>VTP</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"CORP\">Domain Name</NAME><ID>Domain Name</ID>"
        "<COMPONENTS>Switching</COMPONENTS><POINTS>3</POINTS></NODE>"
        "</NODE>"
        "<NODE><NAME checkType=\"1\">Ports</NAME><ID>Ports</ID>"
        "<NODE><NAME checkType=\"1\">FastEthernet0/1</NAME><ID>FastEthernet0/1</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"3\">Dynamic Mode</NAME><ID>Dynamic Mode</ID>"
        "<COMPONENTS>Switching</COMPONENTS><POINTS>2</POINTS></NODE>"
        "</NODE></NODE></NODE></NODE></COMPARISONS>"
    )
    stu_lab = Lab.from_bytes(_wrap_pka(ans_net, ans_net, init_tree, comp_tree))
    rep = grade_lab(stu_lab, against=stu_lab)
    assert rep.points_earned == 5
    assert rep.points_possible == 5
    assert all(it.category == "Switching" for it in rep.items)


def test_refreshed_iot_templates_and_sync() -> None:
    pkg_raw = (REPO / "src" / "pkt_core" / "data" / "device_templates.json").read_bytes()
    assert len(pkg_raw) > 0

    expected_times = {
        "Battery": "1690224453107",
        "CO Detector": "1490842172927",
        "Metal Sensor": "1690222433077",
        "Servo": "1689805864180",
        "Solar Panel": "1689907057935",
        "Sound Sensor": "1690222433077",
        "Street Lamp": "1750888775422",
        "Trip Wire": "1689883111562",
        "Water Level Monitor": "1689890871095",
        "Webcam": "1727285900528",
        "Wind Turbine": "1689917766346",
    }
    models = json.loads(pkg_raw.decode("utf-8"))["models"]
    for model, expected_tct in expected_times.items():
        xml = gzip.decompress(base64.b64decode(models[model])).decode("utf-8")
        m = re.search(r"<TEMPLATE_CREATION_TIME>(.*?)</TEMPLATE_CREATION_TIME>", xml)
        assert m is not None and m.group(1) == expected_tct
        ET.fromstring(xml)


def test_pkt_node_str_and_grade_report_passed_items() -> None:
    lab = Lab.from_bytes(
        _wrap_pkt(
            "<DEVICE><ENGINE><NAME>R1</NAME><TYPE model=\"2911\">Router</TYPE>"
            "<POWER>true</POWER><RUNNINGCONFIG><LINE>hostname R1</LINE><LINE>end</LINE>"
            "</RUNNINGCONFIG></ENGINE></DEVICE>"
        )
    )
    dev = lab.devices[0]
    assert str(dev) == repr(dev) and str(dev) == "Device(<DEVICE>)"
    assert str(lab) == repr(lab)

    rep = grade_lab(lab, against=lab)
    assert rep.passed_items == tuple(it for it in rep.items if it.passed)
    assert len(rep.passed_items) == rep.items_passed > 0


def test_grade_extended_ios_extractors_and_scoring_derive_values() -> None:
    rc_lines = [
        "!",
        "service timestamps log datetime msec",
        "service timestamps debug datetime msec",
        "service password-encryption",
        "security passwords min-length 8",
        "hostname R_VPN",
        "enable secret 5 $1$mERr$HASH",
        "ip dhcp excluded-address 1.1.1.1",
        "ip dhcp excluded-address 1.1.1.10 1.1.1.20",
        "ip dhcp pool LAN_POOL",
        " network 1.1.1.0 255.255.255.0",
        " default-router 1.1.1.1",
        " dns-server 1.1.1.3",
        " domain-name example.com",
        "aaa new-model",
        "username admin privilege 15 secret 5 $1$mERr$ADMIN",
        "crypto isakmp policy 10",
        " encr aes 256",
        " authentication pre-share",
        " group 5",
        "crypto isakmp key KEY address 10.0.0.2",
        "crypto ipsec transform-set SET esp-aes 256 esp-sha-hmac",
        "crypto map MAP 10 ipsec-isakmp",
        " set peer 10.0.0.2",
        " set transform-set SET",
        " match address 110",
        "ip domain-name example.com",
        "interface GigabitEthernet0/0",
        " ip address 10.0.0.1 255.255.255.252",
        " crypto map MAP",
        " no shutdown",
        "interface GigabitEthernet0/1",
        " ip address 1.1.1.1 255.255.255.0",
        " ip nat inside",
        " ip helper-address 10.0.0.2",
        " no shutdown",
        "interface GigabitEthernet0/2",
        " ip address 20.0.0.1 255.255.255.252",
        " ip nat outside",
        " no shutdown",
        "router ospf 1",
        " router-id 1.1.1.1",
        " passive-interface default",
        " no passive-interface GigabitEthernet0/0",
        " default-information originate",
        " network 10.0.0.0 0.0.0.3 area 0",
        " network 1.1.1.0 0.0.0.255 area 0",
        "ip nat inside source list 1 interface GigabitEthernet0/2 overload",
        "access-list 1 permit 1.1.1.0 0.0.0.255",
        "access-list 110 permit ip 1.1.1.0 0.0.0.255 3.3.3.0 0.0.0.255",
        "ip access-list extended WEB_ACL",
        " permit tcp any any eq www",
        "logging trap debugging",
        "logging 9.9.9.9",
        "logging host 1.1.1.3",
        "parser view guest",
        " secret 5 $1$mERr$HASH",
        " commands exec include all ping",
        "ntp server 9.9.9.8",
        "ntp server 1.1.1.3",
        "end",
    ]
    rc_xml = "".join(f"<LINE>{ln}</LINE>" for ln in rc_lines)
    dev_xml = (
        "<DEVICE><ENGINE><NAME>R_VPN</NAME><TYPE model=\"2911\">Router</TYPE>"
        f"<POWER>true</POWER><RUNNINGCONFIG>{rc_xml}</RUNNINGCONFIG></ENGINE></DEVICE>"
    )
    net_xml = _wrap_pkt(dev_xml).decode("utf-8")

    # Verify scoring.derive_values() parity
    derived = scoring.derive_values(net_xml)["R_VPN"]
    assert derived["Enable Secret"] == "$1$mERr$HASH"
    assert derived["Trap Debug"] == "7"
    assert derived["Logging/Service timestamp log"] == "1"
    assert derived["Logging/Service timestamp debug"] == "1"
    assert derived["Security Password Min-Length"] == "8"
    assert derived["IP Domain Name"] == "example.com"
    assert derived["SysLog/Server Addresses/Address"] == "9.9.9.9"
    assert derived["User Names/admin"] == "admin $1$mERr$ADMIN"
    assert derived["ACL/1"] == "permit 1.1.1.0 0.0.0.255"
    assert derived["ACL/WEB_ACL"] == "permit tcp any any eq www"
    assert derived["Ports/GigabitEthernet0/1/NAT"] == "1"
    assert derived["Ports/GigabitEthernet0/2/NAT"] == "2"
    assert derived["Ports/GigabitEthernet0/1/Helper Address/10.0.0.2"] == "10.0.0.2"
    assert derived["DHCP Server/Pools/LAN_POOL/DNS Server"] == "1.1.1.3"
    assert derived["DHCP Server/Excluded Addresses/1.1.1.1"] == "1.1.1.1"
    assert derived["OSPF/1/Passive Interface/GigabitEthernet0/0"] == "0"
    assert derived["IKE/Crypto ISAKMP Policy/10/Hash algorithm"] == "SHA"
    assert derived["IKE/Crypto Transform Sets/SET/ESP Encryption Transform"] == "3"
    assert derived["Parser View/Views/guest/Commands/commands exec include all ping"] == " commands exec include all ping"

    # Build an explicit <COMPARISONS> tree testing order-insensitive and nested lookups
    comp_tree = (
        "<COMPARISONS><NODE><NAME checkType=\"1\">Network</NAME><ID>Network</ID>"
        "<NODE><NAME checkType=\"1\">R_VPN</NAME><ID>R_VPN</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"$1$mERr$HASH\">Enable Secret</NAME><ID>Enable Secret</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"7\">Trap Debug</NAME><ID>Trap Debug</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"1\">Logging</NAME><ID>Logging</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1\">Service timestamp log</NAME><ID>Service timestamp log</ID><POINTS>1</POINTS></NODE>"
        "</NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"8\">Security Password Min-Length</NAME><ID>Security Password Min-Length</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"example.com\">IP Domain Name</NAME><ID>IP Domain Name</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"1\">SysLog</NAME><ID>SysLog</ID><NODE><NAME checkType=\"1\">Server Addresses</NAME><ID>Server Addresses</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1.1.1.3\">Address</NAME><ID>Address</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">NTP</NAME><ID>NTP</ID><NODE><NAME checkType=\"1\">NTP Server Information</NAME><ID>NTP Server Information</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1.1.1.3\">Address0</NAME><ID>Address0</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">User Names</NAME><ID>User Names</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"admin $1$mERr$ADMIN\">admin</NAME><ID>admin</ID><POINTS>1</POINTS></NODE>"
        "</NODE>"
        "<NODE><NAME checkType=\"1\">ACL</NAME><ID>ACL</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"permit 1.1.1.0 0.0.0.255\">1</NAME><ID>1</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"permit tcp any any eq www\">WEB_ACL</NAME><ID>WEB_ACL</ID><POINTS>1</POINTS></NODE>"
        "</NODE>"
        "<NODE><NAME checkType=\"1\">NAT</NAME><ID>NAT</ID><NODE><NAME checkType=\"1\">Inside Source List</NAME><ID>Inside Source List</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"GigabitEthernet0/2\">1</NAME><ID>1</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">Ports</NAME><ID>Ports</ID>"
        "<NODE><NAME checkType=\"1\">GigabitEthernet0/1</NAME><ID>GigabitEthernet0/1</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1\">NAT</NAME><ID>NAT</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"1\">Helper Address</NAME><ID>Helper Address</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"10.0.0.2\">10.0.0.2</NAME><ID>10.0.0.2</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">GigabitEthernet0/2</NAME><ID>GigabitEthernet0/2</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"2\">NAT</NAME><ID>NAT</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">DHCP Server</NAME><ID>DHCP Server</ID>"
        "<NODE><NAME checkType=\"1\">Pools</NAME><ID>Pools</ID><NODE><NAME checkType=\"1\">LAN_POOL</NAME><ID>LAN_POOL</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1.1.1.3\">DNS server IP</NAME><ID>DNS Server</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"example.com\">Domain Name</NAME><ID>Domain Name</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">Excluded Addresses</NAME><ID>Excluded Addresses</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1.1.1.1\">1.1.1.1</NAME><ID>1.1.1.1</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1.1.1.15\">1.1.1.15</NAME><ID>1.1.1.15</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">OSPF</NAME><ID>OSPF</ID><NODE><NAME checkType=\"1\">1</NAME><ID>1</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1\">Default Information</NAME><ID>Default Information</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"1\">Passive Interface</NAME><ID>Passive Interface</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1\">Default</NAME><ID>Default</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"0\">GigabitEthernet0/0</NAME><ID>GigabitEthernet0/0</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1\">GigabitEthernet0/1</NAME><ID>GigabitEthernet0/1</ID><POINTS>1</POINTS></NODE>"
        "</NODE>"
        "<NODE><NAME checkType=\"1\">Networks</NAME><ID>Networks</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"1.1.1.0 0.0.0.255 0\">Route0</NAME><ID>Route0</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"10.0.0.0 0.0.0.3 0\">Route1</NAME><ID>Route1</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE></NODE>"
        "<NODE><NAME checkType=\"1\">IKE</NAME><ID>IKE</ID>"
        "<NODE><NAME checkType=\"1\">Crypto ISAKMP Policy</NAME><ID>Crypto ISAKMP Policy</ID><NODE><NAME checkType=\"1\">10</NAME><ID>10</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"SHA\">Hash algorithm</NAME><ID>Hash algorithm</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"PreShare Key\">Authentication type</NAME><ID>Authentication type</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"aes 256\">Encryption</NAME><ID>Encryption</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"5\">Group</NAME><ID>Group</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">Crypto ISAKMP Key Address Pairs</NAME><ID>Crypto ISAKMP Key Address Pairs</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"10.0.0.2\">KEY</NAME><ID>1</ID><POINTS>1</POINTS></NODE>"
        "</NODE>"
        "<NODE><NAME checkType=\"1\">Crypto Transform Sets</NAME><ID>Crypto Transform Sets</ID><NODE><NAME checkType=\"1\">SET</NAME><ID>SET</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"2\">ESP Authentication Transform</NAME><ID>ESP Authentication Transform</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"3\">ESP Encryption Transform</NAME><ID>ESP Encryption Transform</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">Crypto Map Sets</NAME><ID>Crypto Map Sets</ID><NODE><NAME checkType=\"1\">Set</NAME><ID>Set</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"MAP\">Name</NAME><ID>Name</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"1\">Sequence List</NAME><ID>Sequence List</ID><NODE><NAME checkType=\"1\">Sequence</NAME><ID>Sequence</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"10\">Number</NAME><ID>Number</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"1\">Peers</NAME><ID>Peers</ID><NODE><NAME checkType=\"1\">1</NAME><ID>1</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"10.0.0.2\">Address</NAME><ID>Address</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">Transform Set</NAME><ID>Transform Set</ID><NODE><NAME checkType=\"1\">SET</NAME><ID>SET</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"3\">ESP Encryption Transform</NAME><ID>ESP Encryption Transform</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"110\">Match address</NAME><ID>Match address</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE>"
        "<NODE><NAME checkType=\"1\">Ports</NAME><ID>Ports</ID><NODE><NAME checkType=\"2\" nodeValue=\"GigabitEthernet0/0\">Port</NAME><ID>Port</ID><POINTS>1</POINTS></NODE></NODE>"
        "</NODE></NODE></NODE>"
        "<NODE><NAME checkType=\"1\">Parser View</NAME><ID>Parser View</ID><NODE><NAME checkType=\"1\">Views</NAME><ID>Views</ID><NODE><NAME checkType=\"1\">guest</NAME><ID>guest</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"guest\">View name</NAME><ID>View name</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"2\" nodeValue=\"$1$mERr$HASH\">Secret</NAME><ID>Secret</ID><POINTS>1</POINTS></NODE>"
        "<NODE><NAME checkType=\"1\">Commands</NAME><ID>Commands</ID>"
        "<NODE><NAME checkType=\"2\" nodeValue=\" commands exec include all ping\">Command</NAME><ID>commands exec include all ping</ID><POINTS>1</POINTS></NODE>"
        "</NODE></NODE></NODE></NODE>"
        "</NODE></NODE></COMPARISONS>"
    )
    init_tree = "<INITIALSETUP><NODE><NAME>Network</NAME><ID>Network</ID></NODE></INITIALSETUP>"
    lab = Lab.from_bytes(_wrap_pka(net_xml, net_xml, init_tree, comp_tree))
    rep = grade_lab(lab)
    assert rep.passed, rep.summary()
    assert rep.points_earned == rep.points_possible == 40
    assert any(it.category == "Nat" for it in rep.items)

    # Wrong ISAKMP key name must NOT pass even when peer IP matches
    wrong_key_xml = net_xml.replace("crypto isakmp key KEY address 10.0.0.2", "crypto isakmp key BADKEY address 10.0.0.2")
    rep_bad = grade_lab(Lab.from_bytes(_wrap_pka(wrong_key_xml, net_xml, init_tree, comp_tree)))
    assert any(it.item == "KEY" and not it.passed for it in rep_bad.failed_items)


def test_grade_dhcp_client_resolution_positive_and_negative() -> None:
    def _pc(name: str, sid: str, *, dhcp: bool, powered: bool = True, gw: str = "") -> str:
        return (
            f"<DEVICE><ENGINE><NAME>{name}</NAME><TYPE model=\"PC-PT\">Pc</TYPE>"
            f"<POWER>{'true' if powered else 'false'}</POWER><SAVE_REF_ID>{sid}</SAVE_REF_ID>"
            f"<GATEWAY>{gw}</GATEWAY>"
            "<MODULE><PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER>"
            f"<PORT_DHCP_ENABLE>{'true' if dhcp else 'false'}</PORT_DHCP_ENABLE></PORT></MODULE>"
            "</ENGINE></DEVICE>"
        )

    def _sw(name: str, sid: str) -> str:
        return (
            f"<DEVICE><ENGINE><NAME>{name}</NAME><TYPE model=\"2960-24TT\">Switch</TYPE>"
            f"<POWER>true</POWER><SAVE_REF_ID>{sid}</SAVE_REF_ID>"
            "<RUNNINGCONFIG><LINE>hostname " + name + "</LINE>"
            "<LINE>interface FastEthernet0/1</LINE>"
            "<LINE>interface FastEthernet0/2</LINE>"
            "<LINE>end</LINE></RUNNINGCONFIG>"
            "</ENGINE></DEVICE>"
        )

    def _link(a: str, ap: str, b: str, bp: str) -> str:
        return (
            f"<LINK><TYPE>eCopper</TYPE><CABLE><FROM>{a}</FROM><PORT>{ap}</PORT>"
            f"<TO>{b}</TO><PORT>{bp}</PORT></CABLE></LINK>"
        )

    xml = (
        "<PACKETTRACER5><VERSION>9.0.1.0858</VERSION><NETWORK><DEVICES>"
        # R_DHCP: serves LAN1 (1.1.1.0/24) locally and LAN2 (2.2.2.0/24) via relay
        "<DEVICE><ENGINE><NAME>R_DHCP</NAME><TYPE model=\"2911\">Router</TYPE>"
        "<POWER>true</POWER><SAVE_REF_ID>sid:r1</SAVE_REF_ID>"
        "<RUNNINGCONFIG>"
        "<LINE>hostname R_DHCP</LINE>"
        "<LINE>ip dhcp pool LAN1</LINE>"
        "<LINE> network 1.1.1.0 255.255.255.0</LINE>"
        "<LINE> default-router 1.1.1.1</LINE>"
        "<LINE> dns-server 1.1.1.3</LINE>"
        "<LINE>ip dhcp pool LAN2</LINE>"
        "<LINE> network 2.2.2.0 255.255.255.0</LINE>"
        "<LINE> default-router 2.2.2.1</LINE>"
        "<LINE> dns-server 1.1.1.3</LINE>"
        "<LINE>interface GigabitEthernet0/0</LINE>"
        "<LINE> ip address 10.0.0.1 255.255.255.252</LINE>"
        "<LINE>interface GigabitEthernet0/1</LINE>"
        "<LINE> ip address 1.1.1.1 255.255.255.0</LINE>"
        "<LINE>end</LINE></RUNNINGCONFIG></ENGINE></DEVICE>"
        # R_RELAY: relays LAN2 to 10.0.0.1; Gi0/2 is shut down for negative test
        "<DEVICE><ENGINE><NAME>R_RELAY</NAME><TYPE model=\"2911\">Router</TYPE>"
        "<POWER>true</POWER><SAVE_REF_ID>sid:r2</SAVE_REF_ID>"
        "<RUNNINGCONFIG>"
        "<LINE>hostname R_RELAY</LINE>"
        "<LINE>interface GigabitEthernet0/0</LINE>"
        "<LINE> ip address 10.0.0.2 255.255.255.252</LINE>"
        "<LINE>interface GigabitEthernet0/1</LINE>"
        "<LINE> ip address 2.2.2.1 255.255.255.0</LINE>"
        "<LINE> ip helper-address 10.0.0.1</LINE>"
        "<LINE>interface GigabitEthernet0/2</LINE>"
        "<LINE> ip address 3.3.3.1 255.255.255.0</LINE>"
        "<LINE> ip helper-address 10.0.0.1</LINE>"
        "<LINE> shutdown</LINE>"
        "<LINE>end</LINE></RUNNINGCONFIG></ENGINE></DEVICE>"
        # R_NOHELPER: missing ip helper-address on 4.4.4.1
        "<DEVICE><ENGINE><NAME>R_NOHELPER</NAME><TYPE model=\"2911\">Router</TYPE>"
        "<POWER>true</POWER><SAVE_REF_ID>sid:r3</SAVE_REF_ID>"
        "<RUNNINGCONFIG>"
        "<LINE>hostname R_NOHELPER</LINE>"
        "<LINE>interface GigabitEthernet0/1</LINE>"
        "<LINE> ip address 4.4.4.1 255.255.255.0</LINE>"
        "<LINE>end</LINE></RUNNINGCONFIG></ENGINE></DEVICE>"
        + _sw("SW1", "sid:sw1")
        + _pc("PC_LOCAL", "sid:pc1", dhcp=True)
        + _pc("PC_RELAY", "sid:pc2", dhcp=True)
        + _pc("PC_STATIC", "sid:pc3", dhcp=False, gw="")
        + _pc("PC_SHUT", "sid:pc4", dhcp=True)
        + _pc("PC_NOHELPER", "sid:pc5", dhcp=True)
        + "</DEVICES><LINKS>"
        + _link("sid:r1", "GigabitEthernet0/1", "sid:sw1", "FastEthernet0/1")
        + _link("sid:sw1", "FastEthernet0/2", "sid:pc1", "FastEthernet0")
        + _link("sid:r1", "GigabitEthernet0/0", "sid:r2", "GigabitEthernet0/0")
        + _link("sid:r2", "GigabitEthernet0/1", "sid:pc2", "FastEthernet0")
        + _link("sid:sw1", "FastEthernet0/3", "sid:pc3", "FastEthernet0")
        + _link("sid:r2", "GigabitEthernet0/2", "sid:pc4", "FastEthernet0")
        + _link("sid:r3", "GigabitEthernet0/1", "sid:pc5", "FastEthernet0")
        + "</LINKS></NETWORK></PACKETTRACER5>"
    ).encode("utf-8")

    states = _extract_network_state(Lab.from_bytes(xml).network)
    assert states["PC_LOCAL"].flat_props["Default Gateway"] == "1.1.1.1"
    assert states["PC_LOCAL"].flat_props["DNS Server"] == "1.1.1.3"
    assert states["PC_RELAY"].flat_props["Default Gateway"] == "2.2.2.1"
    assert states["PC_RELAY"].flat_props["DNS Server"] == "1.1.1.3"
    assert states["PC_STATIC"].flat_props["Default Gateway"] == ""
    assert states["PC_SHUT"].flat_props["Default Gateway"] == ""
    assert states["PC_NOHELPER"].flat_props["Default Gateway"] == ""


def test_control_chars_pka_scoping_and_activity_working_network(tmp_path: Path) -> None:
    import audit_links
    import check_layout
    import check_readability
    import lab_api
    import repack_layout
    from pkt_core import decode

    blab = lab_api.Lab(str(REPO / "src" / "pkt_core" / "data" / "network_seed.xml"))
    blab.prune_seed_devices()
    r1 = blab.add_device(
        "2911",
        "R1",
        200,
        200,
        ios_config=[
            "hostname R1",
            "interface GigabitEthernet0/0",
            " ip address 10.0.0.1 255.255.255.252",
            " no shutdown",
            "end",
            "interface GigabitEthernet0/1",
            " shutdown",
        ],
    )
    sw1 = blab.add_device(
        "2960-24TT",
        "SW1",
        400,
        200,
        ios_config=[
            "hostname SW1",
            "interface GigabitEthernet0/1",
            " switchport mode trunk",
            "end",
        ],
    )
    blab.link(r1, "GigabitEthernet0/0", sw1, "GigabitEthernet0/1")
    net_xml = ET.tostring(blab.base, encoding="unicode")

    # Build a 3-network .pka containing raw XML 1.0 control chars (0x01, 0x11, 0x02) in ACTIVITY/@VALUE
    act = activity.Activity(TOOLS / "activity_skeleton.xml")
    act.set_networks(initial_xml=net_xml, answer_xml=net_xml)
    raw_value = "val\x01\x11\x02end"
    act.xml = act.xml.replace("<ACTIVITY ", f'<ACTIVITY VALUE="{raw_value}" ', 1)
    pka_path = tmp_path / "ctrl.pka"
    act.save(pka_path)

    # 1. parse_devices + Lab(seed=...) tolerate control chars
    assert len(lab_api.parse_devices(decode(pka_path).xml)) == 2
    seed_lab = lab_api.Lab(net_xml.replace("hostname R1", "hostname R1\x03").encode("utf-8"))
    assert len(seed_lab.device_names()) == 2

    # 2. audit_links scopes to working [0] (1 link, not 3), ignores lines after `end`, tolerates control chars
    findings, n_links = audit_links.audit_file(pka_path)
    assert n_links == 1
    assert findings == []

    # 3. check_layout, repack_layout, and check_readability tolerate control chars and preserve raw bytes
    assert len(check_layout.load_devices(pka_path)) == 2
    repacked = tmp_path / "ctrl_repacked.pka"
    rep = repack_layout.repack_file(pka_path, repacked)
    assert rep["positions_only"] is True
    assert b"val\x01\x11\x02end" in decode(repacked).xml

    read_root = ET.fromstring(lab_api.strip_xml10_invalid(decode(pka_path).xml))
    read_rep = check_readability.analyse(read_root)
    assert read_rep["devices"] == 2
    assert read_rep["cables"] == 1

    # 4. Activity.set_working_network updates only block [0] while preserving blocks [1], [2], and raw VALUE
    updated_net = net_xml.replace("hostname R1", "hostname R1-SOLVED")
    act2 = activity.Activity(pka_path)
    act2.set_working_network(updated_net)
    out_pka = tmp_path / "solved.pka"
    act2.save(out_pka)
    dec_out = decode(out_pka)
    assert b"val\x01\x11\x02end" in dec_out.xml
    pkts = Lab.from_bytes(dec_out.xml).embedded_networks
    assert pkts[0].device_named("R1").running_config[0] == b"hostname R1-SOLVED"
    assert pkts[1].device_named("R1").running_config[0] == b"hostname R1"
    assert pkts[2].device_named("R1").running_config[0] == b"hostname R1"

    # 5. scoring.from_template tolerates control chars in template XML
    comp_node = (
        "<INITIALSETUP><NODE><NAME>Network</NAME><ID>Network</ID></NODE></INITIALSETUP>"
        "<COMPARISONS><NODE><NAME>Network\x01</NAME><ID>Network</ID></NODE></COMPARISONS>"
    )
    init_s, comp_s = scoring.from_template(comp_node)
    assert "<INITIALSETUP>" in init_s and "<COMPARISONS>" in comp_s

