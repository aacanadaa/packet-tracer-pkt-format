# SPDX-License-Identifier: GPL-3.0-or-later
# This file is part of packet-tracer-pkt-format (GPL-3.0-or-later).
"""Router port state lives in <PORT>, and a router-to-server cable must be a crossover.

Both were found by opening generated labs in Packet Tracer 9.0.1 on Windows:
router ports came up administratively down with no address despite
``no shutdown`` in RUNNINGCONFIG, and a router-to-server straight-through
cable stayed red.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from pkt_core import Lab, decode
from pkt_core.builder.lab import _config_port_states, _ports_by_path

CFG = ["!", "interface FastEthernet0/0", " ip address 192.168.1.1 255.255.255.0", " no shutdown", "!",
       "interface Serial2/0", " ip address 10.0.0.1 255.255.255.252", " shutdown", "!", "end"]


def _lab(cable: str = "crossover") -> Lab:
    lab = Lab()
    lab.prune_seed_devices()
    r = lab.add_device("Router-PT", "R", 200, 200, ios_config=CFG)
    s = lab.add_device("Server-PT", "S", 500, 200, pc_ip=("192.168.1.10", "255.255.255.0", "192.168.1.1"))
    lab.link(r, "FastEthernet0/0", s, "FastEthernet0", kind=cable)
    return lab


def _root(path: Path) -> ET.Element:
    return ET.fromstring(decode(str(path)).xml)


def _engine(root: ET.Element, name: str) -> ET.Element:
    dev = next(d for d in root.iter("DEVICE") if d.findtext("ENGINE/NAME") == name)
    eng = dev.find("ENGINE")
    assert eng is not None
    return eng


def test_save_syncs_router_ports(tmp_path: Path) -> None:
    p = tmp_path / "lab.pkt"
    _lab().save(p)
    ports = _ports_by_path(_engine(_root(p), "R"))
    fa, fa1, se = ports[(0, 0)], ports[(1, 0)], ports[(2, 0)]
    assert (fa.findtext("POWER"), fa.findtext("IP"), fa.findtext("SUBNET")) == (
        "true", "192.168.1.1", "255.255.255.0")
    assert (se.findtext("POWER"), se.findtext("IP")) == ("false", "10.0.0.1")   # `shutdown` honoured
    assert fa1.findtext("POWER") == "false"                                      # unconfigured = shut


def test_sync_can_be_turned_off(tmp_path: Path) -> None:
    p = tmp_path / "lab.pkt"
    _lab().save(p, sync_ports=False)
    fa = _ports_by_path(_engine(_root(p), "R"))[(0, 0)]
    assert fa.findtext("IP") in (None, "")


def test_loaded_routers_are_not_touched(tmp_path: Path) -> None:
    first = tmp_path / "first.pkt"
    lab = _lab()
    lab.save(first, sync_ports=False)          # ports left as the template had them
    again = tmp_path / "again.pkt"
    Lab(seed=str(first)).save(again)           # loaded devices are seed devices now
    before = _ports_by_path(_engine(_root(first), "R"))
    after = _ports_by_path(_engine(_root(again), "R"))
    assert {k: (v.findtext("POWER"), v.findtext("IP")) for k, v in before.items()} == \
           {k: (v.findtext("POWER"), v.findtext("IP")) for k, v in after.items()}


def test_crossover_cable(tmp_path: Path) -> None:
    p = tmp_path / "lab.pkt"
    _lab("crossover").save(p)
    cable = next(_root(p).iter("LINK")).find("CABLE")
    assert cable is not None and cable.findtext("TYPE") == "eCrossOver"
    p2 = tmp_path / "straight.pkt"
    _lab("copper").save(p2)
    cable2 = next(_root(p2).iter("LINK")).find("CABLE")
    assert cable2 is not None and cable2.findtext("TYPE") == "eStraightThrough"


def test_bad_kind_rejected() -> None:
    lab = Lab()
    with pytest.raises(ValueError, match="crossover"):
        lab.link("a", "x", "b", "y", kind="fibre")


def test_config_parser_edge_cases() -> None:
    st = _config_port_states(iter([
        "interface GigabitEthernet0/0", " ip address 10.1.1.1 255.255.255.0",
        " ip address 10.2.2.1 255.255.255.0 secondary", " no shutdown",
        "interface GigabitEthernet0/0.10", " ip address 10.10.0.1 255.255.255.0",
        "interface GigabitEthernet0/1", " ip address dhcp",
        "router ospf 1", " network 10.0.0.0 0.255.255.255 area 0",
    ]))
    assert st == {
        "GigabitEthernet0/0": {"ip": "10.1.1.1", "mask": "255.255.255.0", "up": True},
        "GigabitEthernet0/1": {"ip": "", "mask": "", "up": False},
    }


def test_wrong_port_name_warns() -> None:
    lab = Lab()
    lab.prune_seed_devices()
    lab.add_device("Router-PT", "R", 200, 200,
                   ios_config=["interface GigabitEthernet9/0", " no shutdown", "end"])
    with pytest.warns(UserWarning, match="GigabitEthernet9/0"):
        lab.sync_router_ports()
