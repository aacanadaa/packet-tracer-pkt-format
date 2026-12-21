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


def test_unconfigured_donor_routers_and_serial_links_preserved(tmp_path: Path) -> None:
    import warnings

    lab = Lab()
    lab.prune_seed_devices()
    lab.add_device("2811", "R2811", 100, 100)
    lab.add_device("CGR1240", "CGR", 250, 100)
    r1 = lab.add_device("2911", "R1", 400, 100, install="HWIC-2T")
    r2 = lab.add_device("2911", "R2", 550, 100, install="HWIC-2T")
    lab.link(r1, "Serial0/0/0", r2, "Serial0/0/0", kind="serial", dce=r1)

    p = tmp_path / "donors.pkt"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        lab.save(p)
    assert not caught

    root = _root(p)
    r2811_fa0 = _ports_by_path(_engine(root, "R2811"))[(0, 0)]
    assert (r2811_fa0.findtext("POWER"), r2811_fa0.findtext("IP")) == ("true", "5.1.1.1")
    r1_se0 = _ports_by_path(_engine(root, "R1"))[(0, 0, 0)]
    assert r1_se0.findtext("POWER") == "true"


def test_stale_donor_ips_cleared_on_synced_router(tmp_path: Path) -> None:
    lab = Lab()
    lab.prune_seed_devices()
    lab.add_device(
        "ISR4331",
        "ISR",
        200,
        200,
        ios_config=[
            "interface GigabitEthernet0/0/1",
            " ip address 10.2.2.1 255.255.255.0",
            " no shutdown",
            "end",
        ],
    )
    p = tmp_path / "isr.pkt"
    lab.save(p)
    ports = _ports_by_path(_engine(_root(p), "ISR"))
    gi0, gi1 = ports[(0, 0, 0)], ports[(0, 0, 1)]
    assert (gi0.findtext("POWER"), gi0.findtext("IP") or "", gi0.findtext("SUBNET") or "") == (
        "false", "", ""
    )
    assert (gi1.findtext("POWER"), gi1.findtext("IP"), gi1.findtext("SUBNET")) == (
        "true", "10.2.2.1", "255.255.255.0"
    )


def test_set_config_enables_auto_sync_and_explicit_dev_id_sync(tmp_path: Path) -> None:
    from pkt_core.builder import PortState
    from pkt_core.codec.container import decode_bytes

    assert PortState is not None

    lab = Lab()
    lab.prune_seed_devices()
    lab.add_device("2911", "R1", 200, 200)
    lab.set_config("R1", ["interface Gi0/0", " ip address 172.16.0.1 255.255.255.0", " no shut", "end"])
    blob = lab.to_bytes("pkt")
    ports = _ports_by_path(_engine(ET.fromstring(decode_bytes(blob).xml), "R1"))
    assert (ports[(0, 0)].findtext("POWER"), ports[(0, 0)].findtext("IP")) == ("true", "172.16.0.1")

    # Opting out via sync_ports=False leaves ports untouched
    lab2 = Lab()
    lab2.prune_seed_devices()
    lab2.add_device("2911", "R", 200, 200, ios_config=CFG.copy())
    raw_unsynced = lab2.to_bytes("pkt", sync_ports=False)
    reloaded = Lab(seed=decode_bytes(raw_unsynced).xml)
    reloaded.set_config("R", ["interface Fa0/0", " ip address 10.9.9.1 255.255.255.0", " no shutdown", "end"])
    # Still a seed device, so auto-sync skips it until explicitly passed dev_id
    reloaded.save(tmp_path / "seed_auto.pkt")
    assert _ports_by_path(_engine(_root(tmp_path / "seed_auto.pkt"), "R"))[(0, 0)].findtext("POWER") == "false"
    with pytest.warns(UserWarning, match="FastEthernet0/0"):
        reloaded.sync_router_ports("R")
    with pytest.raises(KeyError):
        reloaded.sync_router_ports("MISSING")


def test_config_parser_hardening() -> None:
    st = _config_port_states(iter([
        "interface ",
        "interface Fa0/0",
        " ip address 10.0.0.1 255.255.255.0",
        " no shut",
        "interface Gi 0/1",
        " ip address 10.0.1.1 255.255.255.0",
        " no ip address",
        " no shutdown",
        " shut",
        "interface Se0/1/0",
        " ip address dhcp client-id FastEthernet0/0",
        " no shutdown",
        "interface Loopback0",
        " ip address 1.1.1.1 255.255.255.255",
        "end",
        "interface FastEthernet0/0",
        " shutdown",
        " ip address 192.0.2.1 255.255.255.0",
    ]))
    assert st == {
        "FastEthernet0/0": {"ip": "10.0.0.1", "mask": "255.255.255.0", "up": True},
        "GigabitEthernet0/1": {"ip": "", "mask": "", "up": False},
        "Serial0/1/0": {"ip": "", "mask": "", "up": True},
        "Loopback0": {"ip": "1.1.1.1", "mask": "255.255.255.255", "up": False},
    }

