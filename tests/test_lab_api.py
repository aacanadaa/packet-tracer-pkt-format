#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 aacanadaa
# This file is part of packet-tracer-pkt-format (GPL-3.0-or-later).
"""Tests for tools/lab_api.py -- device-name collisions and seed pruning.

The seed (tools/network_seed.xml) contributes pre-existing devices (SW1, R1,
R2, PC-A, PC-B, Server, Power Distribution Device0).  Naming a generated
device after one of them used to silently produce a duplicate; `add_device()`
now refuses by default and `prune_seed_devices()` drops the inherited devices
for a clean workspace.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))  # pt9 (same convention as tests/test_pt9.py)
TOOLS = REPO / "tools"


def _load_lab_api():
    spec = importlib.util.spec_from_file_location("lab_api", TOOLS / "lab_api.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lab_api = _load_lab_api()

# names the shipped seed is known to contribute (the original collision report)
SEED_NAMES = {"SW1", "R1", "R2", "PC-A", "PC-B", "Server", "Power Distribution Device0"}


@pytest.fixture(scope="module")
def templates():
    data_dir = TOOLS.parent / "src" / "pkt_core" / "data"
    return lab_api.load_templates(str(data_dir / "device_templates.json"))


@pytest.fixture()
def lab(templates):
    models, modules = templates
    data_dir = TOOLS.parent / "src" / "pkt_core" / "data"
    return lab_api.Lab(str(data_dir / "network_seed.xml"), models, modules)


def _device_count(lab) -> int:
    return len(lab.devs.findall("DEVICE"))


# --------------------------------------------------------------------------- #
# device_names()
# --------------------------------------------------------------------------- #
def test_device_names_lists_seed_devices(lab):
    names = lab.device_names()
    assert len(names) == _device_count(lab)
    assert SEED_NAMES.issubset(set(names)), f"seed names missing from {names}"


def test_device_names_includes_added_devices(lab):
    before = set(lab.device_names())
    lab.add_device("2911", "R9")
    after = set(lab.device_names())
    assert after - before == {"R9"}


# --------------------------------------------------------------------------- #
# add_device() collision detection
# --------------------------------------------------------------------------- #
def test_add_device_rejects_seed_name(lab):
    n_before = _device_count(lab)
    with pytest.raises(ValueError, match="already in use") as exc:
        lab.add_device("2911", "SW1")
    assert "SW1" in str(exc.value)
    # a rejected name must not leave a half-added device behind
    assert _device_count(lab) == n_before
    assert "SW1(1)" not in lab.device_names()


def test_add_device_rejects_duplicate_generated_name(lab):
    lab.add_device("2911", "R9")
    with pytest.raises(ValueError, match="already in use"):
        lab.add_device("2911", "R9")
    assert lab.device_names().count("R9") == 1


def test_add_device_rejects_name_added_by_suffixing(lab):
    lab.add_device("2911", "R9")
    lab.add_device("2911", "R9", on_name_conflict="suffix")  # -> R9(1)
    with pytest.raises(ValueError, match="already in use"):
        lab.add_device("2911", "R9(1)")


def test_add_device_suffix_auto_renames(lab):
    sid0 = lab.add_device("2911", "R9")
    sid1 = lab.add_device("2911", "R9", on_name_conflict="suffix")
    sid2 = lab.add_device("2911", "R9", on_name_conflict="suffix")
    assert len({sid0, sid1, sid2}) == 3
    names = lab.device_names()
    assert names.count("R9") == 1
    assert names.count("R9(1)") == 1
    assert names.count("R9(2)") == 1


def test_add_device_suffix_on_seed_name(lab):
    lab.add_device("2960-24TT", "SW1", on_name_conflict="suffix")
    names = lab.device_names()
    assert "SW1(1)" in names
    assert names.count("SW1") == 1  # the seed's own SW1, untouched


def test_add_device_rejects_unknown_conflict_policy(lab):
    with pytest.raises(ValueError, match="on_name_conflict"):
        lab.add_device("2911", "R9", on_name_conflict="rename-silently")


# --------------------------------------------------------------------------- #
# prune_seed_devices()
# --------------------------------------------------------------------------- #
def test_prune_seed_devices_removes_only_the_seed(lab):
    seed = set(lab.device_names())
    lab.add_device("2911", "R9")
    lab.add_device("PC-PT", "PC9")
    removed = lab.prune_seed_devices()
    assert set(removed) == seed
    assert lab.device_names() == ["R9", "PC9"]
    assert _device_count(lab) == 2


def test_prune_seed_devices_is_idempotent(lab):
    lab.add_device("2911", "R9")
    lab.prune_seed_devices()
    assert lab.prune_seed_devices() == []
    assert lab.device_names() == ["R9"]


def test_prune_seed_devices_frees_seed_names(lab):
    lab.prune_seed_devices()
    lab.add_device("2911", "SW1")  # no ValueError any more
    assert "SW1" in lab.device_names()


def test_drop_seed_devices_is_an_alias(lab):
    assert lab_api.Lab.drop_seed_devices is lab_api.Lab.prune_seed_devices
    lab.add_device("2911", "R9")
    assert set(lab.drop_seed_devices()) == SEED_NAMES
    assert lab.device_names() == ["R9"]


def test_prune_seed_devices_removes_links_to_seed_devices(lab):
    seed_id = lab.initial_id()
    sid = lab.add_device("2911", "R9")
    lab.link(seed_id, "GigabitEthernet0/0", sid, "GigabitEthernet0/0")
    links = lab.net.find("LINKS")
    assert links is not None
    assert any(L.find("CABLE").findtext("FROM") == seed_id for L in links.findall("LINK"))
    lab.prune_seed_devices()
    # no dangling link may reference a removed seed device (orphan links corrupt
    # the file); the seed's own inter-device links go with their devices
    for L in links.findall("LINK"):
        cab = L.find("CABLE")
        assert seed_id not in (cab.findtext("FROM"), cab.findtext("TO"))
        assert sid in (cab.findtext("FROM"), cab.findtext("TO"))


def test_prune_seed_devices_keeps_generated_links(lab):
    a = lab.add_device("2911", "R9")
    b = lab.add_device("2960-24TT", "SW9")
    lab.prune_seed_devices()
    lab.link(a, "GigabitEthernet0/0", b, "GigabitEthernet0/1")
    links = lab.net.find("LINKS")
    assert links is not None and len(links.findall("LINK")) == 1
    cab = links.find("LINK/CABLE")
    assert cab.findtext("FROM") == a and cab.findtext("TO") == b


def test_reopen_built_lab_as_seed_avoids_id_and_mac_collisions(templates):
    from pkt_core.models import Lab as LabModel

    models, modules = templates
    lab1 = lab_api.Lab(models=models, modules=modules)
    lab1.prune_seed_devices()
    r1 = lab1.add_device("2911", "R1", install="HWIC-2T")
    seed_xml = lab1.to_xml()

    lab2 = lab_api.Lab(seed=seed_xml, models=models, modules=modules)
    r2 = lab2.add_device("2911", "R2", install="HWIC-2T")
    assert r1 != r2
    # Seed device is indexed in _els so link/set_config/install_module work on it
    lab2.link(r1, "Serial0/0/0", r2, "Serial0/0/0", kind="serial", dce=r1)
    lab2.set_config("R1", ["hostname R1-SEED", "end"], startup=True)

    mlab = LabModel.from_bytes(lab2.to_xml())
    sids = [d.save_ref_id for d in mlab.devices]
    assert len(sids) == len(set(sids)) == 2
    macs = [p.mac_address for d in mlab.devices for p in d.ports if p.mac_address]
    assert len(macs) == len(set(macs))
    for d in mlab.devices:
        for p in d.ports:
            if p.mac_address and p.burned_in_address:
                assert p.mac_address == p.burned_in_address
    r1_m = mlab.device_named("R1")
    assert r1_m is not None
    assert any(b"clock rate 128000" in ln for ln in r1_m.running_config)
    assert r1_m.startup_config == [b"hostname R1-SEED", b"end"]


def test_add_device_is_atomic_when_module_install_fails(lab):
    lab.prune_seed_devices()
    before_n, before_pos, before_mac = lab._n, lab._pos, lab._mac
    with pytest.raises(ValueError, match="out of range"):
        lab.add_device("2911", "R1", install="HWIC-2T", slot=99)
    assert lab.device_names() == []
    assert (lab._n, lab._pos, lab._mac) == (before_n, before_pos, before_mac)
    leaves = [n.findtext("NAME") for n in lab._rack.findall("CHILDREN/NODE")]
    assert "R1" not in leaves
    # Retrying with a valid slot succeeds cleanly
    sid = lab.add_device("2911", "R1", install="HWIC-2T", slot=0)
    assert lab.device_id("R1") == sid


def test_append_config_before_first_end_and_no_command_clobber(lab):
    from pkt_core.audit import validate_lab
    from pkt_core.models import Lab as LabModel

    lab.prune_seed_devices()
    r1 = lab.add_device(
        "2911",
        "R1",
        install="HWIC-2T",
        ios_config=[
            "hostname R1",
            "interface GigabitEthernet0/0",
            " ip nat inside",
            "end",
            "!",
        ],
    )
    lab.add_device("2911", "R2", install="HWIC-2T", ios_config=["hostname R2", "end"])
    lab.link("R1", "Serial0/0/0", "R2", "Serial0/0/0", kind="serial", dce="R1")
    lab._append_config(
        r1,
        ["interface GigabitEthernet0/0", " ip address 10.0.0.1 255.255.255.0", " no shutdown"],
    )

    mlab = LabModel.from_bytes(lab.to_xml())
    rep = validate_lab(mlab)
    assert not any(f.code == "config-after-end" for f in rep.findings)
    r1_lines = [ln.decode() for ln in mlab.device_named("R1").running_config]
    assert " ip nat inside" in r1_lines
    assert " ip address 10.0.0.1 255.255.255.0" in r1_lines
    assert " no shutdown" in r1_lines
    assert r1_lines.index(" clock rate 128000") < r1_lines.index("end")


def test_serial_port_no_wrong_port_fallback_and_isr4k(lab):
    lab.prune_seed_devices()
    r1 = lab.add_device("2911", "R1", install="HWIC-2T")
    r2 = lab.add_device("2911", "R2", install="HWIC-2T")
    # Linking an empty bay (Serial0/1/0) must NOT corrupt Serial0/0/0 in bay 0
    lab.link(r1, "Serial0/1/0", r2, "Serial0/0/0", kind="serial", dce=r1, clock=256000)
    bays = [sl for sl in lab._els[r1].iter("SLOT") if sl.findtext("TYPE") == "eInterfaceCard"]
    s0_port = next(pt for pt in bays[0].iter("PORT"))
    assert s0_port.findtext("CLOCKRATE") != "256000"
    assert s0_port.findtext("CLOCKRATEFLAG") == "false"

    # ISR4331 has built-in eNonRemovableInterfaceCard (0/0), so NIM-2T is Serial0/1/0
    isr1 = lab.add_device("ISR4331", "ISR1", install="NIM-2T")
    isr2 = lab.add_device("ISR4331", "ISR2", install="NIM-2T")
    lab.link(isr1, "Serial0/1/0", isr2, "Serial0/1/0", kind="serial", dce=isr1, clock=256000)
    isr_bays = [
        sl for sl in lab._els[isr1].iter("SLOT")
        if sl.findtext("TYPE") in ("eNonRemovableInterfaceCard", "eInterfaceCard")
    ]
    nim_ports = [pt for pt in isr_bays[1].iter("PORT") if pt.findtext("TYPE") in ("eSmartSerial", "eSerial")]
    assert nim_ports[0].findtext("CLOCKRATE") == "256000"
    assert nim_ports[0].findtext("CLOCKRATEFLAG") == "true"


def test_set_wireless_writes_wep_process_on_ap_and_router(lab):
    from pkt_core.models import Lab as LabModel

    lab.prune_seed_devices()
    ap = lab.add_device("AccessPoint-PT", "AP1")
    lab.add_device("Linksys-WRT300N", "WRT1")
    assert lab.set_wireless(ap, ssid="CORP", auth_type=4, encrypt_type=4, password="SuperSecret123") == 1
    assert lab.set_wireless("WRT1", ssid="CORP", auth_type=4, encrypt_type=4, password="SuperSecret123", userid="u1") == 1

    mlab = LabModel.from_bytes(lab.to_xml())
    assert mlab.device_named("AP1").wireless.wep_key == "SuperSecret123"
    assert mlab.device_named("WRT1").wireless.wep_key == "SuperSecret123"


def test_builder_ergonomics_to_bytes_configs_dns_remove_and_layout(templates, tmp_path):
    from pkt_core import decode_bytes
    from pkt_core.models import Lab as LabModel

    models, modules = templates
    lay = lab_api.Layout()
    lb = lab_api.Lab(models=models, modules=modules, layout=lay)
    assert lb.initial_id() is not None
    lb.prune_seed_devices()
    assert lb.initial_id() is None

    # Auto-placement via Layout + ios_config=[] clears donor running & startup configs
    asa = lb.add_device("5505", "ASA1", ios_config=[])
    lb.add_device("2911", "R1", ios_config=["hostname R1", "end"])
    lb.copy_running_to_startup("R1")
    pc = lb.add_device(
        "PC-PT",
        "PC1",
        pc_ip=("10.0.0.10", "255.255.255.0", "10.0.0.1"),
        pc_dns="8.8.8.8",
    )
    lb.link("R1", "GigabitEthernet0/0", "PC1", "FastEthernet0")
    assert lb.device_id("PC1") == pc

    # Verify in-memory to_bytes + save(fmt="pkt")
    blob = lb.to_bytes("pkt")
    mlab = LabModel.from_bytes(decode_bytes(blob).xml)
    assert mlab.device_named("ASA1").running_config == []
    assert mlab.device_named("ASA1").startup_config == []
    assert mlab.device_named("R1").startup_config == [b"hostname R1", b"end"]
    pc_m = mlab.device_named("PC1")
    assert pc_m.port_configs[0].dns == "8.8.8.8"
    assert pc_m.engine.find("DNS_CLIENT").find("SERVER_IP").text.strip() == "8.8.8.8"
    # Auto-placed devices have distinct non-overlapping positions
    positions = {d.position for d in mlab.devices}
    assert len(positions) == 3

    # remove_device removes device, rack leaf, and attached links, and frees name
    assert lb.remove_device(asa) == "ASA1"
    assert lb.remove_device("R1") == "R1"
    assert lb.device_names() == ["PC1"]
    links_el = lb.net.find("LINKS")
    assert links_el is None or len(links_el.findall("LINK")) == 0
    with pytest.raises(KeyError):
        lb.remove_device("MISSING")

    out = tmp_path / "out.pkt"
    lb.save(out, fmt="pkt")
    assert decode_bytes(out.read_bytes()).root_tag == "PACKETTRACER5"
