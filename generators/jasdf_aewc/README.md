# JASDF AEW&C — JADGE Network Model

Programmatically generated Cisco Packet Tracer enterprise lab modelled on a Japan Air Self-Defense Force (JASDF) AEW&C / JADGE network.

| Property | Value |
| --- | --- |
| Output | `out/JASDF_AEWC_JADGE.pkt` (290 devices, 326 links, 1.13 MB) |
| Profiles | `smoke` (134), `standard`, `enterprise` (290) |
| Routing | Multi-area OSPF (area 0 backbone + stub areas), iBGP AS65001, eBGP AS65002 |
| Configs | 205 devices with running-configs (22,896 `<LINE>` elements; 22,648 across 143 IOS/ASA devices) |
| Services | 496 DNS records (248 zones × 2 servers), 131 DHCP pools, 139 RADIUS clients, NTP, syslog, SNMPv2c, TFTP, HTTPS, PKI, NetFlow |
| Reproducibility | `./run_all.sh enterprise` rebuilds `out/JASDF_AEWC_JADGE.pkt` deterministically |

## Architecture

Twelve tiers modelled on the JASDF air-defence topology (details in [docs/DESIGN.md](docs/DESIGN.md)):

| Tier | Devices | Scope |
| --- | ---: | --- |
| AEW&C airborne platforms | 74 | 4× E-767 AWACS, 6× E-2D, 4× E-2C, 2× RC-2 |
| Fixed radar sites | 56 | 16 J/FPS-3/-5/-7 sites from Wakkanai to Yonaguni |
| Air bases | 60 | 10 bases with distribution/access switching and WLAN |
| Control & Reporting Centers | 32 | Misawa, Iruma, Kasuga, Naha (dual C2 routers + HSRP) |
| JADGE core data centre | 25 | 21-service server farm behind firewall |
| Tactical datalink / SATCOM | 10 | Link-16 and X/Ku-band ground-entry serial concentrators |
| Air Defense Command HQ | 9 | Yokota AB (command, ops, intel, liaison, COP) |
| NOSC management enclave | 6 | Jump host, NMS, cyber observer, packet tap |
| JADGE backbone transport | 6 | Dual collapsed core + core routers + WAN edges |
| Security appliances | 4 | ASA 5505 zone firewalls |
| Regional WAN aggregation | 4 | NORTH / CENTRAL / WEST / SW hubs |
| Coalition partner | 4 | Allied AS65002 boundary with IPsec |
| **Total** | **290** | |

## Quick start

```console
$ git clone https://github.com/aacanadaa/packet-tracer-pkt-format.git
$ cd packet-tracer-pkt-format && python3 -m venv .venv && . .venv/bin/activate
$ pip install -e . pytest

$ cd generators/jasdf_aewc
$ python build_jasdf_aewc.py --profile enterprise --out out/JASDF_AEWC_JADGE.pkt
$ python validate.py out/JASDF_AEWC_JADGE.pkt
$ python tools/draw_topology.py out/JASDF_AEWC_JADGE.pkt topology.svg
$ python tools/export_plan.py out/JASDF_AEWC_JADGE.pkt
```

Open `out/JASDF_AEWC_JADGE.pkt` in Packet Tracer 9.x. Switch ports may show amber lights for ~30 s after loading while spanning tree converges; toggling Realtime/Simulation mode a few times settles STP immediately.

## Directory layout

```text
build_jasdf_aewc.py         topology generator and CLI
jasdf_kit.py                IOS/ASA config generators and Server-PT service injection
validate.py                 structural validation of generated .pkt files
run_all.sh                  end-to-end deterministic build and validation script
pool_renames.json           DHCP pool rename map
build/                      port model, build reports, and SHA-256 hashes
tools/
  build_port_model.py       derives allowed port names per device model
  draw_topology.py          renders the tier-coloured topology SVG
  export_plan.py            exports address plan, subnets, VLANs, and services
  mine_corpus.py            mines corpus files for port/config evidence
  serial_probe.py           minimal 2-router serial-link probe
  stp_probe.py              isolates STP/portfast behaviour
docs/
  DESIGN.md                 architecture specification
  VALIDATION.md             validation checks and coverage
  EVIDENCE.md               format, port, and config provenance
  INVENTORY_*.csv           per-device inventory and management addresses
  ADDRESS_PLAN*.csv         addressed interfaces
  SUBNETS*.csv              subnet allocations
  VLANS*.csv                VLAN plan
  SERVICES*.md              DNS zones, DHCP pools, and AAA clients
```

## Scale profiles

```console
$ python build_jasdf_aewc.py --profile smoke       # 134 devices
$ python build_jasdf_aewc.py --profile standard
$ python build_jasdf_aewc.py --profile enterprise  # 290 devices (default)
```

| Profile | AWACS | E-2D | E-2C | RC-2 | Radar | Air bases | Consoles |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| smoke | 1 | 1 | 1 | 0 | 4 | 3 | 1 |
| standard | 2 | 3 | 2 | 1 | 10 | 6 | 2 |
| enterprise | 4 | 6 | 4 | 2 | 16 | 10 | 3 |

## Credentials

Service credentials visible in the generated configs:

| Service | Value |
| --- | --- |
| RADIUS shared key | `r4d1us-J4DG3-k3y` |
| SNMP read-only community | `JASDF-RO-9f3c` |
| SNMP read-write community | `JASDF-RW-1a7e` |
| HSRP authentication | `JASDF-HSRP` |
| Web portal login | `jasdf-web` / `W3b-P0rt4l` |

IOS/ASA devices carry Cisco type-5 (MD5-crypt) hashes for `ENABLE_SECRET` and `ADMIN_SECRET` whose plaintexts are not recorded in the repo, and 138 of the 143 devices enable `aaa authentication login default group radius local`. To log in via CLI, either set your own secret in Packet Tracer's **Config** tab or update `ENABLE_SECRET` and `ADMIN_SECRET` in `jasdf_kit.py` before rebuilding.

## License

GNU General Public License v3.0 or later (see [repository LICENSE](../../LICENSE)).
