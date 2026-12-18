# packet-tracer-pkt-format

Read, edit, generate, and grade Cisco Packet Tracer `.pkt` labs and `.pka` activities offline without Packet Tracer installed. Documents both the legacy (PT 4.1–5.3.2) and modern (PT 5.3.3–9.0.1) file formats and round-trips unchanged files byte for byte.

> Independent, unofficial project. Not affiliated with or endorsed by Cisco Systems.
> "Cisco" and "Packet Tracer" are trademarks of Cisco Systems, Inc.

<img src="https://raw.githubusercontent.com/aacanadaa/packet-tracer-pkt-format/main/docs/img/pt_full_topology.png" alt="392-device Packet Tracer enterprise topology generated from code and opened in Packet Tracer 9.0.1" width="100%">

*Generated from code and opened in Packet Tracer 9.0.1 (IRUMA-AB: 392 devices, Y-AMLT: 386 devices).*

[![GitHub Release](https://img.shields.io/github/v/release/aacanadaa/packet-tracer-pkt-format.svg)](https://github.com/aacanadaa/packet-tracer-pkt-format/releases/latest)
[![Docs](https://img.shields.io/badge/docs-aacanadaa.github.io-4c1.svg)](https://aacanadaa.github.io/packet-tracer-pkt-format/)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20me-ff5e5b?logo=kofi&logoColor=white)](https://ko-fi.com/suoim)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**Languages:** English | [简体中文](README.zh-CN.md) | [日本語](README_ja.md)

<p align="center">
  <img src="https://count.getloli.com/@aacanadaa-pkt-format?name=aacanadaa-pkt-format&theme=moebooru&padding=8&offset=0&align=top&scale=1.3&pixelated=1&darkmode=auto" alt="Visitors"/>
</p>

## Install

```console
$ pip install git+https://github.com/aacanadaa/packet-tracer-pkt-format.git

# Or install prebuilt wheels + optional Rust accelerator from the GitHub Pages PEP 503 index:
$ pip install "pydantic>=2.0.0"
$ pip install --no-deps --index-url https://aacanadaa.github.io/packet-tracer-pkt-format/simple/ packet-tracer-pkt-format pkt-core-native
# --index-url + --no-deps avoids falling back to PyPI for these packages.
```

You can also pin a tag (e.g. `@v3.4.0`), download `.whl` files directly from [GitHub Releases](https://github.com/aacanadaa/packet-tracer-pkt-format/releases), or pull `ghcr.io/aacanadaa/packet-tracer-pkt-format:latest` (includes `pkt_core_native`). The legacy `0.4.1` listing on PyPI is unmaintained.

Requires Python 3.10+ and `pydantic`. Pure-Python Twofish, Serpent, and CAST-256 implementations are built in; if `pkt_core_native` or `libgcrypt` is installed, it is used automatically.

## CLI

```console
$ pkt info         my_lab.pkt                                     # container metadata, size, root tag
$ pkt unpack       my_lab.pkt -o out/                             # XML, IOS configs, topology DOT/JSON
$ pkt pack         out/my_lab.xml -o rebuilt.pkt                  # repack XML into a container
$ pkt pack         out/my_lab.xml -o rebuilt.pkt --original my_lab.pkt
$ pkt diff         before.pkt after.pkt                           # semantic diff
$ pkt diff         lab.pka --activity initial:answer              # diff embedded .pka networks
$ pkt instructions lab.pka                                        # extract activity instructions
$ pkt config       my_lab.pkt --startup                           # dump IOS running/startup configs
$ pkt export       my_lab.pkt --format graphviz                   # graphviz, netbox, or containerlab
$ pkt audit        my_lab.pkt --bundled-templates                 # check service counts and leftovers
$ pkt grade        submission.pka                                 # grade against embedded answer network
$ pkt grade        submissions/*.pka --against master.pka --csv grades.csv
$ pkt grade        master.pka --rubric                            # list rubric items
```

From a repo checkout, the standalone `pt9.py` script (uses `libgcrypt` directly, not included in the installed package) also exposes `info`, `decode`, and `encode`.

## Python API

Decode, inspect, and re-encode byte for byte:

```python
from pkt_core import decode, encode_bytes
from pkt_core.models import Lab

container = decode("my_lab.pkt")
lab = Lab.from_bytes(container.xml)
print(len(lab.devices), "devices,", len(lab.links), "links")

# Passing original= reuses the original compressed stream while XML is unchanged.
rebuilt = encode_bytes(container.xml, container.format_name, original=container)
```

Build a lab offline (`Lab` bundles a seed XML, 137 device templates, and 78 module templates):

```python
from pkt_core import Lab

lab = Lab()
lab.prune_seed_devices()
r = lab.add_device(
    "2911", "R1", 250, 350,
    install="HWIC-2T",
    ios_config=["interface GigabitEthernet0/0", " ip address 192.168.1.1 255.255.255.0", " no shutdown", "end"],
)
sw = lab.add_device("2960-24TT", "SW1", 450, 350)
pc = lab.add_device("PC-PT", "PC1", 650, 350, pc_ip=("192.168.1.10", "255.255.255.0", "192.168.1.1"))
lab.link(r, "GigabitEthernet0/0", sw, "GigabitEthernet0/1")
lab.link(sw, "FastEthernet0/1", pc, "FastEthernet0")
lab.save("my_lab.pkt")
```

Grade submissions offline:

```python
from pkt_core import grade_file

report = grade_file("student.pka", against="master.pka")
print(report.passed, f"{report.percentage}% ({report.points_earned}/{report.points_possible})")
for item in report.failed_items:
    print("MISS:", item.device, item.item, item.expected, item.actual)
```

Model classes wrap `XmlElement` nodes directly, so untouched sections serialize verbatim and unknown tags remain accessible via `extra_fields`. IOS `<LINE>` entries stay `bytes` to preserve raw control bytes such as `\x03` in `banner motd`.

## Container format

Modern `.pkt` and `.pka` files have no magic header:

```text
.pkt -> [byte reverse + XOR] -> [Twofish-EAX, key=0x89*16, iv=0x10*16] ->
        [XOR (len - i)] -> [Qt qCompress (4-byte BE len + zlib)] -> UTF-8 XML
```

| Family | PT versions | Transform | Verified files |
| --- | --- | --- | ---: |
| Modern | 5.3.3 – 9.0.1 | layer A → Crypto++ EAX (Twofish) → layer B → qCompress | 865 |
| Legacy | 4.1 – 5.3.2 | layer B → qCompress (unencrypted) | 193 |

- Verified byte-for-byte (`encode(decode(f)) == f`) across 1,058 real files in [docs/CORPUS_VERIFICATION.md](docs/CORPUS_VERIFICATION.md).
- `pkt_core` supports `.pkt`/`.pka` (Twofish), `.pta`/`.pkc` (Serpent), and `sm`/`userapp` (CAST-256), using the EAX tag or a 6-byte `qCompress`/zlib probe to detect format.
- Edited or newly compressed files match Packet Tracer byte for byte only under classic zlib. Builds linked against zlib-ng (such as official Windows CPython 3.14) emit a valid stream that decodes to the same XML and opens in Packet Tracer.
- Inner XML uses `<PACKETTRACER5>`, `<PACKETTRACER5_ACTIVITY>`, or `<PACKETTRACER_ACTIVITY>` and is not strict XML 1.0 (raw `\x03` bytes, trailing NUL in PT 4.1, embedded HTML in `.pka` instructions).
- Full key tables and reverse-engineering notes are in [FORMAT.md](FORMAT.md) and [docs/FORMAT_SPECIFICATION.md](docs/FORMAT_SPECIFICATION.md).

## Docs & tools

- Documentation site: [aacanadaa.github.io/packet-tracer-pkt-format](https://aacanadaa.github.io/packet-tracer-pkt-format/)
- Sample containers for testing live in [`corpus/samples/`](corpus/samples/); third-party corpus files are not committed (see [`corpus/README.md`](corpus/README.md)).
- Authoring and scoring scripts live in [`tools/`](tools/) (including [`tools/make_scored_lab.py`](tools/make_scored_lab.py) for generating scored `.pka` activities from JSON); [`demo/build_demo.py`](demo/build_demo.py) builds a small 6-device OSPF lab.
- Optional Rust crypto extension source and build notes live in [`native/pkt_core_native/`](native/pkt_core_native/).

## Usage & license

Built for format documentation, interoperability tooling, and archival using locally licensed Packet Tracer files. Container keys are fixed and no DRM or user passwords are bypassed. Do not use this tool to extract, modify, or submit answers for exams, assessments, or competitions.

Licensed under **GNU General Public License v3.0 or later** ([LICENSE](LICENSE)).

## Star history

<a href="https://www.star-history.com/?repos=aacanadaa%2Fpacket-tracer-pkt-format&type=date&legend=top-left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&theme=dark&legend=top-left" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&legend=top-left" />
    <img alt="Star history chart" src="https://api.star-history.com/chart?repos=aacanadaa/packet-tracer-pkt-format&type=date&legend=top-left" />
  </picture>
</a>
