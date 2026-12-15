---
description: Reverse-engineered documentation for the Cisco Packet Tracer .pkt and .pka container format, with a byte-exact Python codec, an offline lab generator, and a headless auto-grader.
---

# Cisco Packet Tracer `.pkt` / `.pka` — format documentation and toolkit

> Independent, unofficial project. Not affiliated with or endorsed by Cisco
> Systems. "Cisco" and "Packet Tracer" are trademarks of Cisco Systems, Inc.

Packet Tracer save files have **no magic header** and are fully encrypted, so `file`,
`strings` and hex dumps show nothing but noise. These pages document the container —
both families, PT 4.1 through 9.0.1 — and the tooling that reads, writes, generates,
and grades it.

`encode(decode(f)) == f` **byte-for-byte on 1,058 of 1,058 real files**.

## Install

```console
pip install git+https://github.com/aacanadaa/packet-tracer-pkt-format.git

# Or via the GitHub Pages PEP 503 index (includes prebuilt pkt-core-native wheels):
pip install "pydantic>=2.0.0"
pip install --no-deps --index-url https://aacanadaa.github.io/packet-tracer-pkt-format/simple/ packet-tracer-pkt-format pkt-core-native
# --index-url + --no-deps is deliberate: pip fetches these two packages only from our index, never from PyPI (don't switch it to --extra-index-url).
```

Python 3.10+. The only runtime dependency is `pydantic`.

## Quickstart

```python
from pkt_core import decode

container = decode("my_lab.pkt")   # format detected by the AEAD tag, not a magic prefix
print(container.root_tag)          # 'PACKETTRACER5'
print(container.is_activity)       # True for '.pka'
xml = container.xml                # the inner XML document
```

```console
pkt info         my_lab.pkt                  # container metadata, size, root tag
pkt unpack       my_lab.pkt -o out/          # XML + per-device IOS configs + topology
pkt pack         out/my_lab.xml -o rebuilt.pkt
pkt diff         before.pkt after.pkt
pkt diff         lab.pka --activity initial:answer
pkt instructions lab.pka                     # extract activity instructions
pkt config       my_lab.pkt --startup        # dump IOS running/startup configs
pkt export       my_lab.pkt --format graphviz
pkt audit        my_lab.pkt --bundled-templates
pkt grade        student.pka --against master.pka --csv grades.csv
pkt grade        master.pka --rubric
```

## The container in one paragraph

`.pkt` is `[scramble] → [Twofish-EAX, key 0x89×16, IV 0x10×16] → [XOR (len-i)] →
[qCompress/zlib] → XML`. The key and IV are fixed per format, which makes the AEAD
tag usable as a format oracle with a 2⁻¹²⁸ false-positive rate — that is how the
format is detected without a magic number. The switchover from the legacy family
(no AEAD, no outer scramble) is exactly PT 5.3.2 → 5.3.3.

## Start here

<div class="grid cards" markdown>

- **[Open a .pkt without Packet Tracer](open-pkt-without-packet-tracer.md)** — inspect
  any save file, and see what you can and cannot get out of it.
- **[Decrypt a .pkt to XML](decrypt-pkt-to-xml.md)** — the container layers, and how
  to rebuild it byte-for-byte.
- **[Generate a lab from Python](generate-lab-from-python.md)** — devices, cabling,
  IOS config and PC addressing, written straight to a file PT opens.
- **[Format specification](FORMAT_SPECIFICATION.md)** — the full container spec, both
  families, with the per-format key table.
- **[Legacy format](LEGACY_FORMAT.md)** — PT 4.1 through 5.3.2, verified on 193 files.
- **[Scene graph](SCENE_GRAPH.md)** — what is inside the XML, and what Packet Tracer
  validates when it loads a file.
- **[Capabilities](CAPABILITIES.md)** — what the generators can and cannot author.
- **[Activity files & auto-grading](ACTIVITY.md)** — `.pka`, the Activity Wizard,
  scoring trees, and headless grading via `pkt grade` / `pkt_core.grade`.
- **[Verification](CORPUS_VERIFICATION.md)** — how byte-exactness was measured.

</div>

## What this is for

- Reading and inspecting your **own** save files, without opening Packet Tracer.
- Documenting the format for tooling, archival and interoperability research.
- Authoring labs and scored activities programmatically, with no Packet Tracer
  installed.
- Batch-grading student `.pka` and `.pkt` submissions headlessly in CI/CD or LMS
  pipelines, with anti-cheat verification against an instructor master file.

It is **not** for obtaining, altering or submitting assessment or competition answer
keys. That is out of scope, and the licence does not grant it.

## Links

- Source and issues: <https://github.com/aacanadaa/packet-tracer-pkt-format>
- Releases & wheels: <https://github.com/aacanadaa/packet-tracer-pkt-format/releases>
- Format writeup: [`FORMAT.md`](https://github.com/aacanadaa/packet-tracer-pkt-format/blob/main/FORMAT.md)

Licensed GPL-3.0-or-later.
