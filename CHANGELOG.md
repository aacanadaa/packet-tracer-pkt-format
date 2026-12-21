# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Version numbering note: starting with **`2.0.0`**, the repository, PyPI package
([`packet-tracer-pkt-format`](https://pypi.org/project/packet-tracer-pkt-format/)),
CLI (`pkt --version`), optional Rust extension (`pkt_core_native`), and GHCR
container images are unified under standard `v*` tags (`v2.0.0`). Earlier
`0.3.0`–`0.4.3` library releases were tagged `sdk-v0.*` because `v1.2.0` and
`v1.3.0` had previously been used for revisions of `SKILL.md`.

## [3.4.1] — 2026-12-21

### Fixed

- **Router ports open in the state their config says (`src/pkt_core/builder/lab.py`)**: Packet Tracer 9.0.1 brings a router interface up from `<PORT><POWER>`/`<IP>`/`<SUBNET>`, not from the `no shutdown` / `ip address` lines in `RUNNINGCONFIG`, so a router added with `ios_config=` opened with every port administratively down and no address. New `Lab.sync_router_ports()` copies each physical interface's address and shutdown state into its `<PORT>`; `save()` and `to_bytes()` run it by default (`sync_ports=False` turns it off). Only routers added with `add_device()` whose running config was explicitly set via `ios_config=` or `set_config()` are auto-synced, leaving unconfigured stock templates (and serial port `POWER=true` from `link(..., kind="serial")`) as well as seed/loaded devices untouched unless `dev_id` is passed. Existing `<IP>`/`<SUBNET>` tags on unconfigured ports of synced routers are cleared along with `POWER=false`. A config line naming a port the device doesn't have raises a `UserWarning`, and an unknown `dev_id` raises `KeyError`. (#36, #37)
- **Router interface config parser hardening (`_config_port_states()`)**: Stops at top-level `end`, handles bare `interface` lines without raising `IndexError`, expands standard IOS abbreviations case-insensitively (`Fa0/0`, `Gi0/0`, `Se0/1/0`, `FastEthernet 0/0`, `no shut`, `shut`), supports `no ip address` and `TenGigabitEthernet`, and ignores non-address `ip address dhcp client-id ...` lines.

### Added

- **Crossover cables (`Lab.link(..., kind="crossover")`)**: writes `eCopper`/`eCrossOver`. Packet Tracer 9.0.1 leaves a straight-through cable between a router port and a host or server NIC red. (#36, #37)
- **Public export (`pkt_core.builder.PortState`)**: re-exported `PortState` from `src/pkt_core/builder/__init__.py`.
- **Tests (`tests/test_pt901_port_state.py`)**: port sync, opting out, loaded files left alone, crossover and straight-through cables, config parsing (secondary addresses, subinterfaces, `ip address dhcp`, `dhcp client-id`, `no ip address`, abbreviations, `end`), unconfigured donor preservation, stale donor IP clearing, `set_config()` auto-sync, explicit `dev_id` sync/`KeyError`, and the wrong-port warning.

## [3.4.0] — 2026-12-18

### Security & Hygiene

- **Bounded `qCompress` inflation (`src/pkt_core/codec/qcompress.py`, `pt9.py`)**: Eliminated a 6-byte OOM / 2 GiB heap allocation DoS in `quncompress()` by rejecting `unconsumed_tail` or overflow immediately and raising `CompressionError("zlib stream is truncated")` instead of calling `flush(remaining)`. Clamped `_MAX_PLAUSIBLE` to `(1 << 31) - 1`. Hardened `pt9.py` with block/tag length checks, bounded `_quncompress()`, and typed `PacketTracerError` wrapping.
- **Sanitised scoring shapes & activity skeleton (`tools/device_shapes.json`, `tools/activity_skeleton.xml`, `corpus/samples/sample_activity.pka`, `tests/fixtures/unpacked/activity/`)**: Replaced legacy donor domain/key/banner strings inside gzipped `tools/device_shapes.json` with neutral lab defaults, reset stale timer attributes (`COUNTDOWNLEFT="0"`, `ELAPSED="0"`) and removed stale donor devices from `LOCKINGTREE` in `tools/activity_skeleton.xml`, and regenerated `sample_activity.pka` and its unpacked fixture with byte-exact parity.
- **Compressed-asset hygiene tests (`tests/test_no_private_paths.py`)**: Extended the private-path and metadata guard to decompress and scan `tools/device_shapes.json`, base64+gzip `src/pkt_core/data/device_templates.json`, and `tools/activity_skeleton.xml`.

### Performance

- **Vectorized pure-Python stream transforms & single-pass auto-decode (`src/pkt_core/crypto/stream.py`, `src/pkt_core/crypto/primitives.py`, `src/pkt_core/codec/container.py`)**: Used period-256 mask tiling with C-level `int.from_bytes` XOR for `layer_a`, `layer_a_inverse`, and `layer_b`, and reused verified CMAC/EAX state in `_detect_container()` to eliminate the redundant second full-file CMAC pass. On a 600 KB `.pkt` benchmark, `decode_bytes()` dropped from `756.55 ms` to `235.50 ms` on `libgcrypt` (**3.2x faster**).
- **Native CMAC / CTR / EAX acceleration (`native/pkt_core_native/src/*.rs`, `typings/pkt_core_native.pyi`)**: Switched internal block APIs to fixed `&[u8; 16]`, moved Serpent key expansion to stack `[u32; 140]`, promoted CAST-256 tables to `static`, and exposed `cmac`, `ctr_crypt`, `eax_seal`, `eax_open`, `eax_verify`, and `eax_open_if_valid` on `pkt_core_native.Cipher` with transparent dispatch in `primitives.py`. On a 600 KB `.pkt` benchmark, `decode_bytes()` reached `14.09 ms` with Rust (**53.7x faster** than v3.3.2 `libgcrypt`).

### Added

- **Builder & model ergonomics (`src/pkt_core/builder/lab.py`, `src/pkt_core/models/{lab,network,schema}.py`)**: Added `to_xml()`, `to_bytes()`, `save(path, fmt="pkt")`, `startup_config`/`pc_dns`/`group` on `add_device()`, `set_config()`, `copy_running_to_startup()`, `device_id()`, `remove_device()`, name-or-ref resolution in `link()`/`install_module()`, and optional `Layout` auto-placement; added `device_by_ref()`, `resolve_link()`, `neighbors()`, IPv6 getters (`ipv6_gateway`, `ipv6_dns`, `ipv6_autoconfig`), and lossless mutators (`set_power`, `set_description`, `set_gateway`, `set_running_config`, `set_startup_config`).
- **Expanded grading, diff, export, & CLI (`src/pkt_core/{grade,diff,export,audit,cli}`)**: Added IPv6 grading (`IPv6Interface` canonical comparison, `eui-64`/`link-local`, `ipv6 unicast-routing`, `ipv6 route`), `encapsulation dot1Q`, `switchport trunk allowed vlan`, interface-level `ip ospf`, and `.pkt`-to-`.pkt` BGP/EIGRP rubric derivation; expanded `diff_labs()` with `ignore_layout` and `LabDiff.as_dict()`; added `to_mermaid()` (`pkt export --format mermaid`); added `--format`/`--no-verify` to `pkt unpack`, `--json`/`--ignore-layout`/`--unified` to `pkt diff`, and `--continue-on-error` to `pkt grade`.
- **Tooling & smoke tests (`tests/test_tools_smoke.py`, `tools/finalise_lab.py`, `tools/build_pep503_index.py`)**: Added `--bundled-templates` to `tools/finalise_lab.py`, `Link: rel="next"` pagination and deterministic sorting to `tools/build_pep503_index.py`, and 15 new unit/smoke tests covering tooling, hooks, and checkout script imports.

### Fixed

- **Codec & crypto correctness (`src/pkt_core/codec/container.py`, `src/pkt_core/crypto/ciphers.py`)**: Tracked `UnsupportedCipherError` separately as `skipped` during format detection, raised `_MIN_LEGACY_SIZE` to `12` with OOM-safe `quncompress` validation and caching, made `TruncatedFileError` consistent on short non-legacy inputs, checked `backend is not None`, validated `name in _GCRY_NAMES`, added a `threading.Lock` around `_libgcrypt()` initialization, handled buffer inputs cleanly, added `__enter__`/`__exit__` on `LibgcryptCipher`, and fixed tautological pure-Python cipher tests.
- **XML, models, & builder (`src/pkt_core/{xml,models,builder}`)**: Fixed `Lab._embedded_pkt_lab()` missing `_end=len(raw)` and stale `raw`, added `XmlDocument.epilogue` bounds guard, made `XmlElement.dirty`/`text` iterative, escaped `str` in `writer.text()`, fixed re-opening a `Lab`-built `.pkt` as seed and made `add_device(..., install=...)` atomic, fixed `_append_config()`, `set_wireless()`, dynamic slot matching in `install_module()`, `_set_serial_port()`, `WirelessConfig` parsing, `Device.port_configs`/`gateway`/`files`, `instructions_html`/`environment_options`, `RunningConfig.text` entity unescaping, and `normalise_device_power()` for `<POWER />`.
- **Grader, audit, diff, export, & CLI (`src/pkt_core/{grade,audit,diff,export,cli}`)**: Fixed exit-interface and fully specified static routes, `<VLANS>`/`<VTP>` parsing, non-default SVI shutdown logic, `unescape_xml_text()` on running-config lines, `_slim_xml_for_grading` custom `<POINTS>`, `_extract_tag_slice` tag boundaries, `GradeReport.passed` rounding, VLAN-aware L2 BFS and relayed DHCP gating, `_canonical_port_name`, `to_containerlab` YAML quoting and dangling links, `to_netbox` port names and IPv4/IPv6 CIDRs, `audit.py` `<ASSOCIATED_PORT>` preservation and `dns-zone-divergence`, `NETWORK_DEVICE_MODELS` coverage, `cmd_config` dedup/exit-code/unescaping, and `pkt grade --rubric --csv` ordering.
- **CI, Docker, docs, & `tools/`**: Fixed `README*.md` `from pkt_core.models import Lab` snippet and `146` -> `137` template count; gated `publish.yml` `ghcr` job on `release-assets` and stable `vX.Y.Z` `:latest` tags; gated `docs.yml` `workflow_run` on `conclusion == 'success'`; pinned Debian `bookworm` and `maturin>=1.5,<2.0` with build-time smoke checks in `Dockerfile` and fixed `.dockerignore` exclusions; fixed `native/pkt_core_native/Makefile` `.PHONY`/`pytest`; added `ruff` to `pyproject.toml` `[dev]` and expanded CI lint to `hooks/` and `tools/`; fixed `sys.path` in 7 checkout scripts, `check_layout.py` NN clobbering, `build_large_topology.py` duplicate client IPs, `fetch_corpus.py` duplicate hashes, `audit_ios_commands.py` banner double-count, `build_wired_lab.py` backbone port reuse, `legacy_probe.py` verify summary, `activity.py` CDATA escaping and self-closing tags, and cleared all 23 ruff issues in `tools/` and `corpus/fetch_corpus.py`.

## [3.3.2] — 2026-12-15

### Changed

- **Sanitised bundled seed, activity skeleton, and sample fixtures**: Replaced legacy credentials, example domain names, recent-file lists, script modules, and command logs in `src/pkt_core/data/network_seed.xml` and `tools/activity_skeleton.xml` with neutral lab defaults (`example.local`, `labkey`, `labsecret`), and regenerated `corpus/samples/sample_lab.pkt`, `corpus/samples/sample_activity.pka`, and `tests/fixtures/unpacked/` cleanly.
- **CI hygiene guard (`tests/test_no_private_paths.py`)**: Removed temporary allowlist exemptions and added decoded-container and `Lab().save()` checks to verify tracked `.pkt`/`.pka` files and generated labs carry no private paths or leaked metadata.
- **Rebuilt release artifacts**: Replaced legacy release wheels/sdists with clean `v3.3.2` packages, native Rust accelerator wheels, multi-arch GHCR images, and refreshed PEP 503 package index.

## [3.3.1] — 2026-12-14

### Added

- **Self-hosted PEP 503 `/simple/` package index (`tools/build_pep503_index.py`, `.github/workflows/docs.yml`)**: Automatically generates a PEP 503 index from GitHub Releases on GitHub Pages (`https://aacanadaa.github.io/packet-tracer-pkt-format/simple/`) covering both `packet-tracer-pkt-format` and prebuilt `pkt-core-native` wheels.
- **Rust-accelerated multi-arch Docker image (`Dockerfile`, `.github/workflows/publish.yml`)**: Updated `Dockerfile` to a two-stage build that compiles and installs `pkt_core_native`, and enabled `linux/amd64,linux/arm64` GHCR publishing plus Linux `aarch64` (`ubuntu-24.04-arm`) native wheel builds.
- **CI & community health (`.github/workflows/ci.yml`, `.github/`)**: Added `lint (ruff)` and `test (macos)` CI jobs, `[tool.ruff]` configuration, issue/PR templates, `SECURITY.md`, and `CODE_OF_CONDUCT.md`.

### Changed

- **Git & GitHub Releases distribution (`README*.md`, `docs/`)**: Switched default installation instructions and badges from PyPI to `pip install git+https://github.com/aacanadaa/packet-tracer-pkt-format.git`, the GitHub Pages PEP 503 index, and GitHub Releases; synced all READMEs and `mkdocs.yml` for `v3.3.x` features.
- **Modularized grader (`src/pkt_core/grade/`)**: Split `src/pkt_core/grade.py` into `models.py`, `dhcp.py`, `extractors.py`, `evaluator.py`, and `__init__.py` with full backwards-compatibility.
- **Repository hygiene**: Deduplicated `tools/device_templates.json` and `tools/network_seed.xml` to `src/pkt_core/data/`, removed unused commit-history SVGs from `main`, and fixed broken links in `docs/PT901_COMPATIBILITY.md` and READMEs.

## [3.3.0] — 2026-12-12

### Added

- **`Device.startup_config` (`pkt_core.models.network`)**: Exposes IOS startup configuration lines (`<ENGINE><STARTUPCONFIG><LINE>`) alongside `Device.running_config`.
- **Activity instructions helpers (`pkt_core.models.lab`)**: Added `Lab.instructions_html` and `Lab.instructions_text` to extract and render `.pka` activity instructions.
- **XML ergonomics (`pkt_core.xml.nodes`)**: Added `XmlElement.attr_dict()` (decoded, unquoted attribute dictionary) and `XmlElement.child_elements()` (direct child element iterator).
- **New CLI subcommands and flags (`pkt_core.cli.main`)**:
  - `pkt instructions <file.pka> [--raw] [-o FILE]` to extract activity instructions as plain text or raw HTML.
  - `pkt config <file> [--network working|initial|answer] [--startup] [--device NAME] [-o DIR]` to dump IOS running or startup configurations.
  - `pkt diff <file.pka> --activity {initial:answer,working:answer,initial:working}` to diff embedded networks inside a single `.pka`.
  - `pkt grade --rubric` to list all graded rubric items (text or `--json`) without failing.
- **Prebuilt native Rust wheels in releases (`.github/workflows/publish.yml`)**: Added a `native-wheels` job building `abi3-py310` wheels for Linux, macOS, and Windows via `PyO3/maturin-action` and attaching them to GitHub Releases.

### Fixed

- **`IOS Configuration / Startup Configuration / LINES` and `Running Configuration / LINES` grading (`pkt_core.grade`)**: Added startup and running config line extraction and exact-line matching (including XML-unescaped multiline banners) in `_lookup_actual_value()`. Previously, activities grading startup-config lines reported 0% with empty actual values even on 100% solved submissions.
- **Clean CLI feedback output (`pkt_core.grade`)**: Stripped HTML tags from activity feedback in `GradeReport.summary()` while preserving raw HTML in `GradeReport.as_dict()` JSON output.

## [3.2.0] — 2026-12-08

### Added

- **Extended IOS/VPN/NAT/ACL/DHCP/OSPF/Syslog/Parser-View grading parity (`pkt_core.grade`, `tools/scoring.py`)**: Added extractors and rubric value derivation for `Enable Secret`, `Trap Debug`, `Logging/Service timestamp log`, `Security Password Min-Length`, `IP Domain Name`, `SysLog/Server Addresses/*`, `NTP/NTP Server Information/*`, `User Names/*`, `ACL/*`, `NAT/Inside Source List/*` (with `"Nat"` category mapping), `Ports/<iface>/NAT`, `Ports/<iface>/Helper Address/*`, `DHCP Server/Pools/*`, `DHCP Server/Excluded Addresses/*`, `OSPF/<pid>/Default Information`, `OSPF/<pid>/Passive Interface/*`, `OSPF/<pid>/Networks/*`, `IKE/*` (`Crypto ISAKMP Policy` including IOS default `Hash algorithm: "SHA"`, `Crypto ISAKMP Key Address Pairs`, `Crypto Transform Sets`, `Crypto Map Sets`), and `Parser View/Views/*` (`View name`, `Secret`, `Commands`) (`b6ffb3c`).
- **Working-network update API (`tools/activity.py`)**: Added `Activity.set_working_network()` and `working_xml` support in `Activity.set_networks()` to replace only block `[0]` while preserving blocks `[1]`/`[2]` and raw `<ACTIVITY>` attributes (`b6ffb3c`).
- **API ergonomics (`pkt_core.grade`, `pkt_core.models.base`)**: Added `GradeReport.passed_items` property and `PktNode.__str__()` returning `repr(self)` (`b6ffb3c`).
- **Regression tests & documentation (`tests/test_pt901_fixes.py`, `docs/PT901_COMPATIBILITY.md`)**: Documented §§8–10 and added regression tests for extended IOS extractors, L2-BFS DHCP resolution, XML 1.0 control-char handling, `.pka` block scoping, and `Activity.set_working_network()` (`b6ffb3c`).

### Fixed

- **DHCP-enabled client gateway & DNS resolution (`pkt_core.grade`)**: Registered `PORT_DHCP_ENABLE=true` end-device ports even before lease assignment and resolved `Default Gateway` / `DNS Server` via L2 BFS through powered switches and `ip helper-address` relays to reachable DHCP pools while keeping static-port precedence strict (`b6ffb3c`).
- **Order-insensitive `.pka` comparisons (`pkt_core.grade`)**: Matched `SysLog/Server Addresses`, `NTP/NTP Server Information`, `OSPF/*/Networks/RouteN`, and `Crypto ISAKMP Key Address Pairs` against the full extracted item set/list (`b6ffb3c`).
- **XML 1.0 control characters & byte preservation (`pkt_core.builder.lab`, `tools/activity.py`, `tools/audit_links.py`, `tools/repack_layout.py`, `tools/check_readability.py`, `tools/scoring.py`)**: Added `strip_xml10_invalid()` for read-only ElementTree parsing of Packet Tracer XML containing raw control bytes (`0x01`/`0x11`/`0x02`/`0x03`), and used `surrogateescape` in `activity.py` and `repack_layout.py` to keep raw `<ACTIVITY>` bytes intact (`b6ffb3c`).
- **`.pka` multi-network scoping & IOS config parsing (`tools/audit_links.py`, `tools/check_readability.py`, `tools/activity.py`)**: Scoped `.pka` device/link traversal to working network `[0]` (fixing 3× link double-counting and `SAVE_REF_ID` collisions), stopped `audit_links.parse_config()` at top-level `end` with indentation checks, and widened `Activity` `<PACKETTRACER5\b[^>]*>` / `<PACKETTRACER5_ACTIVITY` matching (`b6ffb3c`).

## [3.1.1] — 2026-11-28

### Added

- **Expanded scoring value extraction (`tools/scoring.py`)**: `derive_values()` now extracts `Service Password Encryption`, `AAA/New-model`, `NTP/*`, `SSH Server/SSH Server Version`, `VTP/Domain Name`, `STP/RSTP`, `Routes/IP Routing`, `BGP/*`, `Ports/<iface>/Access VLAN`, and `Ports/<iface>/Port Mode`.
- **Regression tests & documentation (`tests/test_pt901_fixes.py`, `docs/PT901_COMPATIBILITY.md`)**: Added tests and compatibility notes for `Port Mode`, `Vlan1` vs `Vlan2+` SVIs, `Server-PT` DHCP pool gateway non-collision, and peer-shutdown switch port `Port Up` propagation.

### Changed

- **Default graded components (`tools/make_scored_lab.py`)**: Updated default `<COMPONENT_LIST>` to `"Ip, Other, Physical, Routing, Switching"` so multi-protocol labs grade all categories in Packet Tracer.

### Fixed

- **Switchport `Port Mode` enum & default (`pkt_core.grade`, `tools/scoring.py`)**: Fixed inverted `Port Mode` (`"0"` = trunk, `"1"` = access/default) in both `_extract_device_state()` and `_derive_rubric_checks()`, and emitted default `Port Mode = "1"` on unconfigured switch Ethernet ports.
- **`Server-PT` DHCP pool `Default Gateway` collision (`tools/scoring.py`)**: Excluded top-level keys (`Power`, `Default Gateway`, `DNS Server`) from `_retarget()`'s nested flat-key fallback so end-device `Default Gateway` no longer overwrites `DHCP Server List/.../serverPool` nodes.
- **Non-default SVI `Port Up` & peer link-down state (`pkt_core.grade`, `tools/scoring.py`)**: Required explicit `no shutdown` for non-default SVIs (`Vlan2+`) while keeping `Vlan1` with an IP and no `shutdown` up, and propagated peer-shutdown / peer-unpowered `Port Up = "0"` onto cabled switch ports in `_extract_network_state()`.

## [3.1.0] — 2026-11-24

### Added

- **PT 9.0.1 audit checks (`pkt_core.audit.validate_lab`)**: Added `config-after-end` (`fail`), `end-device-gateway-mismatch` (`warn`), and `scoring-adjacent-nodes` (`fail`) checks.
- **Activity reset flag helper (`tools/activity.py`)**: Added `Activity.set_load_init_tree(flag)` alongside `set_clean_activity(flag)`.
- **Scoring category metadata & IOS extractors (`pkt_core.models.schema`, `pkt_core.grade`)**: Added `ScoringNode.components` (`<COMPONENTS>`) and additional IOS extractors (`Service Password Encryption`, `AAA/New-model`, `NTP/*`, `SSH Server/SSH Server Version`, `OSPF/*/Router ID`, `OSPF/*/Auto Cost`, `BGP/*`, `VTP/Domain Name`, `STP/RSTP`).
- **Documentation & tests**: Added `docs/PT901_COMPATIBILITY.md` and `tests/test_pt901_fixes.py`.

### Changed

- **IoT device templates (`tools/device_templates.json`, `src/pkt_core/data/device_templates.json`)**: Refreshed 11 IoT models (`Battery`, `CO Detector`, `Metal Sensor`, `Servo`, `Solar Panel`, `Sound Sensor`, `Street Lamp`, `Trip Wire`, `Water Level Monitor`, `Webcam`, `Wind Turbine`) from PT 9.0.1 `.ptd` files to prevent `"Update Devices?"` prompts on open.
- **Documentation (`docs/ACTIVITY.md`, `docs/PKA_GENERATION.md`, `SKILL.md`)**: Documented PT 9.0.1 scoring-tree formatting, `checkType` values (`0`/`1`/`2`), `<ENGINE><GATEWAY>`, `Dynamic Mode` enum (`1`/`2`/`3`), `<CLEAN_ACTIVITY>`/`<LOAD_INIT_TREE>`, and `config-after-end`.

### Fixed

- **PT 9.0.1 scoring-tree truncation & scaffold ordering (`tools/scoring.py`)**: Formatted `<INITIALSETUP>` and `<COMPARISONS>` trees with newlines (`ET.indent`) and expanded `<COMPONENTS></COMPONENTS>` / `<POINTS></POINTS>` so PT 9.0.1 does not drop devices after `</NODE><NODE>`, and placed `Remote Networks` / `Encircling Tests` after device nodes (`SCAFFOLD_TAIL`).
- **Scoring check activation & override scoping (`tools/scoring.py`)**: Enabled `checkType="2"` on graded leaves and propagated `checkType="1"` up ancestor containers to `Network`, scoped interface overrides by path (`Ports/<iface>/...`), guarded device `Power` against overwriting `Ports/*/Power`, stopped `derive_values()` at `end`, prioritized `<ENGINE><GATEWAY>`, and mapped `Dynamic Mode` to `"2"` (trunk) / `"3"` (access).
- **Grader PT 9.0.1 parity (`pkt_core.grade`)**: Enforced `<ENGINE><GATEWAY>` precedence when `<GATEWAY>` is present, stopped parsing `<RUNNINGCONFIG>` at `end`, emitted switchport `Dynamic Mode` `"1"`/`"2"`/`"3"`, treated `Vlan*` SVIs with an IP and no `shutdown` as up (`Port Up == "1"`), and evaluated explicit `<COMPARISONS>` `checkType > 0` leaves directly while preserving `<COMPONENTS>` categories.

## [3.0.1] — 2026-11-22

### Added

- `pkt info --format {pkt,pka,pks,pkz,pts,pta,legacy}` to explicitly select the
  container flavour when inspecting files (`pkt_core.cli`).
- Multilingual README updates (`README.zh-CN.md`, `README_ja.md`) and
  documentation landing page updates (`docs/index.md`) for `v3.0` headless
  auto-grading (`pkt grade` / `pkt_core.grade`) and the 146 bundled device
  templates + 78 hardware module templates.

### Fixed

- **Grader router interface admin state & port-name guessing (`pkt_core.grade`)**:
  Packet Tracer saves `show running-config` output, which omits `no shutdown` on
  active interfaces. Configured router interfaces (including subinterfaces,
  serial ports, loopbacks, and routed Ethernet ports) are now treated as `up`
  unless an explicit `shutdown` line is present, matching switches and
  multilayer switches. In addition, `<PORT>` XML port-name guessing no longer
  invents nonexistent interfaces (such as `FastEthernet0` on routers or 0-based
  `FastEthernet0/0` on switches) and restricts the `FastEthernet0` host alias to
  end devices.
- **Grader missing-subinterface lookup (`pkt_core.grade`)**: Removed the
  bare leaf-key fallback in `_lookup_actual_value()` so an unconfigured nested
  interface path (such as `Ports/GigabitEthernet0/1.10/Subnet Mask`) is never
  falsely credited using another interface's subnet mask or IP address.
- **`pkt info --no-verify` on damaged containers (`pkt_core.codec.container`)**:
  When `verify_tag=False` and `fmt=None`, `decode_bytes()` now falls back to
  `DEFAULT_FORMAT` (`"pkt"`) if tag-based format detection fails, allowing
  corrupted containers to be inspected.
- **`PKT_CORE_BACKEND` validation & case-insensitivity (`pkt_core.crypto`)**:
  Backend names are now matched case-insensitively and validated up front before
  format detection so invalid values raise a clear `ValueError` instead of being
  masked as `FormatError`.
- **Empty legacy payload detection (`pkt_core.codec.container`)**:
  `_looks_like_legacy()` now accepts a declared `qCompress` uncompressed length
  of `0`, allowing empty legacy documents (`encode_bytes(b"", "legacy")`) to
  round-trip cleanly and clarifying `TruncatedFileError` messages on short
  non-legacy inputs.
- **Module-resilient port diffing (`pkt_core.diff`)**: `_port_fields()` now keys
  ports by MAC address (with `#n` disambiguation for shared serial MACs) rather
  than raw array index so inserting a hardware module does not report every
  subsequent port as changed.

## [3.0.0] — 2026-11-21

### Added

- **Fast, Headless `.pka` & `.pkt` Auto-Grader (`pkt_core.grade` & `pkt grade`).**
  - **Embedded `.pka` Activity Grading (`grade_file("submission.pka")` / `pkt grade submission.pka`)**:
    Evaluates a student's saved working network (`<PACKETTRACER5>` block 0)
    against the activity's embedded `<COMPARISONS>` scoring tree and answer
    network (`<PACKETTRACER5>` block 2) in milliseconds without launching Packet
    Tracer.
  - **Tamper-Proof Master Reference Grading (`--against master.pka`)**:
    Grades student `.pka` submissions against the instructor's untouched master
    `.pka` rubric and answer network so student edits to the embedded
    `<ANSWERNETWORK>` or `<COMPARISONS>` tree cannot affect grading.
  - **`.pkt`-to-`.pkt` Rubric Grading (`pkt grade student.pkt --against solution.pkt`)**:
    Automatically derives a structured rubric from any solution `.pkt` (device
    models, power states, cabled links, end-device IPv4/IPv6/gateway/DNS, IOS
    hostname, interface IPs/masks/shutdown/descriptions/clock rates/ACLs,
    switchport modes and access/native/voice VLANs, VLAN database, static
    routes, OSPF network stanzas, and server DHCP/DNS/AAA services) and grades
    student `.pkt` files item by item.
  - **Parallel Batch Grading & CSV/JSON Gradebooks (`grade_batch` & `pkt grade submissions/*.pka --csv gradebook.csv --json`)**:
    Decodes the master reference file once and grades batches of student
    submissions concurrently across worker threads, with fast XML section
    slicing (`_slim_xml_for_grading`) that skips megabytes of
    `<PHYSICALWORKSPACE>`, `<SCRIPT_MODULE>`, and `<LOCKINGTREE>` data during
    grading.
- **New `Lab`, `Device`, `Port`, and `ScoringNode` Model APIs (`pkt_core.models`).**
  - `Lab.embedded_networks`, `Lab.working_network`, `Lab.initial_network`,
    `Lab.answer_network`, `Lab.working_lab`, `Lab.initial_lab`,
    `Lab.answer_lab`, `Lab.initial_scoring_tree`, `Lab.complete_feedback`,
    `Lab.incomplete_feedback`, and `Lab.component_list`.
  - `Device.running_config` (raw `list[bytes]` of `<RUNNINGCONFIG><LINE>`
    entries) and `Device.gateway` (`<ENGINE><GATEWAY>` or first port gateway).
  - `Port.config` (`PortConfig` view directly on any `<PORT>`).
  - `ScoringNode.points_value`, `ScoringNode.node_value`,
    `ScoringNode.check_type`, `ScoringNode.eclass`, `ScoringNode.head_node`,
    `ScoringNode.incorrect_feedback`, `ScoringNode.override_db_grading`,
    `ScoringNode.variable_enabled`, and `ScoringNode.variable_name`.
- Re-exported `grade_file`, `grade_bytes`, `grade_lab`, `grade_batch`,
  `GradeReport`, `GradeItem`, and `DeviceScore` from `pkt_core`.

## [2.0.1] — 2026-11-21

### Added

- `TemplateLeftovers.from_bundled()` and `pkt audit --bundled-templates` so
  installs from PyPI can classify and gate against template leftovers using the
  packaged 146-device library (`pkt_core.resources.load_device_templates()`)
  without requiring a repository checkout.
- Exported `unescape_xml_text` from `pkt_core.xml`, with support for decimal
  (`&#...;`) and hexadecimal (`&#x...;`) numeric character references in
  addition to standard XML named entities.

### Fixed

- **Single-pass XML entity unescaping in `unescape_xml_text()`.** Replaced
  chained `.replace()` calls (where `.replace("&amp;", "&")` ran last and
  corrupted double-escaped entities such as `&amp;lt;` into `<` instead of
  `&lt;`) with a single-pass regex substitution.
- **Duplicate device name link resolution in `to_graphviz()` and
  `to_containerlab()`.** Links now resolve directly from endpoint identifiers
  (`save_ref_id` and `dev_addr`) to each device's distinct node key (`d{i}` in
  DOT, deduplicated `node_key` in Containerlab) rather than mapping through
  `Device.name`, which previously collapsed cables between identically named
  devices into self-loops.
- **Up-front validation and `.pka`/legacy container support in
  `pkt_core.builder.Lab`.** `add_device()` now validates `install` against
  `self.modules` and checks `bay`/`slot` availability before incrementing
  device counters, advancing layout placement, or adding physical workspace
  leaves; `install_module()` checks `module_model in self.modules` with a clear
  error; `link(..., kind="serial")` validates `clock > 0`; `parse_devices()`
  falls back to `.//NETWORK/DEVICES` for `.pka` activities; and `Lab.__init__()`,
  `harvest_models()`, and `harvest_modules()` auto-detect container format.
- **Offline authoring & validation tools (`tools/` and `generators/jasdf_aewc/`).**
  - `tools/check_layout.py` and `tools/repack_layout.py`: auto-detect container
    format instead of passing `"pka"` to `decode_bytes()` (which raised
    `FormatError` on every `.pka` file); unescape XML entities before measuring
    label widths in `repack_xml()`; repack each `<NETWORK>` block independently
    in multi-network `.pka` files; and count `.pka` `<ENGINE><POWER>` states.
  - `tools/audit_links.py`: resolve `FROM`-endpoint (`i == 0`) peer names from
    `ends[1 - i]` instead of `row.get(1 - i)` (which was not yet populated and
    always reported `peer="?"`), and key `trunk-facing-access` lookups by
    `save_ref_id` rather than reversing `name_of`.
  - `tools/finalise_lab.py`: allow whitespace between `<POOL>`, `<NAME>`, and
    `<NETWORK>` tags in `rename_pools()` and pass explicit `encoding="utf-8"`.
  - `tools/scoring.py`: guard missing `<INITIALSETUP>` / `<COMPARISONS>` tags
    and `<NODE>` roots instead of slicing at `-1` or iterating `None`.
  - `generators/jasdf_aewc/`: migrate `validate.py`, `tools/draw_topology.py`,
    `tools/export_plan.py`, `tools/mine3.py`, and `tools/mine_corpus.py` from
    `pt9` to `pkt_core` (`decode`, `decode_bytes`,
    `encode_bytes(..., original=container)`) so they work without `libgcrypt`
    and across `zlib-ng` builds.

## [2.0.0] — 2026-11-19

### Changed

- **Unified `2.0.0` release numbering (`v2.0.0`).** `packet-tracer-pkt-format`,
  `pkt_core.__version__`, `pkt_core_native`, GitHub Releases, and GHCR container
  tags now share a single `2.0.0` version (`v2.0.0`), replacing the split
  `sdk-v0.4.x` / `v1.x` tag scheme. Promoted package classifier to
  `Development Status :: 5 - Production/Stable`.
- **Full `mypy --strict` and 90%+ coverage enforcement across `pkt_core.builder`.**
  Annotated every method and helper in `src/pkt_core/builder/lab.py`, removed
  the `pkt_core.builder.*` `mypy` override and coverage `omit` in
  `pyproject.toml`, and raised total package branch coverage above 92%.
- Docs no longer claim fresh compression is byte-exact everywhere: unchanged
  files always round-trip exactly; freshly compressed output is byte-identical to
  Packet Tracer's only with classic zlib.

### Added

- `pkt pack --original FILE`: reuse `FILE`'s compressed stream when the XML is
  unchanged, so `pkt unpack` followed by `pkt pack --original` reproduces the
  source file exactly. `--format` defaults to the original's flavour when given.
- CI runs the gated test matrix on `windows-latest` with Python 3.14 (zlib-ng).
- Bulk ECB `encrypt_blocks()` on `LibgcryptCipher` for single-call multi-block
  CTR encryption.
- `Device.save_ref_id` (`<ENGINE><SAVE_REF_ID>`) and `PktNode.__hash__`.

### Fixed

- **Byte-exact round-trip on Pythons linked against zlib-ng.** Re-encoding an
  unchanged file recompressed its XML with `zlib.compress(xml, -1)`. zlib-ng
  (used by e.g. the official CPython 3.14 Windows build) deflates to a different,
  valid stream, so `encode(decode(f)) != f` there: `sample_lab.pkt`'s 81,454-byte
  stream came back as 81,433 bytes. `decode_bytes()` now keeps the original
  qCompress payload on `Container.payload`, and `encode_bytes()`/`encode()`
  take an optional `original=` container whose payload is reused while the XML
  is byte-identical. Edited XML is compressed as before; on classic zlib the
  output for edited files is unchanged.
- **Topology export & semantic diff on builder-authored labs.** `export.py`
  (`to_graphviz`, `to_netbox`, `to_containerlab`) and `diff.py` (`diff_labs`)
  now resolve `<FROM>save-ref-id:...</FROM>` / `<TO>save-ref-id:...</TO>`
  directly against `Device.save_ref_id` in addition to `Device.dev_addr`, and
  disambiguate duplicate device names in `diff_labs()`. Previously `to_graphviz`
  dropped all edges on `pkt_core.builder.Lab`-authored files.
- **Repaired all 10 truncated module templates in `device_templates.json`**
  (`C9320-SFP-BUILTIN`, `IE3400-SFP-BUILTIN`, `IR1101-BUILTIN`,
  `IR8340-LAN-BUILTIN`, `IR8340-WAN-BUILTIN`, `ISR4321-BUILTIN`,
  `ISR4331-BUILTIN`, `MX65W`, `NM-2E2W`, `PT8200-BUILTIN`) and updated
  `harvest_modules()` / `tools/harvest_library.py` to extract `<SLOT>` elements
  with `ElementTree` instead of substring search so nested `<SLOT>` children
  never truncate module templates.
- **Serial links, module sanitization, wireless config & layout in `pkt_core.builder.Lab`.**
  Set `CLOCKRATEFLAG="false"` on DTE serial ports (`rate == 0`) and `"true"` on
  DCE ports (`rate > 0`); support both `eSmartSerial` and `eSerial` port types
  and 2-tuple slot/port names (`Serial2/0`); clear dirty donor `<IP>`,
  `<SUBNET>`, `<PORT_GATEWAY>`, and `<PORT_DNS>` on installed modules; merge
  `clock rate` into existing `interface` stanzas instead of duplicating them;
  update `<WIRELESS_COMMON>` / `<WIRELESS_PROFILE>` / `<WLAN_CONFIG>` blocks in
  `set_wireless()`; and fix multi-page calculation in `Layout.reserve()` and
  `Layout._band_for()`.
- **Core codec, crypto, XML & CLI fixes.** Deterministic `cipher.close()` in
  `eax_seal`, `eax_open`, and `eax_verify`; allow `"legacy"` detection when
  `"legacy"` is passed in `detect_format(..., candidates=...)`; reject trailing
  bytes after zlib streams in `quncompress()`; unescape standard XML entities in
  `XmlElement.get()` and `XmlText.text` to prevent double-escaping; handle
  processing instructions (`<?...?>`) containing quotes or `>` and whitespace
  before `/` in self-closing tags; replace quadratic `XmlElement.dirty` walks
  with single-pass bottom-up serialization; include `root` in
  `audit._parent_of()`; guard `Device` properties when `<ENGINE>` is absent;
  omit `key_byte`/`iv_byte` in `pkt unpack` metadata for legacy files; and fix
  `tools/activity.py`, `tools/scoring.py`, `tools/make_scored_lab.py`,
  `tools/build_configured_lab.py`, `tools/build_large_topology.py`, `pt9.py`,
  and test corpus discovery paths.

## [0.4.3] — 2026-11-19

### Security & Robustness

- **Prevent `libgcrypt` handle leaks** in `pkt_core.crypto.ciphers` and `pt9.py`
  by binding and calling `gcry_cipher_close` (including on `setkey` failure,
  in `cipher_available()`, and via `close()` / `__del__`). Added cross-platform
  library discovery (`ctypes.util.find_library` / `.dylib` / `.dll`) and cached
  failed probes.
- **Bound `quncompress()` against decompression bombs** using
  `zlib.decompressobj().decompress(..., max_length=expected + 1)` and wrap
  `struct.error` / `zlib.error` in `qcompress()` as `CompressionError`.
- **Constant-time EAX tag comparison** via `hmac.compare_digest` in
  `EaxResult.valid` and `eax_verify()`; validate `len(nonce) == 16` in
  `ctr_crypt()`.
- **XML parser and writer hardening**: escape `&`, `<`, and active quotes in
  `XmlElement.set()`; add `escape_xml_text()` and use it in `PktNode._set_text()`,
  `Device.set_name()`, and `builder.Lab`; enforce a 512-level nesting limit
  raising `FormatError` instead of `RecursionError`; reject leading `</` and
  empty tag names; preserve trailing `XmlText` on EOF; mark `writer.element()`
  dirty on creation.
- **Native Rust extension (`pkt_core_native`)**: guard `index >= 12` in
  `cast256_quad_round` to return `ValueError` instead of panicking, allocate
  output directly via `PyBytes::new_with` in `encrypt_blocks`, update MSRV to
  Rust 1.83, and add `cast256_quad_round` to `typings/pkt_core_native.pyi`.
- **CI & Docker hardening**: pass `inputs.tag` via `env:` in `publish.yml`,
  validate distributions with `twine check`, auto-create missing GitHub
  Releases, lowercase GHCR repository names, tag `:latest` only on tag pushes,
  validate docs on pull requests in `docs.yml`, and run `Dockerfile` as a
  non-root user after cleaning `/app`.

### Fixed

- **Crypto & Codec**: align `CIPHER_KEY_SIZES["cast256"]` to RFC 2612
  `(16, 20, 24, 28, 32)`; parse `PKT_CORE_DISABLE_RUST=0`/`false` properly and
  assign `_RUST_CIPHER_CLS` before `_RUST_PROBED = True`; fix `root_tag()` to
  skip XML declarations/comments/prologues and guard empty `<>`; allow valid
  legacy containers `>= 6` bytes; wrap unknown format `KeyError` as
  `FormatError`; compute `layer_a` once per decode/detect; use an O(1) 6-byte
  probe in `_looks_like_legacy()`; make `eax_verify()` CMAC-only and accelerate
  `_xor()` / `ctr_crypt()` with integer XOR and bulk `encrypt_blocks`.
- **Models, Audit, Diff & Export**: implement `PktNode.__eq__` on `_el` and
  catch `OverflowError` in `_int()`; fix `Workspace.dev_addr`/`mem_addr`,
  `Port.power`, `Lab.canvas_shapes` direct-child iteration, `.pka` nested
  `<PACKETTRACER5>` resolution, `ScoringNode.children`, `CanvasShape.bounds`,
  and duplicate `PortConfig._claimed` entry; scope `aaa_users` to `<ACS_SERVER>`
  and DHCPv4 port-binding stripping to `<DHCP_SERVERS>`/`<DHCP_SERVER>`; guard
  `engine is None` in `inventory()`; include embedded DNS servers; extract
  `<TYPE model>` when passing `<ENGINE>` directly to `sanitize_engine()`; fix
  `format_identity(("", ""))` and 0-server count in `ServiceInventory.summary()`;
  use `difflib.SequenceMatcher` and canonicalized/disambiguated links in
  `diff_labs()`; inherit `ExportError` from `(PacketTracerError, ValueError)`,
  fix Graphviz `\n` double-escaping, map NetBox `enabled` to `port.power`, and
  safely quote/deduplicate YAML in `to_containerlab()`.
- **Builder, CLI & Docs**: copy `models`/`modules` dicts and use a context
  manager in `builder.Lab.__init__()`; validate `model`, `pc_ip`, `kind`, and
  `dce` before mutating state; support `slot=` in `add_device()`; fix
  multi-module serial port resolution in `_set_serial_port()`; skip empty
  pattern lists in `load_tier_map()`; output pure JSON in `pkt info --json` and
  hide `key byte`/`iv byte` for legacy containers; deduplicate `.cfg` filenames
  in `pkt unpack`; fix `pkt diff` exit status and `--unified` on layout-only
  diffs; add `--version` and catch `(OSError, ValueError, KeyError)` in `main()`;
  handle `#anchor` fragments and directory `/tree/` links in
  `hooks/rewrite_repo_links.py`; update stale `README.md` notes.

## [0.4.2] — 2026-11-15

### Added

- **`python -m pkt_core.cli`** — added `src/pkt_core/cli/__main__.py` so the CLI
  can be invoked directly as a module without a console-script install.

### Changed

- Documentation, README, demo, and Windows CI updates since `0.4.1`.

## [0.4.1] — 2026-10-29

### Fixed

- **`add_device(pc_ip=...)` wrote the default gateway where Packet Tracer does not
  read it.** The gateway went to `<PORT><PORT_GATEWAY>`; PT reads an end device's
  gateway from `<ENGINE><GATEWAY>`, which kept the harvested template's value —
  `1.1.1.2` on the shipped PC template. The NIC address and mask were correct, so
  `ipconfig` looked fine except for a gateway belonging to no network in the lab,
  and the device could not route off-link: a ping to the far site timed out.

  Found by generating a lab and actually opening it in Packet Tracer 9.0.1. Both
  elements are now written, and `tests/test_resources.py` pins both, since writing
  only one is the bug. See `demo/DEMO.md`.

### Known issue

- Serial links (`install="HWIC-2T"` with `lab.link(..., kind="serial")`) still
  produce a container that PT 9.0.1 rejects as *"not compatible with this version"*.
  The same topology over Gigabit opens cleanly, so the fault is in what the serial
  link writes rather than in the codec. Not yet diagnosed.

## [0.4.0] — 2026-10-28

A `pip install` can now **build** a lab, not only read one.

### Added

- **`pkt_core.builder`** — the `Lab` authoring API, ported into the package from
  `tools/lab_api.py`: place a device, set power, install a module, cable copper or
  serial, write an IOS running-config, assign PC addressing, and save.
- **`pkt_core.resources`** — the bundled template library (137 device models, 78
  modules) and the seed document, loaded through `importlib.resources` and cached.
  This is what removes the checkout requirement.
- `from pkt_core import Lab, Layout, load_templates`; `Lab()` and `load_templates()`
  with no arguments use the bundled data.
- `tests/test_resources.py`, covering the loaders and a full build-and-decode round
  trip from the packaged data alone.

### Changed

- `tools/lab_api.py` is now a compatibility shim re-exporting `pkt_core.builder`, so
  the `tools/` scripts and anything doing `import lab_api` from a checkout keep
  working.
- The few call sites that reached through `lab_api.pt9` now use
  `lab_api.decode_bytes` / `encode_bytes`.

### Notes

- The port is behaviour-preserving: the `Lab` code is unchanged apart from the codec
  calls, which now go to the package instead of the root `pt9` module.
- `pkt_core.builder` is **not yet annotated internally** and is therefore excluded
  from `mypy --strict` in `pyproject.toml`, with the reason recorded there. Its
  public signatures are typed, and every other module remains fully checked. The
  remaining work is tracked in `BUILDER_PORT.md`.
- The wheel grows by the two bundled assets (~1.9 MB raw). Scored-activity authoring
  from the package (`tools/activity.py`, `tools/scoring.py`) is not ported yet.

## [0.3.0] — 2026-10-28

First release under the `packet-tracer-pkt-format` name on PyPI.

### Added

- `project.urls` metadata: homepage, repository, issue tracker, documentation,
  changelog, format specification and corpus verification report. The PyPI page
  previously linked nowhere, so the package and the source were mutually invisible.
- `py.typed` marker, so type checkers honour the inline annotations the package
  already carried under `mypy --strict`.
- `Install` and `Quickstart` sections in the README. The README never mentioned the
  published package, and its Python example required a source checkout.

### Fixed

- **Missing runtime dependency.** `pkt_core.models` imports `pydantic`, which
  `pyproject.toml` did not declare, so a clean `pip install -e .` raised
  `ModuleNotFoundError` on `from pkt_core.models import Lab`. Now declared as
  `pydantic>=2.0.0`.
- **Dead console script.** `pt9 = "pt9:main"` could never resolve:
  `[tool.setuptools.packages.find] where = ["src"]` makes setuptools look for
  `src/pt9.py`, and the module lives at the repository root. Entry point removed;
  `pt9.py` remains runnable as a script from a checkout.
- **CLI examples that did not run.** `pkt export -f graphviz` is `--format
  graphviz`, and `pkt pack out/` takes an XML file, not a directory —
  `pkt pack out/<name>.xml`.
- **Misleading dependency claim.** The README presented `libgcrypt` as *the* only
  dependency and required root to install it. It is an optional accelerator; the
  pure-Python cipher path is always available and verified.

### Changed

- Licence declared as a PEP 639 expression (`GPL-3.0-or-later`) with
  `license-files`, replacing the deprecated table form.
- Classifiers: `Development Status :: 4 - Beta`, `Typing :: Typed`, Python 3.10
  through 3.14, `Topic :: Education`.
- Version string in `pkt_core.__version__` now matches the distribution (it said
  `0.1.0` while the metadata said `0.2.0`).

### Credits

- The undeclared `pydantic` dependency was reported by
  [@AhmedIrfan7](https://github.com/AhmedIrfan7) in
  [#2](https://github.com/aacanadaa/packet-tracer-pkt-format/pull/2). The fix here
  was written independently from `main` and shipped before the PR was reviewed; the
  report was correct and the diagnosis in it — that CI hid the problem by installing
  `pydantic` alongside the package — is the reason it is documented this thoroughly.

### Notes

- Still byte-exact: `encode(decode(f)) == f` on all 1,058 corpus files, PT 4.1
  through 9.0.1, and the round trip is exercised in the release verification.
- Generation of new labs still requires the `tools/` generators from a checkout;
  moving them into the package is the next release. See `BUILDER_PORT.md`.
