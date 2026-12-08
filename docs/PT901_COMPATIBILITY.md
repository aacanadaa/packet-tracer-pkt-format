# Cisco Packet Tracer 9.0.1 Compatibility Guide

Empirical findings, root causes, and preventive checks established against **Cisco Packet Tracer 9.0.1 (`9.0.1.0858`)** while troubleshooting `.pka` activities and `.pkt` topologies end-to-end.

---

## 1. Adjacent `</NODE><NODE>` Truncation and Scaffold Ordering in Scoring Trees

* **Symptom:** In `<COMPARISONS>` and `<INITIALSETUP>`, sibling device `<NODE>` elements serialized without an intervening newline (`</NODE><NODE>`) cause PT 9.0.1 to stop loading the tree after the first device. All subsequent devices silently vanish from **Assessment Items**, shrinking the total point count. Additionally, placing `Remote Network` / `Remote Networks` or `Encircling Tests` before device nodes can disrupt tree display.
* **Root cause:** `xml.etree.ElementTree.tostring()` concatenates appended sibling `<NODE>` elements on one line (`</NODE><NODE>`), and also collapses empty tags (`<COMPONENTS />`, `<POINTS />`).
* **Fix & Safeguard:**
  * [`tools/scoring.py`](../tools/scoring.py) runs `_format_scoring_tree()` (`ET.indent(..., space=" ", level=1)` and expands `<COMPONENTS></COMPONENTS>` / `<POINTS></POINTS>`) in both `from_shapes()` and `from_template()`, and orders top-level children as `SCAFFOLD_HEAD` -> device nodes -> `SCAFFOLD_TAIL` (`{"Remote Network", "Remote Networks", "Encircling Tests"}`).
  * `pkt_core.audit.validate_lab()` emits a `fail` finding (**`scoring-adjacent-nodes`**) whenever `<COMPARISONS>` or `<INITIALSETUP>` contains `b"</NODE><NODE>"`.

---

## 2. `checkType` Semantics (`0`/`1`/`2`) and Path-Scoped Overrides

* **Symptom:** Leaving `checkType="0"` on cloned/retargeted leaf nodes—or forgetting to propagate `checkType="1"` up every ancestor container up to `<NAME ...>Network</NAME>`—causes PT 9.0.1 to open with `0/0` scored items and report a false `Completion: 100%`. Flat override keys (such as `"IP Address"` or `"Power"`) also collide across multiple interfaces or between device-level power and per-port `Power`.
* **Observed values in PT 9.0.1:**
  * `checkType="0"` — unchecked item / inactive container.
  * `checkType="1"` — enabled container ancestor (`Network`, device node, `Ports`, interface node).
  * `checkType="2"` — enabled leaf grading item.
* **Fix & Safeguard:**
  * `tools/scoring.py` sets `checkType="2"` on matched leaves (other than `Device Model`) in `_retarget(..., enable_checks=True)` (`from_shapes()` defaults `enable_checks=True`) and promotes ancestors to `checkType="1"` via `_propagate_check_types()`.
  * `derive_values()` emits path-scoped interface keys (`Ports/<iface>/IP Address`, `Ports/<iface>/Subnet Mask`, `Ports/<iface>/Port Up`, `Ports/<iface>/Dynamic Mode`), canonicalizes short IOS names (`Gig0/` -> `GigabitEthernet0/`, `Fa0/` -> `FastEthernet0/`, `Vl` -> `Vlan`, etc.), and guards `Power` so device power does not overwrite `Ports/*/Power`.
  * `pkt_core.grade.grade_lab()` evaluates explicit `<COMPARISONS>` leaves with `checkType > 0` directly (preserving `<COMPONENTS>` category labels via `ScoringNode.components`) instead of overriding them with diff heuristics.

---

## 3. Outdated IoT Device Templates (`"Update Devices?"`) and `&#xd;` Line Endings

* **Symptom:** Opening labs containing certain IoT devices exported from older Packet Tracer releases prompts *"Update Devices?"* dialogs on load in PT 9.0.1.
* **Root cause:** PT 9.0.1 checks embedded IoT `<TEMPLATE_CREATION_TIME>` timestamps and `<FILE_MANAGER>` script payloads against its built-in `.ptd` templates. Note that raw `.ptd` `<FILE_MANAGER>/<FILE>/<FILE_CONTENT>/<TEXT>` entries encode CRLF newlines using literal `&#xd;` XML character references; naive ElementTree re-serialization normalizes numeric character references.
* **Fix & Verification:**
  * Refreshed 11 IoT models (`Battery`, `CO Detector`, `Metal Sensor`, `Servo`, `Solar Panel`, `Sound Sensor`, `Street Lamp`, `Trip Wire`, `Water Level Monitor`, `Webcam`, `Wind Turbine`) in both [`tools/device_templates.json`](../tools/device_templates.json) and `src/pkt_core/data/device_templates.json` using `<FILE_MANAGER>` (preserving raw `&#xd;` entities) and `<TEMPLATE_CREATION_TIME>` from PT 9.0.1 `.ptd` templates.
  * Verified in live PT 9.0.1 with generated IoT topologies opening cleanly with zero `"Update Devices?"` prompts (`update_prompts=0`).

---

## 4. End-Device `Default Gateway` Graded from `<ENGINE><GATEWAY>`

* **Symptom:** On end devices (`PC-PT`, `Server-PT`, `Laptop-PT`), PT 9.0.1 grades **Default Gateway** strictly from `<ENGINE><GATEWAY>`, ignoring `<PORT><PORT_GATEWAY>`. If `<PORT_GATEWAY>` holds the gateway IP while `<ENGINE><GATEWAY>` is empty, `0.0.0.0`, or stale, PT 9.0.1 marks **Default Gateway** `Incorrect`.
* **Fix & Safeguard:**
  * `tools/scoring.derive_values()` prefers `<ENGINE><GATEWAY>` over `<PORT_GATEWAY>`.
  * `pkt_core.grade` follows PT 9.0.1 semantics: when `<ENGINE>` explicitly carries a `<GATEWAY>` element, empty/`0.0.0.0` values are not masked by `<PORT_GATEWAY>`.
  * `pkt_core.audit.validate_lab()` emits a `warn` finding (**`end-device-gateway-mismatch`**) on `pc`/`server`/`laptop` devices whenever `<PORT><PORT_GATEWAY>` is configured (`!= "0.0.0.0"`) and differs from `<ENGINE><GATEWAY>`.

---

## 5. Switchport `Dynamic Mode` (`1` / `2` / `3`) and `Port Mode` (`0` / `1`)

* **Observed grading values in PT 9.0.1:**
  * `Dynamic Mode`:
    * `"1"` — dynamic auto (unconfigured switch Ethernet port default).
    * `"2"` — static trunk (`switchport mode trunk`).
    * `"3"` — static access (`switchport mode access`).
  * `Port Mode`:
    * `"0"` — trunk (`switchport mode trunk`).
    * `"1"` — access / default switchport (`switchport mode access` or unconfigured switch Ethernet port).
* **Fix:** Updated both `tools/scoring.derive_values()` and `pkt_core.grade` (including `_derive_rubric_checks`) to emit `"1"`/`"2"`/`"3"` for `Dynamic Mode` and `"0"`/`"1"` for `Port Mode` (earlier code had `Port Mode` inverted). Also guarded `tools/scoring._retarget()` so top-level keys (`Power`, `Default Gateway`, `DNS Server`) never collide with `Server-PT` `DHCP Server List/.../serverPool` nodes.

---

## 6. `<RUNNINGCONFIG>` Stops Parsing at `<LINE>end</LINE>`, SVI `Port Up`, & Peer Link State

* **Symptom:** IOS lines appended after `<LINE>end</LINE>` inside `<RUNNINGCONFIG>` (for example, scripted `router bgp ...` blocks appended below `end`) are ignored by Packet Tracer's IOS config loader, causing runtime and grading failures in PT 9.0.1 while naive full-config scans still match them.
* **SVI & operational link observations:**
  * In live PT 9.0.1, `Vlan1` with an IP address and no `shutdown` evaluates `Port Up` as `"1"` (`Correct`) even without an explicit `no shutdown`, whereas non-default SVIs (`Vlan10`, etc.) require both an explicit `no shutdown` and the VLAN present in `<VLANS>` to come up (`Port Up == "1"`).
  * A cabled switch port whose peer port is `shutdown` (or whose peer device is unpowered) evaluates operational `Port Up` as `"0"` in PT 9.0.1.
* **Fix & Safeguard:**
  * Both `tools/scoring.derive_values()` and `pkt_core.grade` stop parsing `<RUNNINGCONFIG>` when encountering `end`, extract additional IOS/security/routing items (`Service Password Encryption`, `AAA/New-model`, `NTP/*`, `SSH Server/SSH Server Version`, `OSPF/*/Router ID`, `OSPF/*/Auto Cost`, `BGP/*`, `VTP/Domain Name`, `STP/RSTP`, `Routes/IP Routing`, `Access VLAN`), treat `Vlan1` with an IP and no `shutdown` as up while requiring explicit `no shutdown` on non-default SVIs (`Vlan2+`), and propagate peer-shutdown / peer-unpowered `Port Up = "0"` onto cabled switch ports.
  * `pkt_core.audit.validate_lab()` emits a `fail` finding (**`config-after-end`**) if any non-blank, non-`!` `<LINE>` follows `end` in `<RUNNINGCONFIG>`.

---

## 7. `<CLEAN_ACTIVITY>`, `<LOAD_INIT_TREE>`, and Activity State Hygiene

* **Behavior:** When `<INITIALSETUP>` parses cleanly (no `</NODE><NODE>` truncation), either `<CLEAN_ACTIVITY>true</CLEAN_ACTIVITY>` or `<LOAD_INIT_TREE>true</LOAD_INIT_TREE>` causes PT 9.0.1 to initialize the student workspace from embedded network block `[1]` (initial). Setting **both** to `false` opens the saved working state in block `[0]` (needed when opening pre-solved/in-progress `.pka` snapshots).
* **Additional hygiene when editing existing `.pka` templates:** Strip stale non-existent device entries from `<LOCKINGTREE>` and reset negative `<ACTIVITY COUNTDOWNLEFT>` values if present.
* **Tooling:** [`tools/activity.py`](../tools/activity.py) now provides `Activity.set_load_init_tree(flag)` alongside `Activity.set_clean_activity(flag)`.

---

## 8. Extended PT 9.0.1 `<COMPARISONS>` Grading Parity & DHCP Client Resolution

* **Symptoms & observed PT 9.0.1 behavior:**
  * Earlier releases extracted only basic interface IPs, VLANs, switchport modes, static routes, OSPF `Router ID`/`Auto Cost`/rubric networks, and BGP globals—missing NAT (`Ports/<iface>/NAT`, `NAT/Inside Source List/<acl>`), `Helper Address`, `Enable Secret`, `Trap Debug`, `Logging/Service timestamp log`/`debug`, `Security Password Min-Length`, `IP Domain Name`, `SysLog/Server Addresses/Address`, `User Names/<user>`, numbered & named `ACL/<id>`, IOS DHCP pools & `Excluded Addresses`, OSPF `Passive Interface` (`default`, per-port, and `no passive-interface`) and order-independent `Networks/RouteN`, `Parser View`, `NTP/NTP Server Information`, and IKE/IPSec VPN nodes.
  * **Cisco IOS `hash sha` default:** Under `crypto isakmp policy <n>`, Cisco IOS omits `hash sha` from `show running-config` because `SHA` is the default (`Encryption` defaults to `des`, `Authentication type` to `RSA Signature`, `Group` to `1`, `Lifetime` to `86400`). Requiring an explicit `hash` line falsely marked `Hash algorithm` missing.
  * **Parser View leading space:** PT 9.0.1 stores `Commands` `nodeValue` with its leading configuration-line space (e.g. `" commands exec include all ping"`).
  * **DHCP-enabled end devices (`PORT_DHCP_ENABLE=true`):** PT saves DHCP hosts with empty `<IP/>` and `<GATEWAY/>` in `.pka` snapshots and grades **Default Gateway** and **DNS Server** from the reachable DHCP pool (local router IOS pool, remote router pool via `ip helper-address`, or enabled `Server-PT` DHCP pool in the same L2 broadcast domain), while keeping `<ENGINE><GATEWAY>` strict precedence for static hosts (`PORT_DHCP_ENABLE=false`).
* **Fix & Safeguard:**
  * Expanded `pkt_core.grade` (`_extract_device_state`, `_extract_network_state`, `_lookup_actual_value`, `_category_for_path`, and `GradeReport.passed_items`) and `tools/scoring.derive_values()` with full parity across all of these families plus L2-scoped DHCP client gateway/DNS resolution.

---

## 9. XML 1.0 Control Bytes in `<ACTIVITY VALUE="...">` & Multi-Network `.pka` Scoping

* **Symptoms:**
  * PT 9.0.1 writes raw ASCII control bytes (`0x01`, `0x11`, `0x02`) inside `<ACTIVITY VALUE="...">` alongside `\x03` in `banner motd ^C` and NUL terminators in legacy files. Standard `xml.etree.ElementTree.fromstring()` calls in `pkt_core.builder.lab` (`parse_devices`, `harvest_modules`, `Lab.__init__`), `tools/audit_links.py`, `tools/check_layout.py`, `tools/repack_layout.py`, `tools/check_readability.py`, and `tools/scoring.py` crashed with `ParseError: not well-formed (invalid token)`.
  * `tools/audit_links.py` and `tools/check_readability.py` iterated `.iter("DEVICE")` / `.iter("LINK")` over the root `<PACKETTRACER5_ACTIVITY>`, mixing all three embedded `<PACKETTRACER5>` networks (`[0]`, `[1]`, `[2]`) and triple-counting cables/devices; `audit_links.parse_config()` also lacked indentation checks and did not stop at `end`.
* **Fix & Safeguard:**
  * Added `strip_xml10_invalid()` in `src/pkt_core/builder/lab.py` (removing XML-1.0-illegal control characters and lone surrogates solely for read-only ElementTree parsing) and wired it into `parse_devices()`, `harvest_modules()`, `Lab.__init__()`, `tools/audit_links.py`, `tools/repack_layout.py`, `tools/check_readability.py`, and `tools/scoring.py`.
  * Scoped `tools/audit_links.py` (`audit_xml`, `audit_file`, `_audit`) and `tools/check_readability.py` (`analyse`) to `network_index=0` (working network) on `.pka` activities, and updated `audit_links.parse_config()` to track line indentation and stop at `end`.

---

## 10. Activity Working-Network Updates, Surrogate-Safe Binary Fidelity, & `PktNode.__str__`

* **Symptoms:**
  * `tools/activity.py` decoded `.pka` payloads with strict UTF-8 and hardcoded `<PACKETTRACER5>`/`<PACKETTRACER5_ACTIVITY>` checks without attribute tolerance, failing on raw bytes inside `<ACTIVITY VALUE="...">` or IOS banners, and had no helper to replace working block `[0]` without overwriting initial block `[1]`.
  * `tools/repack_layout.py` decoded with `errors="replace"`, corrupting non-UTF-8 raw bytes when re-encoding.
  * `str(PktNode)` returned `""` for every `Device`, `Link`, `Port`, `Cable`, and `Lab` because `PktNode` inherits `pydantic.BaseModel.__str__` while storing its tree in `PrivateAttr`.
* **Fix & Safeguard:**
  * Updated [`tools/activity.py`](../tools/activity.py) with `Activity.set_working_network()`, `Activity.set_networks(..., working_xml=None)`, attribute-tolerant `<PACKETTRACER5\b[^>]*>` / `<PACKETTRACER5_ACTIVITY` matching, and `errors="surrogateescape"` across `tools/activity.py` and `tools/repack_layout.py`.
  * Added `PktNode.__str__` returning `repr(self)` in [`src/pkt_core/models/base.py`](../src/pkt_core/models/base.py).

