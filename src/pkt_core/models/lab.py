"""Lab-level models: document root, network, options, clusters, IOS config."""

from __future__ import annotations

from html import unescape as _html_unescape
import re as _re
from typing import ClassVar, Iterator

from pydantic import PrivateAttr

from pkt_core.models.base import PktNode
from pkt_core.models.network import Device, Link
from pkt_core.models.schema import (
    ActivitySection,
    CanvasShape,
    EnvironmentOption,
    ScoringNode,
)
from pkt_core.xml.nodes import XmlDocument, XmlElement, XmlText, unescape_xml_text

__all__ = ["RunningConfig", "Cluster", "LabOptions", "Network", "Lab"]


class RunningConfig(PktNode):
    """Cisco IOS running configuration, stored as one ``<LINE>`` per line.

    Each line is exposed as :class:`bytes`, deliberately. Packet Tracer embeds
    raw control characters in config text - the IOS ``banner motd ^C...^C``
    delimiters are stored as literal ``\\x03`` - and decoding to ``str`` would
    either fail or silently normalise exactly the bytes we guarantee to keep.
    """

    _claimed: ClassVar[frozenset[str]] = frozenset({"LINE"})

    @property
    def lines(self) -> list[bytes]:
        """Config lines as raw bytes, in document order."""
        out: list[bytes] = []
        for line in self._children("LINE"):
            parts = [
                c.data if isinstance(c, XmlText) else c.to_bytes()
                for c in line.children
            ]
            out.append(b"".join(parts))
        return out

    @property
    def text(self) -> str:
        """Lossy UTF-8 rendering with XML entities unescaped. Read-only; never used when writing."""
        return unescape_xml_text(b"\n".join(self.lines).decode("utf-8", "replace"))

    def iter_lines(self) -> Iterator[bytes]:
        return iter(self.lines)


class Cluster(PktNode):
    """A canvas grouping (clustering) in the topology view."""

    _claimed: ClassVar[frozenset[str]] = frozenset(
        {"NAME", "CLUSTERID", "CLUSTER_BG_IMAGE", "CLUSTER_EMBEDDED_BG_IMAGE",
         "CLUSTER_ICON_IMAGE", "TILED_BG"}
    )

    @property
    def name(self) -> str:
        return self._text("NAME")

    @property
    def cluster_id(self) -> str:
        """e.g. ``1-1`` for the root cluster."""
        return self._text("CLUSTERID")

    @property
    def tiled_background(self) -> bool:
        return self._bool("TILED_BG")


class LabOptions(PktNode):
    """User-interface and display options for the workspace."""

    _claimed: ClassVar[frozenset[str]] = frozenset(
        {
            "LANGUAGE", "ANIMATION", "LOGICALALIGN", "PHYSICALALIGN", "SOUND",
            "TELEPHONESOUND", "DOCK", "LOGGING", "PASS", "CONFIGPATH",
            "MODELSHOWN", "LINKLIGHTSSHOWN", "PORTSHOWN", "BACKGROUNDS",
            "HIDEPHYSICAL", "HIDEATTRIBUTES", "HIDECONFIG",
            "HIDECONFIGOFROUTERANDSWITCH", "HIDECLIOFROUTERANDSWITCH",
            "HIDESERVICES",
        }
    )

    @property
    def language(self) -> str:
        return self._text("LANGUAGE")

    @property
    def animation(self) -> bool:
        return self._bool("ANIMATION")

    @property
    def sound(self) -> bool:
        return self._bool("SOUND")

    @property
    def show_link_lights(self) -> bool:
        return self._bool("LINKLIGHTSSHOWN")

    @property
    def show_ports(self) -> bool:
        return self._bool("PORTSHOWN")

    @property
    def config_path(self) -> str:
        return self._text("CONFIGPATH")

    @property
    def password(self) -> str:
        """Activity-wizard password, if set (``<PASS>``)."""
        return self._text("PASS")


class Network(PktNode):
    """The ``<NETWORK>`` block: every device and every link."""

    _claimed: ClassVar[frozenset[str]] = frozenset({"DEVICES", "LINKS"})

    @property
    def devices(self) -> list[Device]:
        node = self._el.find("DEVICES")
        return [Device.from_element(d) for d in node.find_all("DEVICE")] if node is not None else []

    @property
    def links(self) -> list[Link]:
        node = self._el.find("LINKS")
        return [Link.from_element(link) for link in node.find_all("LINK")] if node is not None else []

    @property
    def device_count(self) -> int:
        return len(self.devices)

    @property
    def link_count(self) -> int:
        return len(self.links)

    def device_named(self, name: str) -> Device | None:
        for dev in self.devices:
            if dev.name == name:
                return dev
        return None

    def device_by_ref(self, ref: str) -> Device | None:
        """Resolve a device by ``<SAVE_REF_ID>`` or workspace ``<DEV_ADDR>`` / ``<MEM_ADDR>``."""
        want = ref.strip()
        if not want:
            return None
        devs = self.devices
        for dev in devs:
            if dev.save_ref_id == want:
                return dev
        for dev in devs:
            if dev.dev_addr == want:
                return dev
            ws = dev.workspace
            if ws is not None and ws.mem_addr == want:
                return dev
        return None

    def resolve_link(self, link: Link) -> tuple[Device | None, str, Device | None, str]:
        """Resolve a :class:`Link` to ``(from_device, from_port, to_device, to_port)``."""
        cable = link.cable
        if cable is None:
            return (None, "", None, "")
        from_dev = self.device_by_ref(cable.from_ref) or self.device_by_ref(
            cable.from_device_addr
        )
        to_dev = self.device_by_ref(cable.to_ref) or self.device_by_ref(
            cable.to_device_addr
        )
        ports = cable.ports
        from_port = ports[0] if len(ports) >= 1 else ""
        to_port = ports[1] if len(ports) >= 2 else ""
        return (from_dev, from_port, to_dev, to_port)

    def neighbors(self, device: Device | str) -> list[tuple[str, Device, str]]:
        """Return ``(local_port, peer_device, peer_port)`` tuples for links touching ``device``."""
        target = device if isinstance(device, Device) else self.device_named(device)
        if target is None:
            return []
        out: list[tuple[str, Device, str]] = []
        for link in self.links:
            a, ap, b, bp = self.resolve_link(link)
            if a == target and b is not None:
                out.append((ap, b, bp))
            if b == target and a is not None and not (a == target and ap == bp):
                out.append((bp, a, ap))
        return out


class Lab(PktNode):
    """A Packet Tracer document.

    This is the entry point: it wraps the parsed document and exposes the
    entities worth typing, while leaving everything else in ``extra_fields``
    and preserving the original bytes.
    """

    _claimed: ClassVar[frozenset[str]] = frozenset(
        {
            "VERSION", "NETWORK", "OPTIONS", "CLUSTERS", "SCRIPT_MODULE",
            "PIXMAPBANK", "MOVIEBANK", "SCENARIOSET", "PHYSICALWORKSPACE",
        }
    )

    _doc: XmlDocument = PrivateAttr()

    def __init__(self, doc: XmlDocument) -> None:
        super().__init__()
        self._el = doc.root
        self._doc = doc

    @classmethod
    def from_bytes(cls, data: bytes) -> "Lab":
        from pkt_core.xml import parse_xml_bytes

        return cls(parse_xml_bytes(data))

    @property
    def document(self) -> XmlDocument:
        return self._doc

    @property
    def version(self) -> str:
        """Packet Tracer build that wrote the file, e.g. ``7.3.1.0362``.

        This is what pins the container family: below ``5.3.3`` the file uses
        the legacy container.
        """
        return self._text("VERSION")

    @property
    def is_activity(self) -> bool:
        """True for scored ``.pka`` activities (root ``*_ACTIVITY``)."""
        return self._doc.root_tag.upper().endswith("_ACTIVITY")

    @property
    def network(self) -> Network | None:
        """The ``<NETWORK>`` block.

        Scored activities wrap the actual network in a nested
        ``<PACKETTRACER5>`` document, so a direct-child lookup is not enough:
        without descending, an activity reports zero devices. The first
        ``NETWORK`` found depth-first wins, which is the nested document's.
        """
        node = self._el.find("NETWORK")
        if node is None:
            for desc in self._el.iter_elements():
                if desc.tag == "NETWORK":
                    node = desc
                    break
        return Network.from_element(node) if node is not None else None

    def _content_root(self) -> XmlElement:
        """Return the ``<PACKETTRACER5>`` element holding lab data.

        For plain ``.pkt`` files this is the document root itself; for ``.pka``
        activities (``<PACKETTRACER5_ACTIVITY>``) it resolves the nested
        ``<PACKETTRACER5>`` document if present.
        """
        if self._el.tag == "PACKETTRACER5":
            return self._el
        for desc in self._el.iter_elements():
            if desc.tag == "PACKETTRACER5":
                return desc
        return self._el

    def _find_lab_section(self, tag: str) -> XmlElement | None:
        node = self._el.find(tag)
        if node is not None:
            return node
        content = self._content_root()
        if content is not self._el:
            return content.find(tag)
        return None

    @property
    def options(self) -> LabOptions | None:
        node = self._find_lab_section("OPTIONS")
        return LabOptions.from_element(node) if node is not None else None

    @property
    def clusters(self) -> list[Cluster]:
        node = self._find_lab_section("CLUSTERS")
        if node is None:
            return []
        out: list[Cluster] = []
        for tag in ("ROOTCLUSTER", "CLUSTER"):
            out.extend(Cluster.from_element(c) for c in node.find_all(tag))
        return out

    # -- convenience over Network -----------------------------------------
    @property
    def devices(self) -> list[Device]:
        net = self.network
        return net.devices if net is not None else []

    @property
    def links(self) -> list[Link]:
        net = self.network
        return net.links if net is not None else []

    def device_named(self, name: str) -> Device | None:
        net = self.network
        return net.device_named(name) if net is not None else None

    def device_by_ref(self, ref: str) -> Device | None:
        net = self.network
        return net.device_by_ref(ref) if net is not None else None

    def resolve_link(self, link: Link) -> tuple[Device | None, str, Device | None, str]:
        net = self.network
        return net.resolve_link(link) if net is not None else (None, "", None, "")

    def neighbors(self, device: Device | str) -> list[tuple[str, Device, str]]:
        net = self.network
        return net.neighbors(device) if net is not None else []

    # -- extended schema families -----------------------------------------
    @property
    def canvas_shapes(self) -> list[CanvasShape]:
        """Drawing primitives across LINES / RECTANGLES / ELLIPSES / POLYGONS."""
        out: list[CanvasShape] = []
        for tag in ("LINES", "RECTANGLES", "ELLIPSES", "POLYGONS", "GEOVIEW_GRAPHICSITEMS"):
            node = self._find_lab_section(tag)
            if node is None:
                continue
            out.extend(
                CanvasShape.from_element(c)
                for c in node.children
                if isinstance(c, XmlElement)
            )
        return out

    @property
    def environment_options(self) -> list[EnvironmentOption]:
        """IoT/simulation environment option list.

        Matches only ``ENVIRONMENT_OPTION`` (the item), never the
        ``ENVIRONMENT_OPTIONS`` container it lives in, and scopes to the
        active lab content root so 3-network ``.pka`` activities are not
        triple-counted.
        """
        out: list[EnvironmentOption] = []
        seen: set[int] = set()
        roots: list[XmlElement] = []
        direct = self._el.find("ENVIRONMENT_OPTIONS")
        if direct is not None:
            roots.append(direct)
        content = self._content_root()
        roots.append(content)
        for root in roots:
            for node in root.iter_elements():
                if node.tag == "ENVIRONMENT_OPTION" and id(node) not in seen:
                    seen.add(id(node))
                    out.append(EnvironmentOption.from_element(node))
        return out

    @property
    def activity_sections(self) -> list[ActivitySection]:
        """Named sections of a scored activity (absent in plain labs).

        Scored activities do not keep these as root children: ``COMPARISONS``,
        ``INITIALSETUP`` and ``LOCKINGTREE`` sit at the root, but
        ``INSTRUCTIONS``, ``INSTRUCTION_DIALOG``, ``USER_NOTES`` and
        ``VARIABLE_MANAGER`` are nested inside ``<ACTIVITY>``. A direct-child
        lookup therefore reports an activity with no instructions at all.
        """
        wanted = (
            "COMPARISONS", "INITIALSETUP", "LOCKINGTREE",
            "INSTRUCTIONS", "INSTRUCTION_DIALOG", "USER_NOTES", "VARIABLE_MANAGER",
        )
        out: list[ActivitySection] = []
        seen: set[int] = set()
        for tag in wanted:
            node = self._el.find(tag)
            if node is None:
                for desc in self._el.iter_elements():
                    if desc.tag == tag:
                        node = desc
                        break
            if node is not None and id(node) not in seen:
                seen.add(id(node))
                out.append(ActivitySection.from_element(node))
        return out

    @property
    def activity_password(self) -> str:
        """The activity-wizard password.

        Stored as the ``PASS`` **attribute** of ``<ACTIVITY>``, not as an
        ``<OPTIONS><PASS>`` element - reading the element finds nothing even
        when a password is set.
        """
        node = self._el.find("ACTIVITY")
        if node is None:
            return ""
        return node.get("PASS") or ""

    @property
    def scoring_tree(self) -> list[ScoringNode]:
        """Root nodes of the activity grading tree (``<COMPARISONS>``)."""
        for section in self.activity_sections:
            if section.tag == "COMPARISONS":
                return section.nodes
        return []

    @property
    def initial_scoring_tree(self) -> list[ScoringNode]:
        """Root nodes of the activity initial setup tree (``<INITIALSETUP>``)."""
        for section in self.activity_sections:
            if section.tag == "INITIALSETUP":
                return section.nodes
        return []

    @property
    def embedded_networks(self) -> list[Network]:
        """All ``<NETWORK>`` blocks embedded in the document.

        A plain ``.pkt`` file returns a 1-element list. A ``.pka`` activity
        embeds three ``<PACKETTRACER5>`` blocks in order:
        ``[0]`` working/student network, ``[1]`` initial network, and
        ``[2]`` answer network.
        """
        if not self.is_activity:
            net = self.network
            return [net] if net is not None else []
        out: list[Network] = []
        for pkt in self._el.find_all("PACKETTRACER5"):
            net_el = pkt.find("NETWORK")
            if net_el is not None:
                out.append(Network.from_element(net_el))
        return out

    @property
    def working_network(self) -> Network | None:
        """The current/working ``<NETWORK>`` (index 0 in a ``.pka``, or the sole network in a ``.pkt``)."""
        nets = self.embedded_networks
        return nets[0] if nets else self.network

    @property
    def initial_network(self) -> Network | None:
        """The initial/reset ``<NETWORK>`` of a ``.pka`` activity (index 1), or ``None``."""
        nets = self.embedded_networks
        return nets[1] if len(nets) >= 2 else None

    @property
    def answer_network(self) -> Network | None:
        """The solution/answer ``<NETWORK>`` of a ``.pka`` activity (index 2), or ``None``."""
        nets = self.embedded_networks
        return nets[2] if len(nets) >= 3 else None

    def _embedded_pkt_lab(self, index: int) -> "Lab | None":
        if not self.is_activity:
            return None
        pkts = self._el.find_all("PACKETTRACER5")
        if index < 0 or index >= len(pkts):
            return None
        target = pkts[index]
        raw = target.raw if (target.raw is not None and not target.dirty) else target.to_bytes()
        doc = XmlDocument(data=raw, root_start=0, _root=target, _end=len(raw))
        return Lab(doc)

    @property
    def working_lab(self) -> "Lab":
        """A :class:`Lab` view over the working network (block 0 in ``.pka``, or ``self`` in ``.pkt``)."""
        sub = self._embedded_pkt_lab(0)
        return sub if sub is not None else self

    @property
    def initial_lab(self) -> "Lab | None":
        """A :class:`Lab` view over the initial network (block 1 in ``.pka``), or ``None``."""
        return self._embedded_pkt_lab(1)

    @property
    def answer_lab(self) -> "Lab | None":
        """A :class:`Lab` view over the answer network (block 2 in ``.pka``), or ``None``."""
        return self._embedded_pkt_lab(2)

    @property
    def instructions_html(self) -> list[str]:
        """Raw HTML pages from ``<ACTIVITY><INSTRUCTIONS>`` or root ``<INSTRUCTIONS>`` (empty for plain ``.pkt``)."""
        act = self._el.find("ACTIVITY")
        instr = act.find("INSTRUCTIONS") if act is not None else None
        if instr is None:
            instr = self._el.find("INSTRUCTIONS")
        if instr is None:
            return []

        def _inner_html(el: XmlElement) -> str:
            has_elem_children = any(isinstance(c, XmlElement) for c in el.children)
            raw = b"".join(
                c.to_bytes() if isinstance(c, XmlElement) else c.data for c in el.children
            ).decode("utf-8", "replace")
            s = raw.strip()
            if s.startswith("<![CDATA[") and s.endswith("]]>"):
                return s[9:-3].replace("]]><![CDATA[", "")
            if not has_elem_children and "&" in raw and ("&lt;" in raw or "&gt;" in raw):
                return unescape_xml_text(raw)
            return raw

        pages = [h for p in instr.find_all("PAGE") if (h := _inner_html(p)).strip()]
        if pages:
            return pages
        txt = _inner_html(instr)
        return [txt] if txt.strip() else []

    @property
    def instructions_text(self) -> str:
        """Plain-text rendering of the activity instructions HTML."""
        rendered: list[str] = []
        for html_block in self.instructions_html:
            text = _re.sub(r"<style\b[^>]*>.*?</style>", "", html_block, flags=_re.S | _re.I)
            text = _re.sub(r"<script\b[^>]*>.*?</script>", "", text, flags=_re.S | _re.I)
            text = _re.sub(r"<br\s*/?>", "\n", text, flags=_re.I)
            text = _re.sub(r"</(?:p|div|tr|h[1-6]|li)>", "\n", text, flags=_re.I)
            text = _re.sub(r"<(?:td|th)\b[^>]*>", " | ", text, flags=_re.I)
            text = _re.sub(r"<[^>]+>", "", text)
            text = _html_unescape(text)
            lines = [ln.strip() for ln in text.splitlines()]
            cleaned = "\n".join(ln for ln in lines if ln)
            if cleaned:
                rendered.append(cleaned)
        return "\n\n".join(rendered)

    @property
    def complete_feedback(self) -> str:
        """Overall completion feedback message (``<OVERALL_COMPLETE_FEEDBACK>``)."""
        return self._text("OVERALL_COMPLETE_FEEDBACK")

    @property
    def incomplete_feedback(self) -> str:
        """Overall incomplete feedback message (``<OVERALL_INCOMPLETE_FEEDBACK>``)."""
        return self._text("OVERALL_INCOMPLETE_FEEDBACK")

    @property
    def component_list(self) -> tuple[str, ...]:
        """Graded component categories from ``<COMPONENT_LIST>``."""
        raw = self._text("COMPONENT_LIST")
        if not raw:
            return ()
        return tuple(part.strip() for part in raw.split(",") if part.strip())

    def set_activity_password(self, value: str) -> None:
        """Set the activity-wizard password (``<ACTIVITY PASS="...">``)."""
        node = self._el.find("ACTIVITY")
        if node is None:
            node = XmlElement(name=b"ACTIVITY")
            self._el.append(node)
        node.set("PASS", value)
        self._el._dirty = True

    # -- serialization ----------------------------------------------------
    def to_xml(self) -> bytes:
        """Serialise the whole document; unmodified documents are byte-exact."""
        return self._doc.to_bytes()

    def summary(self) -> dict[str, object]:
        """Compact, JSON-friendly overview - handy for ``pkt info`` and diffs."""
        net = self.network
        return {
            "root_tag": self._doc.root_tag,
            "version": self.version,
            "is_activity": self.is_activity,
            "devices": net.device_count if net else 0,
            "links": net.link_count if net else 0,
            "clusters": len(self.clusters),
        }
