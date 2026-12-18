#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 aacanadaa
# This file is part of packet-tracer-pkt-format (GPL-3.0-or-later).
"""
activity.py -- author Packet Tracer *activity* files (`.pka`) programmatically:
instructions, activity password, permissions, feedback, and the initial / answer
networks.  Built on the pt9 codec.  Reverse-engineered from PT 9.0.1; see
../docs/ACTIVITY.md.

    from activity import Activity
    a = Activity("template.pka")
    a.set_instructions(["<h3>Task</h3><p>Configure R1…</p>"])
    a.set_password("hunter2")
    a.set_permissions(locked=True, noguest=True, component_list="Ip, Routing, Acl")
    a.set_networks(initial_xml=open("start.xml","rb").read(), answer_xml=open("done.xml","rb").read())
    a.save("mylab.pka")

The `.pka` root is `<PACKETTRACER5_ACTIVITY>` and embeds **three** `<PACKETTRACER5>`
documents: [0] working/current, [1] initial network, [2] answer network.
"""
import os
import re
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from pkt_core.codec.container import decode_bytes, encode  # noqa: E402
from pkt_core.xml.nodes import escape_xml_text  # noqa: E402

PKT = re.compile(r"<PACKETTRACER5\b[^>]*>.*?</PACKETTRACER5>", re.S)


def _escape_attr(value: str) -> str:
    return escape_xml_text(str(value)).replace('"', "&quot;")


def _escape_cdata(text: str) -> str:
    return str(text).replace("]]>", "]]]]><![CDATA[>")


class Activity:
    def __init__(self, template: str | os.PathLike[str] | bytes | None = None):
        if template is None:
            template = Path(__file__).resolve().parent / "activity_skeleton.xml"
        if isinstance(template, bytes):
            raw = template
        else:
            path_str = os.fspath(template)
            with open(path_str, "rb") as fh:
                raw = fh.read()
            if path_str.lower().endswith((".pka", ".pkt")):
                raw = decode_bytes(raw).xml
        self.xml = raw.decode("utf-8", "surrogateescape")
        if "<PACKETTRACER5_ACTIVITY" not in self.xml:
            raise ValueError("template is not an activity (no <PACKETTRACER5_ACTIVITY>)")
        if len(PKT.findall(self.xml)) < 3:
            raise ValueError("activity does not embed 3 networks")

    # ---- rewriting helpers -------------------------------------------------
    def _set_attr(self, tag, name, value):
        m = re.search(r"<%s\b[^>]*>" % tag, self.xml)
        if not m:
            return
        el = m.group(0)
        escaped = _escape_attr(value)
        if re.search(r'\b%s="[^"]*"' % name, el):
            el = re.sub(
                r'\b%s="[^"]*"' % name,
                lambda _m: '%s="%s"' % (name, escaped),
                el,
            )
        elif el.endswith("/>"):
            el = el[:-2] + ' %s="%s"/>' % (name, escaped)
        else:
            el = el[:-1] + ' %s="%s">' % (name, escaped)
        self.xml = self.xml[:m.start()] + el + self.xml[m.end():]

    def _set_text(self, tag, value):
        escaped = escape_xml_text(str(value))
        self.xml = re.sub(
            r"<%s(?:\s[^>]*)?>.*?</%s>" % (tag, tag),
            lambda _m: "<%s>%s</%s>" % (tag, escaped, tag),
            self.xml,
            count=1,
            flags=re.S,
        )

    # ---- public API --------------------------------------------------------
    def set_instructions(self, pages, enable_tab=False, layout=0, title=""):
        """pages: list of HTML strings (or a single string)."""
        if isinstance(pages, str):
            pages = [pages]
        escaped_title = _escape_attr(title)
        body = "".join(
            '<PAGE translate="true" tabify="%d" title="%s"><![CDATA[%s]]></PAGE>'
            % (i, escaped_title, _escape_cdata(html)) for i, html in enumerate(pages))
        new = '<INSTRUCTIONS enable_tab="%s" layout="%d">%s</INSTRUCTIONS>' % (
            "true" if enable_tab else "false", layout, body)
        self.xml = re.sub(
            r"<INSTRUCTIONS\b[^>]*>.*?</INSTRUCTIONS>",
            lambda _m: new,
            self.xml,
            count=1,
            flags=re.S,
        )

    def set_password(self, password: str) -> None:
        """Activity-Wizard password.

        Written as the PASS *attribute* of the <ACTIVITY> element
        (ACTIVITY/@PASS), which is where Packet Tracer keeps it.  Do not confuse
        this with <OPTIONS><PASS>: that is a *different* field and stays empty,
        so a naive reader such as pkt_core.models.LabOptions.password sees "".
        pkt_core.models.Lab.activity_password, which reads ACTIVITY/@PASS, gets
        the real value.
        """
        self._set_attr("ACTIVITY", "PASS", password)

    def set_timer(self, enabled=True, seconds=0):
        """Countdown timer: ENABLED yes/no, COUNTDOWNMS/TIMERTYPE."""
        self._set_attr("ACTIVITY", "ENABLED", "yes" if enabled else "no")
        self._set_attr("ACTIVITY", "TIMERTYPE", "1" if seconds else "0")
        self._set_attr("ACTIVITY", "COUNTDOWNMS", str(int(seconds) * 1000))

    def set_permissions(self, locked=None, noguest=None, component_list=None,
                        locking_enabled=None):
        """USER_PROFILE_LOCKED / USER_PROFILE_NOGUEST / COMPONENT_LIST / LOCKINGTREE."""
        if locked is not None:
            self._set_text("USER_PROFILE_LOCKED", "true" if locked else "false")
        if noguest is not None:
            self._set_text("USER_PROFILE_NOGUEST", "true" if noguest else "false")
        if component_list is not None:
            self._set_text("COMPONENT_LIST", component_list)
        if locking_enabled is not None:
            self._set_attr("LOCKINGTREE", "enabled", "yes" if locking_enabled else "no")

    def set_feedback(self, incomplete=None, complete=None):
        if incomplete is not None:
            self._set_text("OVERALL_INCOMPLETE_FEEDBACK", incomplete)
        if complete is not None:
            self._set_text("OVERALL_COMPLETE_FEEDBACK", complete)

    def set_unlock_percent(self, percent):
        self._set_text("UNLOCK_ASSESSMENT_ITEM_PERCENT", str(int(percent)))

    def set_clean_activity(self, flag):
        """Set ``<CLEAN_ACTIVITY>`` (`true` initializes workspace from block 1;
        `false` resumes block 0 when ``<LOAD_INIT_TREE>`` is also `false`)."""
        self._set_text("CLEAN_ACTIVITY", "true" if flag else "false")

    def set_load_init_tree(self, flag):
        """Set ``<LOAD_INIT_TREE>`` (`true` resets working state from block 1
        when ``<INITIALSETUP>`` parses cleanly; `false` resumes block 0)."""
        self._set_text("LOAD_INIT_TREE", "true" if flag else "false")

    def set_scoring_xml(self, initialsetup_xml, comparisons_xml):
        self.xml = re.sub(
            r"<INITIALSETUP>.*?</INITIALSETUP>",
            lambda _m: initialsetup_xml,
            self.xml,
            count=1,
            flags=re.S,
        )
        self.xml = re.sub(
            r"<COMPARISONS>.*?</COMPARISONS>",
            lambda _m: comparisons_xml,
            self.xml,
            count=1,
            flags=re.S,
        )

    def set_scoring(self, spec, shapes=None):
        """spec: list of device dicts, or an answer-network XML to derive from."""
        import scoring
        if isinstance(spec, (str, bytes)):
            spec = scoring.derive_from_network(spec)
        init, comp = scoring.build(spec, shapes=shapes)
        self.set_scoring_xml(init, comp)

    def set_networks(self, initial_xml=None, answer_xml=None, working_xml=None):
        """Replace embedded ``<PACKETTRACER5>`` network blocks.

        Each value is full ``<PACKETTRACER5>…</PACKETTRACER5>`` XML (bytes or
        str), e.g. produced by ``pkt_core.decode(some.pkt).xml``.  When
        ``initial_xml`` is passed without ``working_xml``, block 0 (working) is
        also updated to ``initial_xml`` to match how PT saves a fresh activity.
        Pass ``working_xml`` to set block 0 independently (e.g. when saving a
        completed or in-progress ``.pka`` snapshot).
        """
        blocks = list(PKT.finditer(self.xml))
        if initial_xml is not None:
            if isinstance(initial_xml, bytes):
                initial_xml = initial_xml.decode("utf-8", "surrogateescape")
            targets = (1,) if working_xml is not None else (1, 0)
            for idx in targets:
                b = blocks[idx]
                self.xml = self.xml[:b.start()] + initial_xml + self.xml[b.end():]
                blocks = list(PKT.finditer(self.xml))
        if working_xml is not None:
            if isinstance(working_xml, bytes):
                working_xml = working_xml.decode("utf-8", "surrogateescape")
            b = blocks[0]
            self.xml = self.xml[:b.start()] + working_xml + self.xml[b.end():]
            blocks = list(PKT.finditer(self.xml))
        if answer_xml is not None:
            if isinstance(answer_xml, bytes):
                answer_xml = answer_xml.decode("utf-8", "surrogateescape")
            b = blocks[2]
            self.xml = self.xml[:b.start()] + answer_xml + self.xml[b.end():]

    def set_working_network(self, working_xml):
        """Replace only the working/student network (block 0)."""
        self.set_networks(working_xml=working_xml)

    def save(self, path):
        encode(os.fspath(path), self.xml.encode("utf-8", "surrogateescape"), "pkt")


if __name__ == "__main__":
    print("activity.py: import Activity. See docs/ACTIVITY.md")
