# SPDX-License-Identifier: GPL-3.0-or-later
"""Fast, headless auto-grader for Cisco Packet Tracer ``.pka`` and ``.pkt`` submissions.

Grades a student's saved ``.pka`` activity (or ``.pkt`` topology) offline in
milliseconds without launching Packet Tracer:

1. **Embedded Activity Grading (``.pka``)**:
   A ``.pka`` file embeds three ``<PACKETTRACER5>`` networks:
   ``[0]`` the student's working/saved network, ``[1]`` the initial network,
   and ``[2]`` the solution/answer network, plus the ``<COMPARISONS>`` and
   ``<INITIALSETUP>`` assessment trees.
   :func:`grade_file` / :func:`grade_lab` evaluates the student's working
   network against both the ``<COMPARISONS>`` scoring tree and the answer
   network.

2. **Tamper-Proof Master Reference Grading (``--against master.pka``)**:
   Because a student could edit the embedded ``<ANSWERNETWORK>`` or
   ``<COMPARISONS>`` tree inside their own ``.pka`` before submitting, passing
   ``against=master_lab`` (or ``pkt grade student.pka --against master.pka``)
   evaluates the student's working network against the **instructor's**
   untouched scoring tree and answer network.

3. **``.pkt``-to-``.pkt`` Rubric Grading (``pkt grade student.pkt --against solution.pkt``)**:
   Derives a structured assessment rubric directly from ``solution.pkt``
   (devices, models, power state, cabled links, end-device IPv4/IPv6/gateway/DNS,
   IOS hostname, interfaces, VLANs, switchport modes, static routes, OSPF/BGP/EIGRP
   stanzas, and server DNS/DHCP/AAA services) and grades ``student.pkt`` against
   it item by item.

4. **Batch Parallel Grading (:func:`grade_batch`)**:
   Grades tens or hundreds of submissions concurrently and emits summary tables,
   JSON, or LMS/GitHub Classroom CSV gradebooks.
"""

from __future__ import annotations

from pkt_core.grade.evaluator import (
    grade_batch,
    grade_bytes,
    grade_file,
    grade_lab,
)
from pkt_core.grade.extractors import _extract_network_state
from pkt_core.grade.models import (
    DeviceScore,
    GradeItem,
    GradeReport,
    _strip_html_feedback,
)

__all__ = [
    "GradeItem",
    "DeviceScore",
    "GradeReport",
    "grade_lab",
    "grade_bytes",
    "grade_file",
    "grade_batch",
    "_extract_network_state",
    "_strip_html_feedback",
]
