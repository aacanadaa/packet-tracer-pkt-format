# SPDX-License-Identifier: GPL-3.0-or-later
"""Locate the large generated artefacts that are kept out of the repository.

A few tests check the delivered JASDF enterprise labs (``JASDF_AEWC_JADGE.pkt``
and ``JASDF_AEWC_JADGE_standard.pkt``). They are too large to commit, so the
tests read them from the folder named by the ``ARTEFACT_DIR`` environment
variable. There is deliberately no default path. Every such test carries the
``artefact`` marker, which is deselected by default (see ``pyproject.toml``);
run them with ``ARTEFACT_DIR=<dir> python -m pytest tests/ -m artefact``.
"""
from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

import pytest

_env = os.environ.get("ARTEFACT_DIR", "").strip()
ARTEFACT_DIR: Path | None = Path(_env) if _env else None

UNSET_REASON = "set ARTEFACT_DIR to a folder containing JASDF_AEWC_JADGE.pkt"

_F = TypeVar("_F", bound=Callable[..., object])


def artefact_path(name: str) -> Path:
    """Return ``$ARTEFACT_DIR/name``, or skip the calling test if it is unavailable."""
    if ARTEFACT_DIR is None:
        pytest.skip(UNSET_REASON)
    path = ARTEFACT_DIR / name
    if not path.is_file():
        pytest.skip(f"artefact not present: {name} is not in ARTEFACT_DIR ({ARTEFACT_DIR})")
    return path


def requires_artefacts(*names: str) -> Callable[[_F], _F]:
    """Mark a test ``artefact`` and skip it unless every named file is in ``$ARTEFACT_DIR``."""
    if ARTEFACT_DIR is None:
        skip, reason = True, UNSET_REASON
    else:
        missing = [n for n in names if not (ARTEFACT_DIR / n).is_file()]
        skip = bool(missing)
        reason = f"artefact not present in ARTEFACT_DIR ({ARTEFACT_DIR}): {', '.join(missing)}"

    def decorate(fn: _F) -> _F:
        return pytest.mark.artefact(pytest.mark.skipif(skip, reason=reason)(fn))

    return decorate
