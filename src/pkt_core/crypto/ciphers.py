"""Block-cipher backends: selection, acceleration and fallback.

The container needs exactly one primitive from the cipher: *encrypt a 16-byte
block*. Everything above this module (CMAC, CTR, EAX) is expressed purely in
terms of that oracle, so the backend is swappable.

Three backends are provided, tried in this order:

* **Rust** (:mod:`pkt_core_native`, optional) — the fastest path, built from
  ``native/pkt_core_native/`` with PyO3 + maturin.  Covers Twofish, Serpent and
  CAST-256.  It is a *pure accelerator*: importing :mod:`pkt_core` works fine
  when the module is absent, and the probe is lazy.
* **libgcrypt** — used when it covers the algorithm and Rust is unavailable,
  because it is roughly 100x faster than Python and a container run is
  CTR + CMAC over the whole payload (a 600 KB file is ~38k blocks).  It does
  **not** implement CAST-256.
* **Pure Python** (:mod:`pkt_core.crypto.ciphers_pure`) — the portable
  fallback, and the reference implementation every other backend is checked
  against.

The three are cross-checked against each other and against published
known-answer tests in ``tests/test_ciphers.py`` and
``tests/test_rust_backend.py``, so the fast path is not the unverified one.

The backend can be pinned per process with ``PKT_CORE_BACKEND`` — one of
``auto`` (default), ``rust``, ``gcrypt`` or ``pure`` — and the Rust module can
be masked out entirely with ``PKT_CORE_DISABLE_RUST=1`` (useful to prove the
portable path still works).  :func:`get_cipher` also accepts an explicit
``backend=`` keyword.

.. note::

   ``libgcrypt`` 1.12 **renumbered** its static cipher identifiers:
   ``SERPENT128/192/256`` are now ``304/305/306``, not ``12/13/14``, and
   ``TWOFISH128`` is ``303``. Hard-coding the historical values silently breaks
   those algorithms. This module therefore resolves names through
   ``gcry_cipher_map_name`` and never assumes a numeric id.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import threading
from typing import TYPE_CHECKING, Callable, Final, Literal, Protocol, runtime_checkable

from pkt_core.errors import UnsupportedCipherError

if TYPE_CHECKING:  # pragma: no cover - typing only; stub in typings/
    from pkt_core_native import Cipher as NativeCipher

__all__ = [
    "BLOCK_SIZE",
    "Backend",
    "BlockCipher",
    "LibgcryptCipher",
    "get_cipher",
    "encrypt_block",
    "available_ciphers",
    "available_backends",
    "cipher_available",
    "rust_available",
    "rust_check",
    "CIPHER_KEY_SIZES",
    # re-exported from the pure-Python backend
    "CIPHERS",
    "KEY_SIZES",
    "CipherRegistry",
    "Twofish",
    "Serpent",
    "CAST256",
]

#: A selectable block-cipher backend.  ``"auto"`` walks the preference order
#: Rust -> libgcrypt -> pure Python.
Backend = Literal["auto", "rust", "gcrypt", "pure"]

BLOCK_SIZE: Final[int] = 16

#: Permitted key sizes in bytes for each named cipher.
CIPHER_KEY_SIZES: Final[dict[str, tuple[int, ...]]] = {
    "twofish": (16, 24, 32),
    "serpent128": (16,),
    "serpent192": (24,),
    "serpent256": (32,),
    "cast256": (16, 20, 24, 28, 32),
    "aes": (16, 24, 32),
}

_GCRY_ECB: Final[int] = 1

#: Names ``libgcrypt`` may know, for the accelerated path.
_GCRY_NAMES: Final[tuple[str, ...]] = (
    "twofish",
    "serpent128",
    "serpent192",
    "serpent256",
    "aes",
)


def _as_bytes(buf: object, label: str) -> bytes:
    """Coerce ``bytes``/``bytearray``/``memoryview`` to ``bytes`` for FFI callers."""
    if isinstance(buf, bytes):
        return buf
    if isinstance(buf, (bytearray, memoryview)):
        return bytes(buf)
    raise TypeError(f"{label} must be bytes-like, got {type(buf).__name__}")


@runtime_checkable
class BlockCipher(Protocol):
    """Minimal interface required by :mod:`pkt_core.crypto.primitives`.

    Both backends implement this, so callers never need to know which one they
    were handed.
    """

    block_size: int
    key_size: int

    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt one block and return the ciphertext block."""
        ...


# --------------------------------------------------------------------------
# libgcrypt backend
# --------------------------------------------------------------------------
class _Libgcrypt:
    """Module-scoped ctypes binding to ``libgcrypt``.

    Used in ECB mode only, so no IV is involved here — EAX's nonce handling
    lives in :mod:`pkt_core.crypto.primitives`.
    """

    def __init__(self) -> None:
        self._lib = self._load()
        lib = self._lib
        lib.gcry_check_version.restype = ctypes.c_char_p
        lib.gcry_check_version(None)
        lib.gcry_cipher_map_name.restype = ctypes.c_int
        lib.gcry_cipher_map_name.argtypes = [ctypes.c_char_p]
        lib.gcry_cipher_open.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint,
        ]
        lib.gcry_cipher_open.restype = ctypes.c_int
        lib.gcry_cipher_close.argtypes = [ctypes.c_void_p]
        lib.gcry_cipher_close.restype = None
        lib.gcry_cipher_setkey.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.gcry_cipher_setkey.restype = ctypes.c_int
        lib.gcry_cipher_encrypt.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.gcry_cipher_encrypt.restype = ctypes.c_int

    @staticmethod
    def _load() -> ctypes.CDLL:
        candidates: list[str] = []
        found = ctypes.util.find_library("gcrypt")
        if found:
            candidates.append(found)
        for name in (
            "libgcrypt.so.20",
            "libgcrypt.so",
            "libgcrypt.20.dylib",
            "libgcrypt.dylib",
            "libgcrypt-20.dll",
            "libgcrypt.dll",
        ):
            if name not in candidates:
                candidates.append(name)
        for name in candidates:
            try:
                return ctypes.CDLL(name)
            except OSError:
                continue
        raise UnsupportedCipherError("libgcrypt not found (install libgcrypt20)")

    def algo_id(self, name: str) -> int:
        """Resolve a cipher name to this build's identifier (never hard-coded)."""
        try:
            encoded = name.encode("ascii")
        except UnicodeEncodeError:
            return 0
        return int(self._lib.gcry_cipher_map_name(encoded))

    def has(self, name: str) -> bool:
        return self.algo_id(name) != 0

    def open(self, name: str) -> ctypes.c_void_p:
        algo = self.algo_id(name)
        if algo == 0:
            raise UnsupportedCipherError(f"libgcrypt has no cipher named {name!r}")
        handle = ctypes.c_void_p()
        if self._lib.gcry_cipher_open(ctypes.byref(handle), algo, _GCRY_ECB, 0) != 0:
            raise UnsupportedCipherError(f"gcry_cipher_open failed for {name!r}")
        return handle

    def close(self, handle: ctypes.c_void_p) -> None:
        self._lib.gcry_cipher_close(handle)

    def setkey(self, handle: ctypes.c_void_p, key: bytes) -> None:
        if self._lib.gcry_cipher_setkey(handle, key, len(key)) != 0:
            raise UnsupportedCipherError(f"gcry_cipher_setkey rejected {len(key)}-byte key")

    def encrypt(self, handle: ctypes.c_void_p, block: bytes) -> bytes:
        out = ctypes.create_string_buffer(BLOCK_SIZE)
        if self._lib.gcry_cipher_encrypt(handle, out, BLOCK_SIZE, block, BLOCK_SIZE) != 0:
            raise UnsupportedCipherError("gcry_cipher_encrypt failed")
        return out.raw

    def encrypt_blocks(self, handle: ctypes.c_void_p, data: bytes) -> bytes:
        n = len(data)
        if n == 0:
            return b""
        out = ctypes.create_string_buffer(n)
        if self._lib.gcry_cipher_encrypt(handle, out, n, data, n) != 0:
            raise UnsupportedCipherError("gcry_cipher_encrypt failed")
        return out.raw


_LIB_LOCK: Final[threading.Lock] = threading.Lock()
_LIB_PROBED: bool = False
_LIB: _Libgcrypt | None = None


def _probe_libgcrypt() -> _Libgcrypt | None:
    global _LIB_PROBED, _LIB
    with _LIB_LOCK:
        if _LIB_PROBED:
            return _LIB
        try:
            lib: _Libgcrypt | None = _Libgcrypt()
        except UnsupportedCipherError:
            lib = None
        _LIB = lib
        _LIB_PROBED = True
        return lib


def _libgcrypt() -> _Libgcrypt | None:
    if _LIB_PROBED:
        return _LIB
    return _probe_libgcrypt()


class LibgcryptCipher:
    """A block cipher backed by ``libgcrypt`` in ECB mode."""

    block_size: int = BLOCK_SIZE
    #: Length of the key this instance was constructed with.
    key_size: int

    def __init__(self, name: str, key: bytes) -> None:
        self._handle: ctypes.c_void_p | None = None
        self._lib: _Libgcrypt | None = None
        if name not in _GCRY_NAMES:
            raise UnsupportedCipherError(f"{name!r} is not available in libgcrypt")
        lib = _libgcrypt()
        if lib is None or not lib.has(name):
            raise UnsupportedCipherError(f"{name!r} is not available in libgcrypt")
        key_bytes = _as_bytes(key, "key")
        if len(key_bytes) not in CIPHER_KEY_SIZES.get(name, ()):
            raise ValueError(f"{name} does not accept a {len(key_bytes)}-byte key")
        self._name = name
        self.key_size = len(key_bytes)
        handle = lib.open(name)
        try:
            lib.setkey(handle, key_bytes)
        except Exception:
            lib.close(handle)
            raise
        self._lib = lib
        self._handle = handle

    def close(self) -> None:
        """Release the underlying libgcrypt cipher handle (idempotent)."""
        handle = self._handle
        lib = self._lib
        if handle is not None and lib is not None:
            self._handle = None
            lib.close(handle)

    def __enter__(self) -> LibgcryptCipher:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # pragma: no cover - interpreter shutdown
            pass

    def encrypt_block(self, block: bytes) -> bytes:
        block_bytes = _as_bytes(block, "block")
        if len(block_bytes) != BLOCK_SIZE:
            raise ValueError(f"block must be {BLOCK_SIZE} bytes, got {len(block_bytes)}")
        if self._handle is None or self._lib is None:
            raise ValueError("cipher handle is closed")
        return self._lib.encrypt(self._handle, block_bytes)

    def encrypt_blocks(self, data: bytes) -> bytes:
        data_bytes = _as_bytes(data, "data")
        if len(data_bytes) % BLOCK_SIZE != 0:
            raise ValueError(
                f"input length must be a multiple of {BLOCK_SIZE} bytes, got {len(data_bytes)}"
            )
        if self._handle is None or self._lib is None:
            raise ValueError("cipher handle is closed")
        return self._lib.encrypt_blocks(self._handle, data_bytes)


# --------------------------------------------------------------------------
# Rust accelerator backend (optional)
# --------------------------------------------------------------------------
# ``pkt_core_native`` is a PyO3 extension built from native/pkt_core_native/.
# It is *optional*: probing is lazy (nothing happens at import time), a missing
# module is a silent fall-through to the next backend, and
# PKT_CORE_DISABLE_RUST=1 masks it even when it is installed.
_NATIVE_NAMES: Final[tuple[str, ...]] = (
    "twofish",
    "serpent128",
    "serpent192",
    "serpent256",
    "cast256",
)

_RUST_PROBED: bool = False
_RUST_CIPHER_CLS: Callable[..., NativeCipher] | None = None


def _rust_disabled_by_env() -> bool:
    raw = os.environ.get("PKT_CORE_DISABLE_RUST", "").strip().lower()
    return raw not in ("", "0", "false", "no", "off")


def _rust_cipher_class() -> Callable[..., NativeCipher] | None:
    """Lazily probe for the Rust accelerator's ``Cipher`` class.

    Returns ``None`` when the module is absent, unusable or masked out; the
    result (including failure) is cached, because this sits on the hot path.
    """
    global _RUST_PROBED, _RUST_CIPHER_CLS
    if _RUST_PROBED:
        return _RUST_CIPHER_CLS
    cipher_cls: Callable[..., NativeCipher] | None = None
    if not _rust_disabled_by_env():
        try:
            import pkt_core_native  # typed by typings/pkt_core_native.pyi
        except Exception:  # pragma: no cover - absent or broken extension
            cipher_cls = None
        else:
            cipher_cls = getattr(pkt_core_native, "Cipher", None)
    _RUST_CIPHER_CLS = cipher_cls
    _RUST_PROBED = True
    return cipher_cls


def _reset_rust_probe() -> None:
    """Forget the cached probe result (used by tests that toggle the module)."""
    global _RUST_PROBED, _RUST_CIPHER_CLS
    _RUST_PROBED = False
    _RUST_CIPHER_CLS = None


def rust_available() -> bool:
    """Whether the Rust accelerator module is importable and not disabled."""
    return _rust_cipher_class() is not None


def rust_check() -> dict[str, str] | None:
    """Self-check the accelerator against known-answer vectors.

    Returns ``None`` when the accelerator is unavailable, otherwise a mapping
    with the module ``version`` and one entry per cipher whose KAT passes
    (``"ok"``) — a cheap way to prove the fast path is the verified one.
    """
    if not rust_available():
        return None
    try:
        import pkt_core_native
    except Exception:  # pragma: no cover - probed a moment ago
        return None
    vectors: Final[dict[str, tuple[str, str, str]]] = {
        # name: (key, plaintext, ciphertext) from the published KATs
        "twofish": (
            "00" * 16,
            "00" * 16,
            "9F589F5CF6122C32B6BFEC2F2AE8C35A",
        ),
        "serpent128": (
            "80" + "00" * 15,
            "00" * 16,
            "264E5481EFF42A4606ABDA06C0BFDA3D",
        ),
        "cast256": (
            "2342bb9efa38542c0af75647f29f615d",
            "00" * 16,
            "c842a08972b43d20836c91d1b7530f6b",
        ),
    }
    report: dict[str, str] = {
        "version": str(getattr(pkt_core_native, "__version__", "unknown")),
    }
    for name, (key, pt, ct) in vectors.items():
        got = pkt_core_native.Cipher(name, bytes.fromhex(key)).encrypt_block(
            bytes.fromhex(pt)
        )
        report[name] = "ok" if got == bytes.fromhex(ct) else "MISMATCH"
    return report


def _rust_cipher(name: str, key: bytes) -> BlockCipher | None:
    """Return a Rust-backed cipher, or ``None`` if that path is unavailable."""
    if name not in _NATIVE_NAMES:
        return None
    cipher_cls = _rust_cipher_class()
    if cipher_cls is None:
        return None
    key_bytes = _as_bytes(key, "key")
    try:
        cipher: BlockCipher = cipher_cls(name, key_bytes)
    except (ValueError, TypeError):  # pragma: no cover - validated by caller
        return None
    return cipher


# --------------------------------------------------------------------------
# Pure-Python backend
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# Re-export the pure-Python implementation surface
# --------------------------------------------------------------------------
from pkt_core.crypto.ciphers_pure import (  # noqa: E402,F401
    CAST256,
    CIPHERS,
    KEY_SIZES,
    CipherRegistry,
    Serpent,
    Twofish,
)


def _pure_cipher(name: str, key: bytes) -> BlockCipher | None:
    """Return a pure-Python cipher, or ``None`` if this name is unsupported."""
    try:
        from pkt_core.crypto import ciphers_pure as pure
    except ImportError:  # pragma: no cover - optional module
        return None
    registry: dict[str, Callable[[bytes], BlockCipher]] | None = getattr(
        pure, "CIPHERS", None
    )
    if not registry or name not in registry:
        return None
    return registry[name](key)


def _gcrypt_cipher(name: str, key: bytes) -> BlockCipher | None:
    """Return a libgcrypt-backed cipher, or ``None`` if unavailable."""
    if name not in _GCRY_NAMES:
        return None
    try:
        return LibgcryptCipher(name, key)
    except UnsupportedCipherError:
        return None


def _resolve_backend(backend: str | None = None) -> str:
    """``backend`` if given, else ``PKT_CORE_BACKEND``, else ``"auto"`` (any case).

    Raises:
        ValueError: naming the unrecognised value and where it came from.
    """
    if backend is not None:
        source, value = "backend", backend
    else:
        source, value = "PKT_CORE_BACKEND", os.environ.get("PKT_CORE_BACKEND", "")
        if not value:
            return "auto"
    choice = value.strip().lower()
    if choice not in ("auto", "rust", "gcrypt", "pure"):
        raise ValueError(
            f"{source}={value!r} is not a known backend; expected auto, rust, gcrypt or pure"
        )
    return choice


def get_cipher(
    name: str,
    key: bytes,
    backend: Backend | None = None,
) -> BlockCipher:
    """Construct the named block cipher.

    Preference order: the **Rust** accelerator where it covers the algorithm,
    then **libgcrypt** where it covers it, then **pure Python** (portable, and
    the reference the other two are proven equal to).

    Args:
        name: ``"twofish"``, ``"serpent128"``, ``"serpent256"``, ``"cast256"``…
        key: 16/24/32-byte key.
        backend: Pin a specific backend — ``"rust"``, ``"gcrypt"`` or
            ``"pure"`` — instead of the ``"auto"`` preference order.  When
            ``None`` (default) the ``PKT_CORE_BACKEND`` environment variable is
            consulted, then ``"auto"``. Names are matched case-insensitively.

    Raises:
        UnsupportedCipherError: if no backend can provide the cipher.
        ValueError: if the key length is wrong for that cipher, or ``backend``
            is not a recognised name.
    """
    if name not in CIPHER_KEY_SIZES:
        raise UnsupportedCipherError(f"unknown cipher {name!r}")
    key_bytes = _as_bytes(key, "key")
    if len(key_bytes) not in CIPHER_KEY_SIZES[name]:
        raise ValueError(f"{name} does not accept a {len(key_bytes)}-byte key")

    choice = _resolve_backend(backend)

    # Accelerators first: this is on the hot path for every container
    # operation and the backends are proven byte-identical in the test suite.
    candidates: list[Callable[[str, bytes], BlockCipher | None]] = []
    if choice == "auto":
        candidates = [_rust_cipher, _gcrypt_cipher, _pure_cipher]
    elif choice == "rust":
        candidates = [_rust_cipher]
    elif choice == "gcrypt":
        candidates = [_gcrypt_cipher]
    else:
        candidates = [_pure_cipher]

    for make in candidates:
        impl = make(name, key_bytes)
        if impl is not None:
            return impl

    if choice == "rust":
        if not rust_available():
            detail = "the Rust accelerator (pkt_core_native) is not installed or is disabled"
        else:
            detail = f"the Rust accelerator does not implement {name!r}"
    elif choice == "gcrypt":
        if _libgcrypt() is None:
            detail = "libgcrypt is not available on this host"
        elif name not in _GCRY_NAMES:
            detail = f"libgcrypt has no {name!r}"
        else:
            detail = f"libgcrypt does not support {name!r} with a {len(key_bytes)}-byte key"
    elif choice == "pure":
        detail = f"no pure-Python implementation is registered for {name!r}"
    else:
        detail = (
            f"libgcrypt has no {name!r} (or rejected the {len(key_bytes)}-byte key), "
            "the Rust accelerator does not cover it or is not installed, "
            "and no pure-Python implementation is registered"
        )
    wanted = f"backend {choice!r} cannot provide" if choice != "auto" else "no backend can provide"
    raise UnsupportedCipherError(f"{wanted} cipher {name!r}: {detail}")


def encrypt_block(name: str, key: bytes, block: bytes) -> bytes:
    """One-shot convenience: encrypt a single block."""
    cipher = get_cipher(name, key)
    try:
        return cipher.encrypt_block(block)
    finally:
        close = getattr(cipher, "close", None)
        if callable(close):
            close()


def available_backends() -> list[str]:
    """Names of the backends this build can actually use.

    Always contains ``"pure"`` (it is in-tree); the others depend on the host —
    ``"rust"`` when ``pkt_core_native`` is installed and not disabled,
    ``"gcrypt"`` when ``libgcrypt`` loads.
    """
    backends: list[str] = []
    if rust_available():
        backends.append("rust")
    if _libgcrypt() is not None:
        backends.append("gcrypt")
    backends.append("pure")
    return backends


def cipher_available(name: str) -> bool:
    """Whether this build can actually provide the named cipher."""
    sizes = CIPHER_KEY_SIZES.get(name)
    if not sizes:
        return False
    try:
        cipher = get_cipher(name, b"\x00" * sizes[0])
    except (UnsupportedCipherError, ValueError):
        return False
    close = getattr(cipher, "close", None)
    if callable(close):
        close()
    return True


def available_ciphers() -> list[str]:
    """Names of every cipher this build can provide."""
    return [n for n in CIPHER_KEY_SIZES if cipher_available(n)]
