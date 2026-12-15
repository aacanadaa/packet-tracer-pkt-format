# pkt_core_native — optional Rust accelerator

<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<!-- SPDX-FileCopyrightText: 2026 pkt-core contributors -->

PyO3/Rust implementation of the three 128-bit block ciphers used by Packet Tracer containers (Twofish, Serpent, CAST-256), backing the `encrypt_block` interface in [`pkt_core.crypto.ciphers`](../../src/pkt_core/crypto/ciphers.py).

`pkt-core` does not require this module. Backend selection order is:

1. **Rust (`pkt_core_native`)** — fastest backend, and the only accelerated implementation of CAST-256 (`libgcrypt` omits it).
2. **libgcrypt** — used for Twofish and Serpent when installed.
3. **Pure Python (`pkt_core.crypto.ciphers_pure`)** — always available fallback and reference implementation.

CMAC, big-endian CTR, and Crypto++ EAX tag computation stay in Python and call into `encrypt_block`, so all three backends share one AEAD implementation.

## Ciphers and test vectors

| Cipher | Specification | Known-answer vectors |
| --- | --- | --- |
| Twofish | Schneier et al., "The Twofish Encryption Algorithm" (1998) | AES `ecb_tbl.txt` / `ecb_ival.txt` (Crypto++ `TestData/twofishv.dat`, Botan `block/twofish.vec`) |
| Serpent | Anderson, Biham, Knudsen, "Serpent" (1998) | AES-submission / NESSIE vectors (Crypto++ `TestData/serpentv.dat`) |
| CAST-256 | Adams & Gilchrist, RFC 2612 (1999) | RFC 2612 Appendix A (including `Kr_(0)`, `Km_(0)`, and `Q_0` intermediates) |

Serpent uses the standard bit-slice formulation without the optional IP/FP permutations, matching `libgcrypt`, Crypto++, Botan, and NESSIE.

## Building from source

Requires Rust 1.83+, Python 3.10+, and `maturin` (MSVC toolchain on Windows). `abi3-py310` produces one wheel compatible with CPython 3.10+.

```sh
# From native/pkt_core_native/
make test      # cargo test --no-default-features
make wheel     # maturin build --release -> dist/pkt_core_native-*.whl
make install   # build and pip install into the active environment
make bench     # run ../../tools/bench_crypto_backends.py
make clean
```

Or without `make`:

```sh
python3 -m pip install maturin
python3 -m maturin build --release --out dist
python3 -m pip install dist/pkt_core_native-*.whl
```

`cargo test` requires `--no-default-features` because the default `extension-module` feature tells PyO3 not to link `libpython`, which standalone test binaries need.

Verify registration after installing:

```sh
python3 - <<'PY'
from pkt_core.crypto import ciphers
print("backends:", ciphers.available_backends())
print("rust check:", ciphers.rust_check())
PY
```

## Python API

```python
import pkt_core_native

cipher = pkt_core_native.Cipher("twofish", key)  # 16/24/32-byte key
cipher.block_size            # 16
cipher.key_size              # len(key)
cipher.encrypt_block(block)  # 16 bytes -> 16 bytes
cipher.encrypt_blocks(data)  # bulk ECB over whole 16-byte blocks
pkt_core_native.available_ciphers()
pkt_core_native.version()
```

## Backend selection

`pkt_core.crypto.ciphers.get_cipher(name, key)` detects `pkt_core_native` lazily. Override backend selection in tests or benchmarks with environment variables:

```sh
PKT_CORE_BACKEND=rust    pytest tests/
PKT_CORE_BACKEND=pure    pytest tests/
PKT_CORE_BACKEND=gcrypt  pytest tests/
PKT_CORE_DISABLE_RUST=1  pytest tests/
```

## Testing

- `cargo test --no-default-features` runs the crate's KATs (including RFC 2612 Appendix A intermediate values for CAST-256 key scheduling).
- `tests/test_rust_backend.py` checks `pkt_core_native` against all KATs in `tests/test_ciphers.py`, 200 random key/plaintext pairs per cipher and key size against pure Python, and corpus container decoding.
- `tests/test_ciphers.py` checks `libgcrypt` and pure Python against the same KATs.

## Platform support

Prebuilt `abi3-py310` wheels are attached to GitHub Releases and indexed on the GitHub Pages PEP 503 index for Linux (`x86_64`, `aarch64`), macOS (`arm64`), and Windows (`x64`). (`publish = false` in `Cargo.toml` only disables crates.io publishing.)

CI tests the Rust crate on Linux (`ubuntu-latest`) and cross-checks the pure-Python `pkt_core` package across Linux, macOS, and Windows.

## License

GPL-3.0-or-later.
