// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 pkt-core contributors
//
// pkt_core_native — optional Rust accelerator for pkt-core's crypto hot path.
//
// It implements the three 128-bit block ciphers Packet Tracer uses (Twofish,
// Serpent, CAST-256) in ECB / encrypt-only form, mirroring the seam of
// `pkt_core.crypto.ciphers.BlockCipher`.  Everything above this module (CMAC,
// CTR, the Crypto++ EAX variant) stays in Python and only calls
// `encrypt_block`, so the backend is a drop-in third choice behind libgcrypt
// and the pure-Python implementation.
//
// The Python package must import cleanly when this module is absent; it is a
// pure accelerator, never a requirement.

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes};

mod cast256;
mod cast_tables;
mod serpent;
mod twofish;

const BLOCK_SIZE: usize = 16;

/// Cipher names accepted by :func:`Cipher` — the registry names of
/// ``pkt_core.crypto.ciphers`` (minus ``aes``, which this crate does not
/// implement; libgcrypt still covers it).
const NAMES: [&str; 5] = [
    "twofish",
    "serpent128",
    "serpent192",
    "serpent256",
    "cast256",
];

enum Impl {
    Twofish(twofish::Twofish),
    Serpent(serpent::Serpent),
    Cast256(cast256::Cast256),
}

const TAG0_BLOCK: [u8; BLOCK_SIZE] = [0u8; BLOCK_SIZE];
const TAG1_BLOCK: [u8; BLOCK_SIZE] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const TAG2_BLOCK: [u8; BLOCK_SIZE] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

#[inline]
fn xor_block(a: [u8; BLOCK_SIZE], b: [u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
    (u128::from_be_bytes(a) ^ u128::from_be_bytes(b)).to_be_bytes()
}

#[inline]
fn gf_double(block: [u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
    let msb = (block[0] & 0x80) != 0;
    let mut doubled = u128::from_be_bytes(block) << 1;
    if msb {
        doubled ^= 0x87;
    }
    doubled.to_be_bytes()
}

#[inline]
fn ct_eq_16(a: &[u8; BLOCK_SIZE], b: &[u8; BLOCK_SIZE]) -> bool {
    let mut diff = 0u8;
    for i in 0..BLOCK_SIZE {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

impl Impl {
    #[inline]
    fn encrypt_block(&self, block: &[u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
        match self {
            Impl::Twofish(c) => c.encrypt_block(block),
            Impl::Serpent(c) => c.encrypt_block(block),
            Impl::Cast256(c) => c.encrypt_block(block),
        }
    }

    fn key_size(&self) -> usize {
        match self {
            Impl::Twofish(c) => c.key_size(),
            Impl::Serpent(c) => c.key_size(),
            Impl::Cast256(c) => c.key_size(),
        }
    }

    fn decrypt_block(&self, block: &[u8; BLOCK_SIZE]) -> Option<[u8; BLOCK_SIZE]> {
        match self {
            Impl::Cast256(c) => Some(c.decrypt_block(block)),
            _ => None,
        }
    }

    fn cast256_schedule(&self) -> Option<([[u32; 4]; 12], [[u32; 4]; 12])> {
        match self {
            Impl::Cast256(c) => Some(c.schedule()),
            _ => None,
        }
    }

    fn cast256_quad_round(
        &self,
        state: [u32; 4],
        index: usize,
        forward: bool,
    ) -> Option<[u32; 4]> {
        match self {
            Impl::Cast256(c) => Some(c.quad_round(state, index, forward)),
            _ => None,
        }
    }

    fn cmac_subkeys(&self) -> ([u8; BLOCK_SIZE], [u8; BLOCK_SIZE]) {
        let zero = self.encrypt_block(&TAG0_BLOCK);
        let k1 = gf_double(zero);
        let k2 = gf_double(k1);
        (k1, k2)
    }

    fn cmac_with_prefix(
        &self,
        prefix: Option<&[u8; BLOCK_SIZE]>,
        msg: &[u8],
        subkeys: ([u8; BLOCK_SIZE], [u8; BLOCK_SIZE]),
    ) -> [u8; BLOCK_SIZE] {
        let (k1, k2) = subkeys;
        let mut state = [0u8; BLOCK_SIZE];

        if let Some(p) = prefix {
            if msg.is_empty() {
                return self.encrypt_block(&xor_block(*p, k1));
            }
            state = self.encrypt_block(p);
        } else if msg.is_empty() {
            let mut pad = [0u8; BLOCK_SIZE];
            pad[0] = 0x80;
            return self.encrypt_block(&xor_block(pad, k2));
        }

        let mut chunks = msg.chunks_exact(BLOCK_SIZE);
        let rem = chunks.remainder();
        if rem.is_empty() {
            let n_chunks = msg.len() / BLOCK_SIZE;
            for chunk in chunks.by_ref().take(n_chunks - 1) {
                let blk: &[u8; BLOCK_SIZE] = chunk.try_into().unwrap();
                state = self.encrypt_block(&xor_block(state, *blk));
            }
            let last_chunk: &[u8; BLOCK_SIZE] = chunks.next().unwrap().try_into().unwrap();
            let last = xor_block(*last_chunk, k1);
            self.encrypt_block(&xor_block(state, last))
        } else {
            for chunk in chunks {
                let blk: &[u8; BLOCK_SIZE] = chunk.try_into().unwrap();
                state = self.encrypt_block(&xor_block(state, *blk));
            }
            let mut pad = [0u8; BLOCK_SIZE];
            pad[..rem.len()].copy_from_slice(rem);
            pad[rem.len()] = 0x80;
            let last = xor_block(pad, k2);
            self.encrypt_block(&xor_block(state, last))
        }
    }

    fn ctr_crypt_into(&self, nonce: &[u8; BLOCK_SIZE], data: &[u8], out: &mut [u8]) {
        debug_assert_eq!(data.len(), out.len());
        let mut counter = u128::from_be_bytes(*nonce);
        let mut in_chunks = data.chunks_exact(BLOCK_SIZE);
        let mut out_chunks = out.chunks_exact_mut(BLOCK_SIZE);
        for (src, dst) in in_chunks.by_ref().zip(out_chunks.by_ref()) {
            let ks = self.encrypt_block(&counter.to_be_bytes());
            for i in 0..BLOCK_SIZE {
                dst[i] = src[i] ^ ks[i];
            }
            counter = counter.wrapping_add(1);
        }
        let rem_in = in_chunks.remainder();
        if !rem_in.is_empty() {
            let ks = self.encrypt_block(&counter.to_be_bytes());
            let rem_out = out_chunks.into_remainder();
            for i in 0..rem_in.len() {
                rem_out[i] = rem_in[i] ^ ks[i];
            }
        }
    }

    fn eax_nonce(
        &self,
        iv: &[u8],
        subkeys: ([u8; BLOCK_SIZE], [u8; BLOCK_SIZE]),
    ) -> [u8; BLOCK_SIZE] {
        self.cmac_with_prefix(Some(&TAG0_BLOCK), iv, subkeys)
    }

    fn eax_tag(
        &self,
        nonce: [u8; BLOCK_SIZE],
        body: &[u8],
        subkeys: ([u8; BLOCK_SIZE], [u8; BLOCK_SIZE]),
    ) -> [u8; BLOCK_SIZE] {
        let m1 = self.cmac_with_prefix(Some(&TAG2_BLOCK), body, subkeys);
        let m2 = self.cmac_with_prefix(None, &TAG1_BLOCK, subkeys);
        xor_block(xor_block(nonce, m1), m2)
    }
}

/// A keyed block cipher: 16 bytes in, 16 bytes out (ECB, encrypt only), plus
/// native CMAC, CTR and Crypto++ EAX acceleration over the same key schedule.
///
/// The attribute surface matches ``pkt_core.crypto.ciphers.BlockCipher``:
/// ``block_size``, ``key_size`` and ``encrypt_block(block) -> bytes``.
#[pyclass(name = "Cipher", module = "pkt_core_native")]
struct PyCipher {
    inner: Impl,
    name: String,
}

fn key_size_error(name: &str, len: usize) -> PyErr {
    PyValueError::new_err(format!("{name} rejected a {len}-byte key"))
}

impl PyCipher {
    fn build(name: &str, key: &[u8]) -> PyResult<Self> {
        let inner = match name {
            "twofish" => {
                if !matches!(key.len(), 16 | 24 | 32) {
                    return Err(key_size_error(name, key.len()));
                }
                Impl::Twofish(twofish::Twofish::new(key).map_err(PyValueError::new_err)?)
            }
            "serpent128" | "serpent192" | "serpent256" => {
                let expected = match name {
                    "serpent128" => 16,
                    "serpent192" => 24,
                    _ => 32,
                };
                if key.len() != expected {
                    return Err(key_size_error(name, key.len()));
                }
                Impl::Serpent(serpent::Serpent::new(key).map_err(PyValueError::new_err)?)
            }
            "cast256" => {
                if !(16..=32).contains(&key.len()) || key.len() % 4 != 0 {
                    return Err(key_size_error(name, key.len()));
                }
                Impl::Cast256(cast256::Cast256::new(key).map_err(PyValueError::new_err)?)
            }
            other => {
                return Err(PyValueError::new_err(format!(
                    "pkt_core_native has no cipher named {other:?}; known: {NAMES:?}"
                )))
            }
        };
        Ok(Self {
            inner,
            name: name.to_string(),
        })
    }
}

fn with_bytes_like<T>(
    obj: &Bound<'_, PyAny>,
    f: impl FnOnce(&[u8]) -> PyResult<T>,
) -> PyResult<T> {
    if let Ok(b) = obj.cast::<PyBytes>() {
        return f(b.as_bytes());
    }
    if let Ok(ba) = obj.cast::<PyByteArray>() {
        return f(&ba.to_vec());
    }
    if let Ok(raw) = obj.call_method0("tobytes") {
        if let Ok(b) = raw.cast::<PyBytes>() {
            return f(b.as_bytes());
        }
    }
    Err(PyTypeError::new_err(format!(
        "expected a bytes-like object, got {}",
        obj.get_type().name()?
    )))
}

#[pymethods]
impl PyCipher {
    #[new]
    fn new(name: &str, key: &Bound<'_, PyAny>) -> PyResult<Self> {
        with_bytes_like(key, |k| Self::build(name, k))
    }

    /// Always 16 — every cipher Packet Tracer uses is a 128-bit block cipher.
    #[getter]
    fn block_size(&self) -> usize {
        BLOCK_SIZE
    }

    /// Length of the key this instance was constructed with.
    #[getter]
    fn key_size(&self) -> usize {
        self.inner.key_size()
    }

    /// The registry name this instance was constructed with.
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    /// Encrypt one 16-byte block and return the 16-byte ciphertext.
    fn encrypt_block<'py>(
        &self,
        py: Python<'py>,
        block: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        with_bytes_like(block, |data| {
            let blk: &[u8; BLOCK_SIZE] = data.try_into().map_err(|_| {
                PyValueError::new_err(format!(
                    "block must be {BLOCK_SIZE} bytes, got {}",
                    data.len()
                ))
            })?;
            Ok(PyBytes::new(py, &self.inner.encrypt_block(blk)))
        })
    }

    /// Encrypt a whole buffer of complete 16-byte blocks (bulk ECB).
    ///
    /// This amortises the Python/Rust crossing for callers that have many
    /// blocks available; ``encrypt_block`` remains the compatibility seam.
    fn encrypt_blocks<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        with_bytes_like(data, |buf| {
            if buf.len() % BLOCK_SIZE != 0 {
                return Err(PyValueError::new_err(format!(
                    "data length must be a multiple of {BLOCK_SIZE}, got {}",
                    buf.len()
                )));
            }
            PyBytes::new_with(py, buf.len(), |out| {
                for (src, dst) in buf
                    .chunks_exact(BLOCK_SIZE)
                    .zip(out.chunks_exact_mut(BLOCK_SIZE))
                {
                    let blk: &[u8; BLOCK_SIZE] = src.try_into().unwrap();
                    dst.copy_from_slice(&self.inner.encrypt_block(blk));
                }
                Ok(())
            })
        })
    }

    /// Compute the RFC 4493 CMAC of ``msg`` under this keyed cipher.
    #[pyo3(signature = (msg, subkeys = None))]
    fn cmac<'py>(
        &self,
        py: Python<'py>,
        msg: &Bound<'py, PyAny>,
        subkeys: Option<(Bound<'py, PyAny>, Bound<'py, PyAny>)>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let sk = match subkeys {
            Some((k1, k2)) => {
                let k1_arr = with_bytes_like(&k1, |b| -> PyResult<[u8; BLOCK_SIZE]> {
                    b.try_into().map_err(|_| {
                        PyValueError::new_err(format!(
                            "CMAC subkey k1 must be {BLOCK_SIZE} bytes, got {}",
                            b.len()
                        ))
                    })
                })?;
                let k2_arr = with_bytes_like(&k2, |b| -> PyResult<[u8; BLOCK_SIZE]> {
                    b.try_into().map_err(|_| {
                        PyValueError::new_err(format!(
                            "CMAC subkey k2 must be {BLOCK_SIZE} bytes, got {}",
                            b.len()
                        ))
                    })
                })?;
                (k1_arr, k2_arr)
            }
            None => self.inner.cmac_subkeys(),
        };
        with_bytes_like(msg, |buf| {
            let tag = self.inner.cmac_with_prefix(None, buf, sk);
            Ok(PyBytes::new(py, &tag))
        })
    }

    /// Big-endian 128-bit counter-mode encryption/decryption.
    fn ctr_crypt<'py>(
        &self,
        py: Python<'py>,
        nonce: &Bound<'py, PyAny>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let nonce_arr = with_bytes_like(nonce, |b| -> PyResult<[u8; BLOCK_SIZE]> {
            b.try_into().map_err(|_| {
                PyValueError::new_err(format!(
                    "CTR nonce must be {BLOCK_SIZE} bytes, got {}",
                    b.len()
                ))
            })
        })?;
        with_bytes_like(data, |buf| {
            PyBytes::new_with(py, buf.len(), |out| {
                self.inner.ctr_crypt_into(&nonce_arr, buf, out);
                Ok(())
            })
        })
    }

    /// Crypto++ EAX seal: returns ``ciphertext || 16-byte tag``.
    fn eax_seal<'py>(
        &self,
        py: Python<'py>,
        iv: &Bound<'py, PyAny>,
        plaintext: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let subkeys = self.inner.cmac_subkeys();
        let nonce = with_bytes_like(iv, |iv_buf| Ok(self.inner.eax_nonce(iv_buf, subkeys)))?;
        with_bytes_like(plaintext, |pt_buf| {
            PyBytes::new_with(py, pt_buf.len() + BLOCK_SIZE, |out| {
                let (ct_out, tag_out) = out.split_at_mut(pt_buf.len());
                self.inner.ctr_crypt_into(&nonce, pt_buf, ct_out);
                let tag = self.inner.eax_tag(nonce, ct_out, subkeys);
                tag_out.copy_from_slice(&tag);
                Ok(())
            })
        })
    }

    /// Crypto++ EAX open: returns ``(plaintext, computed_tag, stored_tag)``.
    fn eax_open<'py>(
        &self,
        py: Python<'py>,
        iv: &Bound<'py, PyAny>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let subkeys = self.inner.cmac_subkeys();
        let nonce = with_bytes_like(iv, |iv_buf| Ok(self.inner.eax_nonce(iv_buf, subkeys)))?;
        with_bytes_like(data, |buf| {
            if buf.len() < BLOCK_SIZE {
                return Err(PyValueError::new_err(format!(
                    "EAX input is {} bytes; need at least {BLOCK_SIZE} for the tag",
                    buf.len()
                )));
            }
            let (body, stored) = buf.split_at(buf.len() - BLOCK_SIZE);
            let computed = self.inner.eax_tag(nonce, body, subkeys);
            let pt = PyBytes::new_with(py, body.len(), |out| {
                self.inner.ctr_crypt_into(&nonce, body, out);
                Ok(())
            })?;
            Ok((pt, PyBytes::new(py, &computed), PyBytes::new(py, stored)))
        })
    }

    /// Crypto++ EAX tag verification (CMAC-only, no CTR decryption).
    fn eax_verify(&self, iv: &Bound<'_, PyAny>, data: &Bound<'_, PyAny>) -> PyResult<bool> {
        let subkeys = self.inner.cmac_subkeys();
        let nonce = with_bytes_like(iv, |iv_buf| Ok(self.inner.eax_nonce(iv_buf, subkeys)))?;
        with_bytes_like(data, |buf| {
            if buf.len() < BLOCK_SIZE {
                return Err(PyValueError::new_err(format!(
                    "EAX input is {} bytes; need at least {BLOCK_SIZE} for the tag",
                    buf.len()
                )));
            }
            let (body, stored) = buf.split_at(buf.len() - BLOCK_SIZE);
            let stored_arr: &[u8; BLOCK_SIZE] = stored.try_into().unwrap();
            let computed = self.inner.eax_tag(nonce, body, subkeys);
            Ok(ct_eq_16(&computed, stored_arr))
        })
    }

    /// Single-pass Crypto++ EAX verify-then-decrypt: returns plaintext if valid,
    /// else ``None`` (skipping CTR when the tag fails and avoiding duplicate CMAC).
    fn eax_open_if_valid<'py>(
        &self,
        py: Python<'py>,
        iv: &Bound<'py, PyAny>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let subkeys = self.inner.cmac_subkeys();
        let nonce = with_bytes_like(iv, |iv_buf| Ok(self.inner.eax_nonce(iv_buf, subkeys)))?;
        with_bytes_like(data, |buf| {
            if buf.len() < BLOCK_SIZE {
                return Err(PyValueError::new_err(format!(
                    "EAX input is {} bytes; need at least {BLOCK_SIZE} for the tag",
                    buf.len()
                )));
            }
            let (body, stored) = buf.split_at(buf.len() - BLOCK_SIZE);
            let stored_arr: &[u8; BLOCK_SIZE] = stored.try_into().unwrap();
            let computed = self.inner.eax_tag(nonce, body, subkeys);
            if !ct_eq_16(&computed, stored_arr) {
                return Ok(None);
            }
            let pt = PyBytes::new_with(py, body.len(), |out| {
                self.inner.ctr_crypt_into(&nonce, body, out);
                Ok(())
            })?;
            Ok(Some(pt))
        })
    }

    /// CAST-256 only: the inverse of :meth:`encrypt_block`.
    ///
    /// CAST-256 decryption is exactly the encryption structure with the
    /// quad-round keys reversed (RFC 2612 section 2.3).  Twofish and Serpent
    /// are encrypt-only in this crate — the container format never decrypts
    /// with them — so those raise :class:`ValueError`.
    fn decrypt_block<'py>(
        &self,
        py: Python<'py>,
        block: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        with_bytes_like(block, |data| {
            let blk: &[u8; BLOCK_SIZE] = data.try_into().map_err(|_| {
                PyValueError::new_err(format!(
                    "block must be {BLOCK_SIZE} bytes, got {}",
                    data.len()
                ))
            })?;
            match self.inner.decrypt_block(blk) {
                Some(out) => Ok(PyBytes::new(py, &out)),
                None => Err(PyValueError::new_err(
                    "decrypt_block is only implemented for cast256",
                )),
            }
        })
    }

    /// CAST-256 only: the derived quad-round keys ``(kr, km)`` (RFC 2612
    /// section 2.2), exposed so the appendix-A intermediate values can be
    /// checked from Python.
    fn key_schedule(
        &self,
    ) -> PyResult<(
        Vec<(u32, u32, u32, u32)>,
        Vec<(u32, u32, u32, u32)>,
    )> {
        match self.inner.cast256_schedule() {
            Some((kr, km)) => Ok((
                kr.iter().map(|q| (q[0], q[1], q[2], q[3])).collect(),
                km.iter().map(|q| (q[0], q[1], q[2], q[3])).collect(),
            )),
            None => Err(PyValueError::new_err(
                "key_schedule is only implemented for cast256",
            )),
        }
    }

    /// CAST-256 only: one quad-round ``Q_i`` / ``QBAR_i`` of RFC 2612
    /// section 2.3, exposed so the appendix-A intermediate values can be
    /// checked from Python (the pure-Python class exposes the same step).
    #[pyo3(signature = (state, index, forward = true))]
    fn cast256_quad_round(
        &self,
        state: (u32, u32, u32, u32),
        index: usize,
        forward: bool,
    ) -> PyResult<(u32, u32, u32, u32)> {
        if index >= 12 {
            return Err(PyValueError::new_err(format!(
                "quad-round index must be in 0..12, got {index}"
            )));
        }
        let input = [state.0, state.1, state.2, state.3];
        match self.inner.cast256_quad_round(input, index, forward) {
            Some(out) => Ok((out[0], out[1], out[2], out[3])),
            None => Err(PyValueError::new_err(
                "cast256_quad_round is only implemented for cast256",
            )),
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "pkt_core_native.Cipher({:?}, key_size={})",
            self.name,
            self.inner.key_size()
        )
    }
}

/// Names of the block ciphers this accelerator implements.
#[pyfunction]
fn available_ciphers() -> Vec<&'static str> {
    NAMES.to_vec()
}

/// Version string of the native module (mirrors the crate version).
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn pkt_core_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyCipher>()?;
    m.add_function(wrap_pyfunction!(available_ciphers, m)?)?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("BLOCK_SIZE", BLOCK_SIZE)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmac_prefix_matches_concatenated() {
        let key = [0x89u8; 16];
        let cipher = Impl::Twofish(twofish::Twofish::new(&key).unwrap());
        let sk = cipher.cmac_subkeys();
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 64, 100] {
            let msg: Vec<u8> = (0..len).map(|i| (i * 13 + 7) as u8).collect();
            let mut full = Vec::with_capacity(16 + len);
            full.extend_from_slice(&TAG2_BLOCK);
            full.extend_from_slice(&msg);
            assert_eq!(
                cipher.cmac_with_prefix(Some(&TAG2_BLOCK), &msg, sk),
                cipher.cmac_with_prefix(None, &full, sk),
                "prefix mismatch at len={len}"
            );
        }
    }

    #[test]
    fn ctr_roundtrip_and_counter_wrap() {
        let key = [0xABu8; 16];
        let cipher = Impl::Serpent(serpent::Serpent::new(&key).unwrap());
        let nonce = [0xFFu8; 16]; // wraps to 0^128 on block 1
        for len in [0usize, 1, 15, 16, 17, 32, 50] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 29 + 3) as u8).collect();
            let mut ct = vec![0u8; len];
            let mut back = vec![0u8; len];
            cipher.ctr_crypt_into(&nonce, &pt, &mut ct);
            cipher.ctr_crypt_into(&nonce, &ct, &mut back);
            assert_eq!(back, pt);
            if len >= 32 {
                // Verify block 1 actually used counter = 0^128.
                let ks1 = cipher.encrypt_block(&[0u8; 16]);
                let expected: Vec<u8> = pt[16..32].iter().zip(ks1.iter()).map(|(a, b)| a ^ b).collect();
                assert_eq!(&ct[16..32], expected.as_slice());
            }
        }
    }

    #[test]
    fn eax_roundtrip_all_ciphers() {
        let cases: [(&str, [u8; 16], [u8; 16]); 3] = [
            ("twofish", [0x89u8; 16], [0x10u8; 16]),
            ("serpent128", [0xABu8; 16], [0xCDu8; 16]),
            ("cast256", [0x12u8; 16], [0xFEu8; 16]),
        ];
        for (name, key, iv) in cases {
            let cipher = PyCipher::build(name, &key).unwrap().inner;
            let sk = cipher.cmac_subkeys();
            let nonce = cipher.eax_nonce(&iv, sk);
            for len in [0usize, 1, 16, 17, 63, 64, 65] {
                let pt: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
                let mut ct = vec![0u8; len];
                cipher.ctr_crypt_into(&nonce, &pt, &mut ct);
                let tag = cipher.eax_tag(nonce, &ct, sk);
                let recomputed = cipher.eax_tag(nonce, &ct, sk);
                assert!(ct_eq_16(&tag, &recomputed));
                let mut bad_tag = tag;
                bad_tag[0] ^= 1;
                assert!(!ct_eq_16(&tag, &bad_tag));
                let mut back = vec![0u8; len];
                cipher.ctr_crypt_into(&nonce, &ct, &mut back);
                assert_eq!(back, pt);
            }
        }
    }
}
