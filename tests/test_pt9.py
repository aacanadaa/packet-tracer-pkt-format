#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 aacanadaa
# This file is part of packet-tracer-pkt-format (GPL-3.0-or-later).
"""Self-contained codec tests: encode -> decode -> compare (no sample files needed)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# pt9.py binds libgcrypt at import time and raises if it is absent. That makes the
# whole suite uncollectable on a machine without it (Windows, a bare CI image), so
# the import is guarded and the class is skipped rather than failing to collect.
# CI runs this on Linux, where the skip does not trigger.
_pt9_error = None
try:
    import pt9  # noqa: E402
except Exception as exc:  # pragma: no cover - platform dependent
    pt9 = None  # type: ignore[assignment]
    _pt9_error = str(exc)


@unittest.skipIf(pt9 is None, f"libgcrypt unavailable: {_pt9_error}")
class CodecTests(unittest.TestCase):
    def _sample(self, extra=b""):
        return (
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            b"<PACKETTRACER5>\n <VERSION>9.0.1.0858</VERSION>\n"
            b" <DEVICES><DEVICE><NAME>R1</NAME><TYPE>2911</TYPE></DEVICE></DEVICES>\n"
            + extra +
            b"</PACKETTRACER5>\n"
        )

    def test_roundtrip_pkt(self):
        for wait in (b"", b"x" * 100000, bytes(range(256)) * 400):
            xml = self._sample(wait)
            blob = pt9.encode_bytes(xml, "pkt")
            self.assertEqual(pt9.decode_bytes(blob, "pkt"), xml)

    def test_roundtrip_pta(self):
        if not pt9.cipher_available("serpent128"):
            self.skipTest("libgcrypt build has no Serpent")
        xml = self._sample()
        blob = pt9.encode_bytes(xml, "pta")
        self.assertEqual(pt9.decode_bytes(blob, "pta"), xml)

    def test_tag_rejects_corruption(self):
        blob = bytearray(pt9.encode_bytes(self._sample(), "pkt"))
        blob[len(blob) // 2] ^= 0x01
        with self.assertRaises(pt9.PacketTracerError):
            pt9.decode_bytes(bytes(blob), "pkt", verify_tag=True)

    def test_wrong_format_rejected_or_differs(self):
        xml = self._sample()
        blob = pt9.encode_bytes(xml, "pkt")
        try:
            out = pt9.decode_bytes(blob, "pta", verify_tag=True)
        except pt9.PacketTracerError:
            return
        self.assertNotEqual(out, xml)

    def test_layer_inverses(self):
        data = bytes(range(256)) * 3
        self.assertEqual(pt9._layer_a_inv(pt9._layer_a(data)), data)
        self.assertEqual(pt9._layer_b(pt9._layer_b(data)), data)

    def test_truncated_and_unknown_format_raise_packet_tracer_error(self):
        for bad in (b"", b"1234", b"\x00" * 15):
            with self.assertRaises(pt9.PacketTracerError):
                pt9.decode_bytes(bad, "pkt", verify_tag=True)
            with self.assertRaises(pt9.PacketTracerError):
                pt9.decode_bytes(bad, "pkt", verify_tag=False)
        with self.assertRaises(pt9.PacketTracerError):
            pt9.decode_bytes(b"\x00" * 32, "unknown")
        with self.assertRaises(pt9.PacketTracerError):
            pt9.encode_bytes(b"<A/>", "unknown")

    def test_block_cipher_handle_rejects_short_block(self):
        with pt9._block_cipher("twofish", b"\x89" * 16) as handle:
            with self.assertRaises(pt9.PacketTracerError):
                handle(b"\x00" * 4)

    def test_quncompress_wraps_zlib_and_guards_bombs(self):
        import struct
        import zlib

        with self.assertRaises(pt9.PacketTracerError):
            pt9._quncompress(struct.pack(">I", 5) + b"not-zlib")
        # Bomb: 1 MiB zeros declaring 10 bytes
        bomb = struct.pack(">I", 10) + zlib.compress(b"\x00" * (1024 * 1024))
        with self.assertRaises(pt9.PacketTracerError):
            pt9._quncompress(bomb)
        # Trailing garbage after valid zlib stream
        good = pt9._qcompress(b"<PACKETTRACER5/>")
        with self.assertRaises(pt9.PacketTracerError):
            pt9._quncompress(good + b"trailing")
        # Truncated zlib stream with huge declared length
        with self.assertRaises(pt9.PacketTracerError):
            pt9._quncompress(struct.pack(">I", (1 << 31) - 1) + b"\x78\x9c")
        # Implausible length
        with self.assertRaises(pt9.PacketTracerError):
            pt9._quncompress(struct.pack(">I", 1 << 31) + good[4:])


if __name__ == "__main__":
    unittest.main(verbosity=2)
