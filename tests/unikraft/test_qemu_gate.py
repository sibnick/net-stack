#!/usr/bin/env python3
"""Check the host gate's packet validation and failure reporting."""

import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

import qemu_gate as gate


def arp_reply():
    return (
        gate.HOST_MAC
        + gate.GUEST_MAC
        + b"\x08\x06"
        + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
        + gate.GUEST_MAC
        + gate.GUEST_IP
        + gate.HOST_MAC
        + gate.HOST_IP
    )


def echo_reply():
    icmp = struct.pack("!BBHHH", 0, 0, 0, 0x4251, 7) + gate.PAYLOAD
    icmp = icmp[:2] + struct.pack("!H", gate.checksum(icmp)) + icmp[4:]
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(icmp),
        1,
        0,
        64,
        1,
        0,
        gate.GUEST_IP,
        gate.HOST_IP,
    )
    ip = ip[:10] + struct.pack("!H", gate.checksum(ip)) + ip[12:]
    return gate.HOST_MAC + gate.GUEST_MAC + b"\x08\x00" + ip + icmp


class GateTests(unittest.TestCase):
    def test_valid_replies(self):
        gate.check_arp(arp_reply())
        gate.check_echo(echo_reply())

    def test_bad_arp_fields_and_short_frame(self):
        reply = bytearray(arp_reply())
        reply[21] = 1
        with self.assertRaisesRegex(RuntimeError, "ARP reply fields"):
            gate.check_arp(reply)
        with self.assertRaisesRegex(RuntimeError, "short ARP"):
            gate.check_arp(reply[:20])

    def test_bad_checksums(self):
        reply = bytearray(echo_reply())
        reply[24] ^= 1
        with self.assertRaisesRegex(RuntimeError, "IPv4 checksum"):
            gate.check_echo(reply)
        reply = bytearray(echo_reply())
        reply[-1] ^= 1
        with self.assertRaisesRegex(RuntimeError, "ICMP checksum"):
            gate.check_echo(reply)

    def test_valid_checksum_wrong_echo_payload(self):
        reply = bytearray(echo_reply())
        reply[-1] ^= 1
        reply[36:38] = b"\x00\x00"
        reply[36:38] = struct.pack("!H", gate.checksum(reply[34:]))
        with self.assertRaisesRegex(RuntimeError, "echo reply"):
            gate.check_echo(reply)

    def test_missing_qemu_fails_with_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            logdir = pathlib.Path(directory)
            result = subprocess.run(
                [
                    sys.executable,
                    gate.__file__,
                    "--kernel",
                    "missing",
                    "--log-dir",
                    directory,
                    "--qemu",
                    "/missing/qemu",
                ],
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue((logdir / "guest.log").exists())
            self.assertIn("FAIL:", (logdir / "test.log").read_text())


if __name__ == "__main__":
    unittest.main()
