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


def _eth(payload):
    """Wrap an IPv4 payload in a guest-to-host Ethernet header."""
    return gate.HOST_MAC + gate.GUEST_MAC + b"\x08\x00" + payload


def _ipv4(payload, proto):
    return _eth(gate._ipv4(payload, proto, gate.GUEST_IP, gate.HOST_IP))


def udp_echo_reply():
    body = (
        struct.pack(
            "!HHHH", gate.ECHO_PORT, gate.UDP_HOST_PORT, 8 + len(gate.UDP_PAYLOAD), 0
        )
        + gate.UDP_PAYLOAD
    )
    csum = gate.transport_checksum(gate.GUEST_IP, gate.HOST_IP, gate.IPPROTO_UDP, body)
    if csum == 0:
        csum = 0xFFFF
    body = body[:6] + struct.pack("!H", csum) + body[8:]
    return _ipv4(body, gate.IPPROTO_UDP)


def tcp_reply(seq, ack, flags, payload=b""):
    tcp = (
        struct.pack(
            "!HHIIBBHHH",
            gate.ECHO_PORT,
            gate.TCP_HOST_PORT,
            seq,
            ack,
            5 << 4,
            flags,
            65535,
            0,
            0,
        )
        + payload
    )
    csum = gate.transport_checksum(gate.GUEST_IP, gate.HOST_IP, gate.IPPROTO_TCP, tcp)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    return _ipv4(tcp, gate.IPPROTO_TCP)


def _retcp(frame):
    """Return the TCP header offset of a guest reply for byte edits."""
    return 14 + 20  # Ethernet + fixed IPv4 header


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

    def test_valid_udp_echo(self):
        gate.check_udp_echo(udp_echo_reply())

    def test_udp_bad_checksum_and_payload(self):
        reply = bytearray(udp_echo_reply())
        off = _retcp(reply) + 8  # first UDP payload byte
        reply[off] ^= 1  # corrupt without fixing checksum -> checksum fails first
        with self.assertRaisesRegex(RuntimeError, "UDP checksum"):
            gate.check_udp_echo(reply)
        # Corrupt the payload and keep the checksum valid -> payload fails.
        reply = bytearray(udp_echo_reply())
        off = _retcp(reply) + 8
        reply[off] ^= 1
        body = bytearray(reply[_retcp(reply) :])
        body[6:8] = b"\x00\x00"  # zero the checksum field before recomputing
        csum = gate.transport_checksum(
            gate.GUEST_IP, gate.HOST_IP, gate.IPPROTO_UDP, bytes(body)
        )
        if csum == 0:
            csum = 0xFFFF
        reply[_retcp(reply) + 6 : _retcp(reply) + 8] = struct.pack("!H", csum)
        with self.assertRaisesRegex(RuntimeError, "UDP echo payload"):
            gate.check_udp_echo(reply)

    def test_tcp_synack(self):
        guest_seq = 90001
        frame = tcp_reply(guest_seq, 1001, gate.TCP_SYN | gate.TCP_ACK)
        self.assertEqual(gate.check_tcp_synack(frame, 1000), guest_seq)
        # Acknowledgement must equal our_seq + 1.
        bad = tcp_reply(guest_seq, 1002, gate.TCP_SYN | gate.TCP_ACK)
        with self.assertRaisesRegex(RuntimeError, "acknowledgement"):
            gate.check_tcp_synack(bad, 1000)
        # A SYN,ACK that also carries RST is rejected.
        rst = tcp_reply(guest_seq, 1001, gate.TCP_SYN | gate.TCP_ACK | gate.TCP_RST)
        with self.assertRaisesRegex(RuntimeError, "RST"):
            gate.check_tcp_synack(rst, 1000)

    def test_tcp_echo(self):
        frame = tcp_reply(1, 1021, gate.TCP_ACK | gate.TCP_PSH, gate.TCP_PAYLOAD)
        gate.check_tcp_echo(frame, gate.TCP_PAYLOAD, 1021)
        with self.assertRaisesRegex(RuntimeError, "acknowledgement"):
            gate.check_tcp_echo(frame, gate.TCP_PAYLOAD, 9999)
        with self.assertRaisesRegex(RuntimeError, "echo payload"):
            gate.check_tcp_echo(frame, b"nope", 1021)
        # A control flag on the echo segment is rejected.
        fin = tcp_reply(1, 1021, gate.TCP_ACK | gate.TCP_FIN, gate.TCP_PAYLOAD)
        with self.assertRaisesRegex(RuntimeError, "control flag"):
            gate.check_tcp_echo(fin, gate.TCP_PAYLOAD, 1021)

    def test_tcp_fin(self):
        gate.check_tcp_fin(tcp_reply(1, 1022, gate.TCP_FIN | gate.TCP_ACK), 1022)
        with self.assertRaisesRegex(RuntimeError, "FIN,ACK"):
            gate.check_tcp_fin(tcp_reply(1, 1022, gate.TCP_ACK), 1022)
        with self.assertRaisesRegex(RuntimeError, "acknowledgement"):
            gate.check_tcp_fin(tcp_reply(1, 5, gate.TCP_FIN | gate.TCP_ACK), 1022)

    def test_tcp_bad_checksum(self):
        frame = bytearray(tcp_reply(1, 1021, gate.TCP_ACK, gate.TCP_PAYLOAD))
        frame[-1] ^= 1  # corrupt the payload after a valid checksum
        with self.assertRaisesRegex(RuntimeError, "TCP checksum"):
            gate.parse_tcp(frame)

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
