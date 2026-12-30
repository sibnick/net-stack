#!/usr/bin/env python3
"""Check the host gate's packet validation and failure reporting."""

import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

import ddos_priority_gate as ddos_gate
import qemu_gate as gate
import qemu_ipv6_gate as v6_gate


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



    def test_ddos_siphash24_and_udp_token_format(self):
        # Official Aumasson-Bernstein 15-byte SipHash-2-4 test vector.
        key = bytes(range(16))
        msg = bytes(range(15))
        self.assertEqual(ddos_gate.siphash24(key, msg), 0xA129CA6149BE45E5)

        tok = ddos_gate.build_udp_token(
            gate.HOST_IP, ddos_gate.PAID_SPORT, gate.GUEST_IP, gate.ECHO_PORT
        )
        self.assertEqual(len(tok), 16)
        ver, tier, key_id, ts_sec, mac = struct.unpack("!BBHIQ", tok)
        self.assertEqual(ver, ddos_gate.UDP_TOKEN_VERSION)
        self.assertEqual(tier, ddos_gate.TIER_HIGH)
        self.assertEqual(key_id, ddos_gate.DDOS_GATE_KEY_ID)
        self.assertEqual(ts_sec, 1)
        self.assertNotEqual(mac, 0)

    def test_ddos_paid_flood_ctrl_frames_and_gate(self):
        paid = ddos_gate.paid_udp_echo_request(7)
        flood_low = ddos_gate.flood_udp_frame(1, forged=False)
        flood_bad = ddos_gate.flood_udp_frame(2, forged=True)
        ctrl = ddos_gate.ddos_ctrl_packet(True, load_level=2)

        for frame in (paid, flood_low, flood_bad, ctrl):
            self.assertEqual(frame[12:14], b"\x08\x00")
            ip_ihl = (frame[14] & 0x0F) * 4
            self.assertEqual(gate.checksum(frame[14 : 14 + ip_ihl]), 0)

        # Ctrl payload finishes with 'O' + load_level (2) right after the 16-byte token.
        udp_off = 14 + 20
        ctrl_payload = ctrl[udp_off + 8 :]
        self.assertEqual(len(ctrl_payload), 18)
        self.assertEqual(ctrl_payload[16:18], b"O\x02")

        baseline = ddos_gate.summarize_phase(
            "baseline", [12.0, 20.0, 35.0], paid_sent=5, total_sent=100, elapsed_sec=1.0
        )
        protected = ddos_gate.summarize_phase(
            "protected", [1.0, 1.5, 2.0, 2.5, 3.0], paid_sent=5, total_sent=100, elapsed_sec=0.5
        )
        self.assertTrue(ddos_gate.evaluate_priority_gate(baseline, protected))

        with self.assertRaises(RuntimeError):
            bad_protected = dict(protected, paid_recv=4, drop_rate=0.2)
            ddos_gate.evaluate_priority_gate(baseline, bad_protected)

    def test_ddos_cli_writes_failure_log_without_qemu(self):
        with tempfile.TemporaryDirectory() as directory:
            logdir = pathlib.Path(directory)
            result = subprocess.run(
                [
                    sys.executable,
                    ddos_gate.__file__,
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

    def test_ipv6_ndp_and_icmpv6_validators(self):
        # Guest proactive NS: GUEST_IP6 -> sol_node(HOST_IP6), target=HOST_IP6.
        ns = v6_gate.ndp_ns_frame(v6_gate.GUEST_MAC, v6_gate.GUEST_IP6, v6_gate.HOST_IP6)
        self.assertTrue(v6_gate.is_proactive_ndp_ns(ns))
        v6_gate.check_proactive_ndp_ns(ns)

        # Guest solicited NA: GUEST_IP6 -> HOST_IP6, target=GUEST_IP6.
        na = v6_gate.ndp_na_frame(
            v6_gate.GUEST_MAC, v6_gate.HOST_MAC, v6_gate.GUEST_IP6, v6_gate.HOST_IP6, v6_gate.GUEST_IP6
        )
        v6_gate.check_ndp_na(na, v6_gate.GUEST_IP6)

        bad_hlim = v6_gate.ndp_na_frame(
            v6_gate.GUEST_MAC,
            v6_gate.HOST_MAC,
            v6_gate.GUEST_IP6,
            v6_gate.HOST_IP6,
            v6_gate.GUEST_IP6,
            hlim=64,
        )
        with self.assertRaisesRegex(RuntimeError, "hop limit"):
            v6_gate.check_ndp_na(bad_hlim, v6_gate.GUEST_IP6)

        # ICMPv6 echo reply.
        body = struct.pack("!BBHHH", v6_gate.ICMPV6_ECHO_REPLY, 0, 0, 0x4261, 1) + v6_gate.ICMP6_PAYLOAD
        csum = v6_gate.v6_checksum(v6_gate.GUEST_IP6, v6_gate.HOST_IP6, v6_gate.IPPROTO_ICMPV6, body)
        body = body[:2] + struct.pack("!H", csum) + body[4:]
        reply = v6_gate._ipv6_frame(
            v6_gate.HOST_MAC, v6_gate.GUEST_MAC, v6_gate.GUEST_IP6, v6_gate.HOST_IP6, v6_gate.IPPROTO_ICMPV6, body
        )
        v6_gate.check_icmpv6_echo_reply(reply, 0x4261, 1, v6_gate.ICMP6_PAYLOAD)

        bad_icmp = bytearray(reply)
        bad_icmp[-1] ^= 1
        with self.assertRaisesRegex(RuntimeError, "ICMPv6 checksum"):
            v6_gate.check_icmpv6_echo_reply(bad_icmp, 0x4261, 1, v6_gate.ICMP6_PAYLOAD)

    def test_ipv6_udp_and_tcp_validators(self):
        udp = struct.pack("!HHHH", v6_gate.ECHO_PORT, v6_gate.UDP6_HOST_PORT, 8 + len(v6_gate.UDP6_PAYLOAD), 0)
        udp += v6_gate.UDP6_PAYLOAD
        csum = v6_gate.v6_checksum(v6_gate.GUEST_IP6, v6_gate.HOST_IP6, v6_gate.IPPROTO_UDP, udp)
        udp = udp[:6] + struct.pack("!H", csum or 0xFFFF) + udp[8:]
        uframe = v6_gate._ipv6_frame(
            v6_gate.HOST_MAC, v6_gate.GUEST_MAC, v6_gate.GUEST_IP6, v6_gate.HOST_IP6, v6_gate.IPPROTO_UDP, udp
        )
        v6_gate.check_udp6_echo_reply(uframe, v6_gate.UDP6_PAYLOAD)

        zero_udp = bytearray(uframe)
        zero_udp[54 + 6 : 54 + 8] = b"\x00\x00"
        with self.assertRaisesRegex(RuntimeError, "non-zero"):
            v6_gate.check_udp6_echo_reply(zero_udp, v6_gate.UDP6_PAYLOAD)

        def tcp6_reply(seq, ack, flags, payload=b"", opts=b""):
            padded = opts + b"\x00" * ((4 - len(opts) % 4) % 4)
            doff = (20 + len(padded)) // 4
            seg = struct.pack("!HHIIBBHHH", v6_gate.ECHO_PORT, v6_gate.TCP6_HOST_PORT, seq, ack, doff << 4, flags, 2048, 0, 0)
            seg += padded + payload
            cs = v6_gate.v6_checksum(v6_gate.GUEST_IP6, v6_gate.HOST_IP6, v6_gate.IPPROTO_TCP, seg)
            seg = seg[:16] + struct.pack("!H", cs) + seg[18:]
            return v6_gate._ipv6_frame(
                v6_gate.HOST_MAC, v6_gate.GUEST_MAC, v6_gate.GUEST_IP6, v6_gate.HOST_IP6, v6_gate.IPPROTO_TCP, seg
            )

        synack = tcp6_reply(7000, 2001, v6_gate.TCP_SYN | v6_gate.TCP_ACK, opts=struct.pack("!BBH", 2, 4, 1440))
        self.assertEqual(v6_gate.check_tcp6_synack(synack, 2000), 7000)

        echo = tcp6_reply(7001, 2021, v6_gate.TCP_ACK | v6_gate.TCP_PSH, v6_gate.TCP6_PAYLOAD)
        v6_gate.check_tcp6_echo(echo, v6_gate.TCP6_PAYLOAD, 2021)
        bad_tcp = bytearray(echo)
        bad_tcp[-1] ^= 1
        with self.assertRaisesRegex(RuntimeError, "TCPv6 checksum"):
            v6_gate.parse_tcp6(bad_tcp)

        fin = tcp6_reply(7021, 2022, v6_gate.TCP_FIN | v6_gate.TCP_ACK)
        v6_gate.check_tcp6_fin(fin, 2022)

    def test_ipv6_missing_qemu_fails_with_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            logdir = pathlib.Path(directory)
            result = subprocess.run(
                [
                    sys.executable,
                    v6_gate.__file__,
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
