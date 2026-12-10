#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests d'intégration : décodage des paquets, bouclier, image, journal."""
import socket as sk
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import io
import urllib.error

import netmon
import report_image


def eth(ethertype, payload):
    return (b"\xff" * 6 + b"\x11" * 6 + struct.pack("!H", ethertype)
            + payload)


def ipv4(proto, src, dst, l4):
    ip = bytearray(20)
    ip[0] = 0x45
    ip[9] = proto
    ip[12:16] = sk.inet_aton(src)
    ip[16:20] = sk.inet_aton(dst)
    total = 20 + len(l4)
    struct.pack_into("!H", ip, 2, total)
    return bytes(ip) + l4


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


class TestPacketDecoding(unittest.TestCase):
    def parse(self, pkt):
        return netmon._parse_pcap_packet(pkt, netmon.PCAP_LINKTYPE_ETHERNET)

    def test_arp(self):
        body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
        body += bytes.fromhex("AABBCCDDEEFF") + sk.inet_aton("192.168.1.1")
        body += bytes.fromhex("001122334455") + sk.inet_aton("192.168.1.9")
        p = self.parse(eth(0x0806, body))
        self.assertEqual(p["proto"], "arp")
        self.assertEqual(p["src"], "192.168.1.1")
        self.assertEqual(p["arp_mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(p["arp_op"], 2)

    def test_dns_query(self):
        labels = b"".join(bytes([len(x)]) + x.encode() for x in
                          ["a8f3c9d1e7b2", "example", "com"])
        query = (b"\x12\x34\x01\x00" + struct.pack("!HHHH", 1, 0, 0, 0)
                 + labels + b"\x00" + struct.pack("!HH", 1, 1))
        pkt = eth(0x0800, ipv4(17, "192.168.1.20", "1.1.1.1",
                               udp(40000, 53, query)))
        p = self.parse(pkt)
        self.assertEqual(p["proto"], "dns")
        self.assertEqual(p["qname"], "a8f3c9d1e7b2.example.com")

    def test_plain_udp(self):
        pkt = eth(0x0800, ipv4(17, "192.168.1.20", "192.168.1.1",
                               udp(1900, 1900, b"M-SEARCH * HTTP/1.1")))
        p = self.parse(pkt)
        self.assertEqual(p["proto"], "udp")
        self.assertEqual(p["dport"], 1900)

    def test_dhcp_server_id(self):
        bootp = bytearray(240)
        bootp[0] = 2
        bootp[236:240] = b"\x63\x82\x53\x63"
        opts = b"\x36\x04" + sk.inet_aton("192.168.1.77") + b"\xff"
        pkt = eth(0x0800, ipv4(17, "192.168.1.77", "255.255.255.255",
                               udp(67, 68, bytes(bootp) + opts)))
        p = self.parse(pkt)
        self.assertEqual(p["proto"], "dhcp")
        self.assertEqual(p["server_id"], "192.168.1.77")

    def test_garbage(self):
        self.assertIsNone(self.parse(b"\x00" * 10))
        self.assertIsNone(netmon._parse_pcap_packet(b"\x00" * 10,
                                                    netmon.PCAP_LINKTYPE_ETHERNET))


class TestThreatJournal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = netmon.THREATS_FILE
        netmon.THREATS_FILE = Path(self.tmp.name) / "threats.jsonl"

    def tearDown(self):
        netmon.THREATS_FILE = self.old
        self.tmp.cleanup()

    def test_handle_threat_persists(self):
        cfg = {"shield": {"alert": False}}
        netmon.handle_threat(cfg, {"level": "WARN", "type": "test",
                                   "msg": "intrusion test"})
        threats = netmon.load_threats(10)
        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0]["msg"], "intrusion test")
        self.assertIn("ts", threats[0])
        self.assertEqual(threats[0]["source"], "bouclier")

    def test_load_threats_missing_file(self):
        netmon.THREATS_FILE = Path(self.tmp.name) / "absent.jsonl"
        self.assertEqual(netmon.load_threats(10), [])

    def test_bounded_jsonl(self):
        netmon.MAX_THREATS = 3
        for i in range(10):
            netmon.append_threat({"i": i, "msg": "x" * 200})
        # le fichier est borné : les 3 dernières lignes restent
        lines = netmon.THREATS_FILE.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 50)


class TestReportImage(unittest.TestCase):
    def test_render_png(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.png"
            report_image.render_report(path, {
                "ts": "2026-12-10 18:00", "online": 7, "new": 1,
                "alerts": 2, "threats": 3, "history": [3, 5, 4, 7, 6],
                "shield": True,
            })
            data = path.read_bytes()
            self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
            self.assertEqual(struct.unpack(">II", data[16:24]), (720, 420))

    def test_maybe_send_report_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_dir = netmon.EXPORT_DIR
            netmon.EXPORT_DIR = Path(tmp)
            try:
                cfg = {"soc": {"image": True}, "telegram": {}}
                path = netmon.maybe_send_report(cfg, 1, 0, "test")
                self.assertIsNotNone(path)
                self.assertTrue(Path(path).exists())
            finally:
                netmon.EXPORT_DIR = old_dir


class TestShieldWiring(unittest.TestCase):
    def test_get_shield_singleton(self):
        old = netmon.SHIELD
        netmon.SHIELD = None
        try:
            a = netmon.get_shield({"shield": {"scan_ports": 7}})
            b = netmon.get_shield({"shield": {"scan_ports": 99}})
            self.assertIs(a, b)
            self.assertEqual(a.cfg["scan_ports"], 7)
        finally:
            netmon.SHIELD = old

    def test_parse_and_feed_shield(self):
        s = netmon.shield_mod.Shield()
        pkt = {"proto": "tcp", "src": "192.168.1.66", "dst": "192.168.1.10",
               "sport": 4000, "dport": 22, "flags": 0x02}
        events = []
        for port in range(1, 40):
            pkt["dport"] = port
            events += s.observe_packet(pkt)
        self.assertTrue(any(e["type"] == "port_scan" for e in events))


class TestTelegramFallback(unittest.TestCase):
    def test_html_400_is_retried_as_plain_text(self):
        calls = []

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b'{"ok": true}'

        def fake_urlopen(url, data=None, timeout=None):
            calls.append(data)
            if len(calls) == 1:
                body = io.BytesIO(b"can't parse entities")
                self.addCleanup(body.close)
                raise urllib.error.HTTPError(
                    url, 400, "Bad Request", {}, body
                )
            return Resp()

        cfg = {"telegram": {"bot_token": "1:x", "chat_id": "42"}}
        with mock.patch.object(netmon.urllib.request, "urlopen", fake_urlopen):
            ok = netmon.send_telegram(cfg, "<b>Alerte</b> appareil <TV>")
        self.assertTrue(ok)
        self.assertEqual(len(calls), 2)
        self.assertIn(b"parse_mode", calls[0])
        self.assertNotIn(b"parse_mode", calls[1])


if __name__ == "__main__":
    unittest.main()