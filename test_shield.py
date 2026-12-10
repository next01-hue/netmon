#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests du bouclier heuristique (shield.py)."""
import unittest

import shield as sh


class Clock:
    def __init__(self, start=1_700_000_000.0):
        self.t = start

    def __call__(self):
        return self.t

    def tick(self, sec):
        self.t += sec


def tcp(src, dst, dport, flags=0x02):
    return {"proto": "tcp", "src": src, "dst": dst,
            "sport": 40000, "dport": dport, "flags": flags}


class TestHelpers(unittest.TestCase):
    def test_is_public(self):
        self.assertTrue(sh.is_public("8.8.8.8"))
        self.assertFalse(sh.is_public("192.168.1.2"))
        self.assertFalse(sh.is_public("10.0.0.1"))
        self.assertFalse(sh.is_public("127.0.0.1"))
        self.assertFalse(sh.is_public("pas-une-ip"))

    def test_entropy(self):
        self.assertLess(sh.shannon_entropy("aaaaaaaa"), 0.1)
        self.assertGreater(sh.shannon_entropy("a8f3c9d1e7b2xq7z"), 3.0)

    def test_random_mac(self):
        self.assertTrue(sh.is_random_mac("DA:A1:19:00:00:01"))
        self.assertFalse(sh.is_random_mac("00:1A:11:00:00:01"))
        self.assertFalse(sh.is_random_mac("n/a"))

    def test_median_stdev(self):
        self.assertEqual(sh._median([1, 2, 3]), 2)
        self.assertEqual(sh._median([1, 2, 3, 4]), 2.5)
        self.assertEqual(sh._stdev([5, 5, 5]), 0)


class TestScan(ClockTestCase := unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.shield = sh.Shield(clock=self.clock)
        self.own = {"192.168.1.50"}

    def events(self, pkt):
        return self.shield.observe_packet(pkt, self.own)

    def test_port_scan_detected(self):
        found = []
        for port in range(1000, 1030):
            self.clock.tick(0.2)
            found += self.events(tcp("192.168.1.66", "192.168.1.10", port))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["type"], "port_scan")
        self.assertEqual(found[0]["level"], "CRIT")

    def test_scan_cooldown(self):
        for port in range(1000, 1030):
            self.events(tcp("192.168.1.66", "192.168.1.10", port))
        again = []
        for port in range(2000, 2030):
            self.clock.tick(1)
            again += self.events(tcp("192.168.1.66", "192.168.1.10", port))
        self.assertEqual(again, [])

    def test_horizontal_scan(self):
        found = []
        for i in range(1, 13):
            self.clock.tick(0.2)
            found += self.events(tcp("192.168.1.66", f"192.168.1.{i}", 22))
        self.assertTrue(any(e["type"] == "port_scan" for e in found))

    def test_exotic_flags(self):
        found = []
        for _ in range(6):
            self.clock.tick(0.5)
            found += self.events(tcp("192.168.1.77", "192.168.1.10", 8080,
                                     flags=0x00))
        self.assertTrue(any(e["type"] == "tcp_exotic" for e in found))

    def test_flow_spike(self):
        found = []
        for _ in range(320):
            self.clock.tick(0.05)
            found += self.events(tcp("192.168.1.88", "192.168.1.10", 80,
                                     flags=0x18))
        self.assertTrue(any(e["type"] == "flow_spike" for e in found))


class TestDns(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.shield = sh.Shield(clock=self.clock)

    def test_tunnel(self):
        found = []
        for i in range(3):
            self.clock.tick(2)
            found += self.shield.observe_packet({
                "proto": "dns", "src": "192.168.1.20", "dst": "1.1.1.1",
                "qname": f"a8f3c9d1e7b2{i}xq7z0k4m9p2v5n8.example.com",
            })
        self.assertTrue(any(e["type"] == "dns_tunnel" for e in found))

    def test_normal_name_ignored(self):
        found = self.shield.observe_packet({
            "proto": "dns", "src": "192.168.1.20", "dst": "1.1.1.1",
            "qname": "www.example.com",
        })
        self.assertEqual(found, [])


class TestBeacon(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.shield = sh.Shield(clock=self.clock)

    def test_regular_beacon(self):
        found = []
        for _ in range(9):
            self.clock.tick(30)
            found += self.shield.note_flow("192.168.1.30", "93.184.216.34", 443)
        self.assertTrue(any(e["type"] == "beacon" for e in found))

    def test_irregular_no_beacon(self):
        found = []
        for gap in (5, 90, 12, 200, 30, 7, 400, 15):
            self.clock.tick(gap)
            found += self.shield.note_flow("192.168.1.30", "93.184.216.34", 443)
        self.assertFalse(any(e["type"] == "beacon" for e in found))

    def test_private_target_no_beacon(self):
        found = []
        for _ in range(9):
            self.clock.tick(30)
            found += self.shield.note_flow("192.168.1.30", "192.168.1.10", 445)
        self.assertFalse(any(e["type"] == "beacon" for e in found))


class TestArpDhcp(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.shield = sh.Shield(clock=self.clock)

    def test_arp_spoof(self):
        self.shield.observe_packet({"proto": "arp", "src": "192.168.1.1",
                                     "arp_mac": "AA:BB:CC:00:00:01",
                                     "arp_op": 2})
        found = self.shield.observe_packet({"proto": "arp", "src": "192.168.1.1",
                                            "arp_mac": "AA:BB:CC:00:00:02",
                                            "arp_op": 2})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["type"], "arp_spoof")
        self.assertEqual(found[0]["level"], "CRIT")

    def test_arp_quiet_when_stable(self):
        for _ in range(5):
            self.clock.tick(10)
            found = self.shield.observe_packet({
                "proto": "arp", "src": "192.168.1.1",
                "arp_mac": "AA:BB:CC:00:00:01", "arp_op": 2})
            self.assertEqual(found, [])

    def test_dhcp_rogue(self):
        self.shield.observe_packet({"proto": "dhcp", "src": "192.168.1.1",
                                     "server_id": "192.168.1.1"})
        found = self.shield.observe_packet({"proto": "dhcp", "src": "192.168.1.99",
                                            "server_id": "192.168.1.99"})
        self.assertTrue(any(e["type"] == "dhcp_rogue" for e in found))


class TestDevices(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.shield = sh.Shield(clock=self.clock)

    def test_ttl_drift(self):
        found = self.shield.observe_devices(
            {"AA:BB:CC:00:00:01": {"ip": "192.168.1.20", "ttl": 128}},
            {"AA:BB:CC:00:00:01": {"ttl": 64}},
        )
        self.assertTrue(any(e["type"] == "ttl_drift" for e in found))

    def test_ttl_stable(self):
        found = self.shield.observe_devices(
            {"AA:BB:CC:00:00:01": {"ip": "192.168.1.20", "ttl": 64}},
            {"AA:BB:CC:00:00:01": {"ttl": 64}},
        )
        self.assertEqual(found, [])

    def test_hostname_change(self):
        found = self.shield.observe_devices(
            {"AA:BB:CC:00:00:01": {"ip": "192.168.1.20", "hostname": "intrus"}},
            {"AA:BB:CC:00:00:01": {"hostname": "tv-salon"}},
        )
        self.assertTrue(any(e["type"] == "hostname_change" for e in found))

    def test_mac_burst(self):
        macs = ["DA:A1:19:00:00:01", "DA:A1:19:00:00:02",
                "DA:A1:19:00:00:03", "DA:A1:19:00:00:04"]
        found = []
        for mac in macs:
            found += self.shield.observe_devices({mac: {"ip": "192.168.1.30"}})
        self.assertTrue(any(e["type"] == "mac_burst" for e in found))


class TestDisabled(unittest.TestCase):
    def test_disabled_returns_nothing(self):
        clock = Clock()
        s = sh.Shield({"enabled": False}, clock=clock)
        for port in range(1, 40):
            clock.tick(0.2)
            self.assertEqual(s.observe_packet(
                tcp("192.168.1.66", "192.168.1.10", port)), [])
        self.assertEqual(s.observe_devices(
            {"AA:BB:CC:00:00:01": {"ttl": 1}}, {"AA:BB:CC:00:00:01": {"ttl": 99}}), [])


if __name__ == "__main__":
    unittest.main()
