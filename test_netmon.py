#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests unitaires v4 — 100 % offline : TLS/TTL, classification, OUI, export
(zéro réseau, zéro Telegram). Lance :  python3 test_netmon.py"""

import ipaddress
import tempfile
import unittest
from pathlib import Path

import netmon


class IsolateFiles(unittest.TestCase):
    """Les tests écrivent dans un dossier temporaire, jamais dans le repo."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tmp = Path(self.tmp.name)
        netmon.BASELINE_FILE = tmp / "devices.json"
        netmon.ALIAS_FILE = tmp / "aliases.json"
        netmon.PORTS_FILE = tmp / "ports.json"
        netmon.HISTORY_FILE = tmp / "history.jsonl"
        netmon.GWSTATE_FILE = tmp / "gw.json"
        netmon.DNSSTATE_FILE = tmp / "dns.json"
        netmon.EXPORT_DIR = tmp / "export"
        netmon.LAST_ALERTS = {}

    def tearDown(self):
        netmon.LAST_ALERTS = {}
        self.tmp.cleanup()


class TestTtlOs(unittest.TestCase):
    def test_windows(self):
        self.assertIn("Windows", netmon.ttl_os_family(128))

    def test_linux(self):
        self.assertIn("Linux", netmon.ttl_os_family(64))

    def test_reseau(self):
        self.assertIn("équipement réseau", netmon.ttl_os_family(255))

    def test_vide(self):
        self.assertEqual("", netmon.ttl_os_family(None))


class TestClassify(unittest.TestCase):
    def test_box_passerelle(self):
        t, c, _ = netmon.classify_device(
            "192.168.1.1", "192.168.1.1", "", "", [], "")
        self.assertEqual("Box / routeur", t)
        self.assertGreater(c, 90)

    def test_imprimante(self):
        t, _, _ = netmon.classify_device(
            "192.168.1.9", "192.168.1.1", "", "",
            [("9100", "jetdirect", "")], "")
        self.assertIn("Imprimante", t)

    def test_apple_airplay(self):
        t, _, _ = netmon.classify_device(
            "192.168.1.5", "192.168.1.1", "Apple Inc.", "",
            [("7000", "airtunes", "")], "")
        self.assertIn("Apple TV", t)

    def test_iphone(self):
        t, _, _ = netmon.classify_device(
            "192.168.1.6", "192.168.1.1", "Apple Inc.", "",
            [("62078", "usbmuxd", "")], "")
        self.assertIn("iPhone", t)

    def test_chromecast_hostname(self):
        t, _, _ = netmon.classify_device(
            "192.168.1.30", "192.168.1.1", "", "chromecast-salon-ab",
            [("8009", "cast", "")], "")
        self.assertEqual("Chromecast", t)

    def test_raspberry(self):
        t, c, _ = netmon.classify_device(
            "192.168.1.20", "192.168.1.1", "Raspberry Pi Trading", "", [], "")
        self.assertEqual("Raspberry Pi", t)
        self.assertGreater(c, 90)

    def test_pc_windows_via_rdp(self):
        t, _, _ = netmon.classify_device(
            "192.168.1.40", "192.168.1.1", "", "", [("3389", "ms-wbt", "")], "")
        self.assertIn("Windows", t)

    def test_a_identifier(self):
        t, _, _ = netmon.classify_device(
            "192.168.1.66", "192.168.1.1", "", "", [], "")
        self.assertIn("À identifier", t)


class TestOui(unittest.TestCase):
    def test_repli_oui(self):
        self.assertEqual("Raspberry Pi",
                         netmon.vendor_of("B8:27:EB:11:22:33", ""))

    def test_nmap_prioritaire(self):
        self.assertEqual("Xiaomi Communications",
                         netmon.vendor_of("B8:27:EB:11:22:33",
                                          "Xiaomi Communications"))


class TestPresence(IsolateFiles):
    def test_premier_puis_deuxieme_scan(self):
        netmon.save_baseline({})
        ts1 = "2026-10-30 10:00:00"
        ts2 = "2026-10-30 10:05:00"
        # simule la boucle finale d'_scan_inner
        base = netmon.load_baseline()
        for ts in (ts1, ts2):
            rec = base.setdefault("AA:BB:CC:DD:EE:FF", {})
            rec["ip"] = "192.168.1.77"
            rec.setdefault("first_seen", ts)
            rec["last_seen"] = ts
            rec["seen"] = int(rec.get("seen", 0)) + 1
        netmon.save_baseline(base)
        rec = netmon.load_baseline()["AA:BB:CC:DD:EE:FF"]
        self.assertEqual(ts1, rec["first_seen"])
        self.assertEqual(ts2, rec["last_seen"])
        self.assertEqual(2, rec["seen"])


class TestExport(IsolateFiles):
    def test_csv_complet(self):
        netmon.save_baseline({
            "AA:11:22:33:44:55": {
                "ip": "192.168.1.7", "vendor": "Samsung", "type": "TV",
                "confidence": 80, "seen": 3, "hostname": "salon-tv",
                "first_seen": "2026-10-30 09:00:00",
                "last_seen": "2026-10-30 15:00:00",
            },
        })
        path = netmon.export_devices_csv(
            netmon.EXPORT_DIR / "netmon_test.csv")
        content = Path(path).read_text(encoding="utf-8")
        for attendu in ("192.168.1.7", "Samsung", "TV", "salon-tv"):
            self.assertIn(attendu, content)

    def test_json_complet(self):
        netmon.save_baseline({"AA:BB:CC:DD:EE:01": {"ip": "192.168.1.2"}})
        path = netmon.export_devices_json(
            netmon.EXPORT_DIR / "netmon_test.json")
        import json
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.assertIn("devices", data)
        self.assertIn("aliases", data)
        self.assertIn("ports", data)


class TestAlertes(unittest.TestCase):
    """Cooldown anti-doublon + détection d'anomalies."""

    def setUp(self):
        netmon.LAST_ALERTS = {}

    def tearDown(self):
        netmon.LAST_ALERTS = {}

    def test_alert_fresh_dedup(self):
        self.assertTrue(netmon.alert_fresh("test_key"))
        self.assertFalse(netmon.alert_fresh("test_key"))  # même alerte → cooldown
        netmon.LAST_ALERTS["test_key"] = netmon.time.time() - netmon.ALERT_COOLDOWN - 10
        self.assertTrue(netmon.alert_fresh("test_key"))  # cooldown écoulé → re-joue

    def test_ids_check_ports_nouveau_port(self):
        events = []
        netmon.ids_check_ports(
            {"ids": {"suspicious_ports": [23]}}, "192.168.1.42", "AA:BB:CC:DD:EE:FF",
            [("22", "ssh", ""), ("23", "telnet", "")], [], events,
        )
        self.assertTrue(any(e["type"] == "suspicious_port" for e in events))

    def test_ids_check_ports_port_ferme(self):
        events = []
        netmon.ids_check_ports(
            {"ids": {"suspicious_ports": []}}, "192.168.1.42", "AA:BB:CC:DD:EE:FF",
            [("22", "ssh", "")], [("23", "telnet", "")], events,
        )
        self.assertTrue(any(e["type"] == "port_closed" for e in events))

    def test_mac_change_detecte(self):
        netmon.SCAN_CYCLE = 1
        events = []
        netmon.ids_check_known_changes(
            {"ids": {"watch_known": True, "rescan_every": 2}},
            {"BB:BB:BB:BB:BB:BB": {"ip": "192.168.1.50"}},
            {"AA:AA:AA:AA:AA:AA": {"ip": "192.168.1.50"}},
            events,
        )
        self.assertTrue(any(e["type"] == "mac_changed" for e in events))

    def test_ip_change_detecte(self):
        netmon.SCAN_CYCLE = 1
        events = []
        netmon.ids_check_known_changes(
            {"ids": {"watch_known": True, "rescan_every": 2}},
            {"AA:AA:AA:AA:AA:AA": {"ip": "192.168.1.99"}},
            {"AA:AA:AA:AA:AA:AA": {"ip": "192.168.1.50"}},
            events,
        )
        self.assertTrue(any(e["type"] == "ip_changed" for e in events))


class TestReseau(unittest.TestCase):
    def test_networks_override(self):
        self.assertEqual(
            ["10.0.0.0/24", "192.168.1.0/24"],
            netmon.networks_to_scan({"networks": ["10.0.0.0/24", "192.168.1.0/24"]}),
        )

    def test_networks_vide_auto(self):
        # sans override → auto-détection (dans cet environnement : au moins un réseau)
        self.assertTrue(len(netmon.networks_to_scan({})) >= 1)

    def test_auto_prioritaire_sur_config(self):
        old = netmon.interface_networks
        netmon.interface_networks = lambda: [("wlan0", "10.1.2.0/24")]
        try:
            self.assertEqual(
                ["10.1.2.0/24"],
                netmon.networks_to_scan({"network": "192.168.1.0/24"}),
            )
        finally:
            netmon.interface_networks = old

    def test_config_utilisee_si_detection_vide(self):
        old_if, old_detect = netmon.interface_networks, netmon.detect_subnets
        netmon.interface_networks = lambda: []
        netmon.detect_subnets = lambda: ["192.168.1.0/24"]
        try:
            self.assertEqual(
                ["10.0.0.0/24"],
                netmon.networks_to_scan({"network": "10.0.0.0/24"}),
            )
        finally:
            netmon.interface_networks, netmon.detect_subnets = old_if, old_detect

    def test_wifi_prioritaire_sur_lte(self):
        old = netmon.interface_networks
        netmon.interface_networks = lambda: [
            ("wlan0", "192.168.1.0/24"),
            ("rmnet_data0", "192.0.0.0/27"),
        ]
        try:
            self.assertEqual(["192.168.1.0/24"], netmon.networks_to_scan({}))
        finally:
            netmon.interface_networks = old

    def test_ip_locales_contient_loopback(self):
        self.assertIn("127.0.0.1", netmon.local_ipv4_addresses())


class TestRobustesse(IsolateFiles):
    def test_config_fusion_defauts(self):
        cfg = netmon._merge_defaults({"network": "10.0.0.0/24"}, netmon.DEFAULT_CONFIG)
        self.assertEqual("10.0.0.0/24", cfg["network"])
        # valeurs par défaut présentes même si absentes de l'utilisateur
        self.assertTrue(cfg["ids"]["enabled"])
        self.assertEqual(8080, cfg["web"]["port"])

    def test_atomic_write(self):
        path = Path(self.tmp.name) / "atomic.json"
        netmon.atomic_write_text(path, '{"ok": true}')
        self.assertEqual({"ok": True}, netmon.json.loads(path.read_text()))
        self.assertFalse(path.with_suffix(".json.tmp").exists())

    def test_load_json_corrompu(self):
        path = Path(self.tmp.name) / "bad.json"
        path.write_text("{ pas du json", encoding="utf-8")
        self.assertEqual({}, netmon._load_json(path, {}))

    def test_historique_limite(self):
        netmon.HISTORY_FILE = Path(self.tmp.name) / "hist.jsonl"
        for i in range(5):
            netmon.append_history({"n": i})
        hist = netmon.load_history(2)
        self.assertEqual([4, 3], [h["n"] for h in hist])

    def test_export_csv_et_json(self):
        netmon.save_baseline({"AA:AA:AA:AA:AA:AA": {"ip": "192.168.1.5",
                                                   "vendor": "Test"}})
        csv_path = netmon.export_devices_csv(Path(self.tmp.name) / "d.csv")
        self.assertIn("AA:AA:AA:AA:AA:AA", csv_path.read_text(encoding="utf-8"))
        json_path = netmon.export_devices_json(Path(self.tmp.name) / "d.json")
        payload = netmon.json.loads(json_path.read_text(encoding="utf-8"))
        self.assertIn("AA:AA:AA:AA:AA:AA", payload["devices"])

    def test_version(self):
        self.assertTrue(netmon.VERSION.startswith("5."))

    def test_normalize_mac(self):
        self.assertEqual("AA:BB:CC:DD:EE:FF", netmon.normalize_mac("aabb.ccdd.eeff"))
        self.assertEqual("AA:BB:CC:DD:EE:FF", netmon.normalize_mac("aa-bb-cc-dd-ee-ff"))
        with self.assertRaises(ValueError):
            netmon.normalize_mac("pas une mac")

    def test_mac_flags(self):
        f = netmon.mac_flags("02:00:00:00:00:01")
        self.assertTrue(f["locally_administered"])
        self.assertFalse(f["multicast"])
        self.assertTrue(f["randomized"])
        self.assertTrue(netmon.mac_flags("01:00:5E:00:00:01")["multicast"])
        self.assertTrue(netmon.mac_flags("FF:FF:FF:FF:FF:FF")["broadcast"])

    def test_oui_lookup_offline(self):
        vendor, source = netmon.oui_lookup("A4:50:46:12:34:56", online=False)
        self.assertTrue(vendor)
        self.assertIn(source, ("nmap-mac-prefixes", "oui-local", ""))

    def test_analyze_mac_offline(self):
        old = netmon.load_baseline
        netmon.load_baseline = lambda: {}
        try:
            d = netmon.analyze_mac("A4:50:46:12:34:56", online=False)
        finally:
            netmon.load_baseline = old
        self.assertTrue(d["ok"])
        self.assertEqual("A4:50:46", d["oui"])
        self.assertFalse(d["known"])

    def test_interface_addresses_coherent(self):
        for iface, ip, cidr in netmon.interface_addresses():
            self.assertIn(ipaddress.ip_address(ip),
                          ipaddress.ip_network(cidr, strict=False))


    def test_scan_origin(self):
        old = netmon.interface_addresses
        netmon.interface_addresses = lambda: [
            ("wlan0", "192.168.1.118", "192.168.1.0/24"),
            ("rmnet_data0", "192.0.0.2", "192.0.0.0/27"),
        ]
        try:
            o = netmon.scan_origin("192.168.1.0/24")
            self.assertEqual(("wlan0", "192.168.1.118"),
                             (o["interface"], o["source_ip"]))
            self.assertEqual("", netmon.scan_origin("10.0.0.0/24")["interface"])
        finally:
            netmon.interface_addresses = old

    def test_honeypot_append_et_load(self):
        old = netmon.HONEYPOT_FILE
        netmon.HONEYPOT_FILE = Path(self.tmp.name) / "hp.jsonl"
        try:
            for i in range(3):
                netmon.append_honeypot({"ts": f"t{i}", "ip": f"192.168.1.{i}",
                                        "port": 9999, "preview": ""})
            events = netmon.load_honeypot(10)
            self.assertEqual(3, len(events))
            self.assertEqual("192.168.1.2", events[0]["ip"])  # plus récent d'abord
        finally:
            netmon.HONEYPOT_FILE = old

    def test_pcap_header(self):
        import struct
        hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
        parsed = netmon._pcap_header(hdr)
        self.assertIsNotNone(parsed)
        self.assertEqual("<", parsed["endian"])
        self.assertEqual(101, parsed["network"])
        self.assertIsNone(netmon._pcap_header(b"x" * 24))

    def test_parse_pcap_tcp_packet(self):
        import struct, socket as sk
        # Ethernet + IPv4 + TCP (SYN) 192.168.1.50:5555 -> 192.168.1.71:80
        eth = b"\xff" * 6 + b"\x11" * 6 + struct.pack("!H", 0x0800)
        ip = bytearray(20)
        ip[0] = 0x45
        ip[9] = 6  # TCP
        ip[12:16] = sk.inet_aton("192.168.1.50")
        ip[16:20] = sk.inet_aton("192.168.1.71")
        tcp = bytearray(20)
        struct.pack_into("!HH", tcp, 0, 5555, 80)
        tcp[13] = 0x02  # SYN
        pkt = eth + bytes(ip) + bytes(tcp)
        p = netmon._parse_pcap_packet(pkt, netmon.PCAP_LINKTYPE_ETHERNET)
        self.assertEqual("192.168.1.50", p["src"])
        self.assertEqual("192.168.1.71", p["dst"])
        self.assertEqual(80, p["dport"])
        self.assertTrue(p["flags"] & 0x02)
        self.assertIsNone(netmon._parse_pcap_packet(b"\x00" * 10,
                                                     netmon.PCAP_LINKTYPE_ETHERNET))

    def test_passive_append_et_load(self):
        old = netmon.PASSIVE_FILE
        netmon.PASSIVE_FILE = Path(self.tmp.name) / "passive.jsonl"
        try:
            netmon.append_passive({"ts": "t1", "ip": "192.168.1.9",
                                   "dst": "192.168.1.1", "ports": [1, 2],
                                   "count": 2})
            events = netmon.load_passive(10)
            self.assertEqual(1, len(events))
            self.assertEqual("192.168.1.9", events[0]["ip"])
        finally:
            netmon.PASSIVE_FILE = old

    def test_pcap_collector_status(self):
        import time as _t
        with netmon._PCAP_STATS_LOCK:
            old = dict(netmon._PCAP_STATS)
            netmon._PCAP_STATS.update({"listening": True, "last_seen": _t.time(),
                                       "packets": 5, "error": ""})
        try:
            st = netmon.pcap_collector_status()
            self.assertEqual("flowing", st["state"])
            with netmon._PCAP_STATS_LOCK:
                netmon._PCAP_STATS.update({"last_seen": 0.0})
            self.assertEqual("waiting", netmon.pcap_collector_status()["state"])
            with netmon._PCAP_STATS_LOCK:
                netmon._PCAP_STATS.update({"listening": False})
            self.assertEqual("off", netmon.pcap_collector_status()["state"])
        finally:
            with netmon._PCAP_STATS_LOCK:
                netmon._PCAP_STATS.clear()
                netmon._PCAP_STATS.update(old)


if __name__ == "__main__":
    unittest.main(verbosity=2)
