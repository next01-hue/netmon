#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""shield.py — moteur de détection d'intrusions « signaux faibles » pour netmon.

Ce module est volontairement autonome (stdlib uniquement, aucun import de
netmon) pour rester testable et réutilisable. Il reçoit :

  * des paquets décodés (TCP/UDP/DNS/ARP/DHCP) issus de PCAPdroid ;
  * l'état du réseau vu par le scan périodique (appareils, empreintes).

et renvoie une liste d'évènements :
    {"level": "CRIT"|"WARN"|"INFO", "type": "...", "msg": "...", "key": "..."}

Détecteurs embarqués
--------------------
1.  scan de ports (SYN, demi-ouvert, lent) et scans TCP exotiques (NULL/FIN/XMAS)
2.  balise périodique (beaconing type C2) : connexions régulières vers une cible
3.  tunneling DNS : labels longs / haute entropie (exfiltration)
4.  ARP-spoofing : une IP change de MAC, ARP gratuits en rafale
5.  DHCP pirate : offre DHCP émise par un serveur inconnu
6.  MAC aléatoire / usurpée : bit « locally administered » et rafales
7.  dérive d'empreinte : TTL ou hostname qui change pour un appareil connu
8.  reconnaissance locale : rafales mDNS/SSDP (balayage de services)
9.  pic de connexions (exfiltration / balayage applicatif)
10. premier contact avec un endpoint externe inconnu (nouveau C2 possible)

Utilisation en démo autonome :
    python3 shield.py --demo
"""
from __future__ import annotations

import argparse
import ipaddress
import math
import time
from collections import defaultdict

DEFAULTS = {
    "enabled": True,
    # scan de ports
    "scan_ports": 25,            # ports distincts vus depuis une même source
    "scan_targets": 10,          # cibles distinctes (scan horizontal)
    "scan_window": 20,           # fenêtre glissante (s)
    # débit par source
    "flow_window": 60,           # fenêtre de comptage des connexions
    "max_flows_per_src": 300,    # connexions/fenêtre avant alerte
    # balise périodique
    "beacon_min_hits": 8,        # nombre de contacts avant analyse
    "beacon_min_gap": 15,        # intervalle minimal entre contacts (s)
    "beacon_jitter": 0.30,       # écart-type relatif max (régularité)
    # DNS
    "dns_label_max": 30,         # longueur max d'un label
    "dns_name_max": 60,          # longueur max du nom complet
    "dns_entropy_min": 3.6,      # entropie (bits/car) d'un label suspect
    # ARP
    "arp_window": 120,           # fenêtre de conflit IP→MAC
    "arp_gratuitous_max": 6,     # ARP gratuits/fenêtre avant alerte
    # empreinte
    "ttl_tolerance": 10,         # écart TTL toléré
    "new_mac_burst": 4,          # nouvelles MAC aléatoires / 5 min
    # anti-bruit
    "cooldown": 900,             # une même alerte n'est rejouée qu'après X s
    "cooldown_crit": 300,        # cooldown des alertes critiques
}

# MAC localement administrée : 2e bit de poids faible du premier octet (0x02)
_LOCAL_BIT = 0x02

# Ports « normaux » pour un endpoint externe : pas d'alerte de nouveauté
_COMMON_OUT = {53, 80, 123, 443, 853, 8080, 8443}

_RECON_PORTS = {5353, 1900}


def is_public(ip: str) -> bool:
    """True si l'IP est publique (donc hors réseau local)."""
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def shannon_entropy(text: str) -> float:
    """Entropie de Shannon en bits par caractère (0 = trivial, ~4.7 = aléa)."""
    if not text:
        return 0.0
    counts = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def is_random_mac(mac: str) -> bool:
    """True si la MAC est localement administrée (souvent aléatoire/privée)."""
    try:
        first = int(str(mac).split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first & _LOCAL_BIT)


def _median(values):
    if not values:
        return 0.0
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def _stdev(values):
    if len(values) < 2:
        return 0.0
    mean = sum(values) / len(values)
    return math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))


class Shield:
    """Analyseur d'évènements réseau avec état glissant et anti-doublon."""

    def __init__(self, cfg=None, clock=time.time):
        self.cfg = {**DEFAULTS, **(cfg or {})}
        self.now = clock
        self.reset()

    # ------------------------------------------------------------ état
    def reset(self):
        self._scan = defaultdict(lambda: {"ports": {}, "targets": {}})
        self._flows = defaultdict(list)      # (src, dst, dport) -> [ts]
        self._src_flows = defaultdict(list)  # src -> [ts]
        self._dns = defaultdict(list)        # src -> [(ts, qname)]
        self._arp = defaultdict(dict)        # ip -> {mac: ts}
        self._gratuitous = defaultdict(list)
        self._dhcp_servers = {}              # server_id -> ts
        self._external = {}                  # ip -> first ts
        self._ttl = {}                       # mac -> ttl
        self._host = {}                      # mac -> hostname
        self._new_macs = []                  # [(ts, mac)]
        self._alerts = {}
        self._exotic = defaultdict(list)
        self.stats = {
            "packets": 0, "tcp": 0, "udp": 0, "dns": 0, "arp": 0,
            "dhcp": 0, "events": 0, "started_at": self.now(),
        }

    # ------------------------------------------------------------ utils
    def _fresh(self, key, cooldown=None):
        level_cooldown = cooldown if cooldown is not None else self.cfg["cooldown"]
        stamp = self.now()
        if stamp - self._alerts.get(key, float("-inf")) < level_cooldown:
            return False
        self._alerts[key] = stamp
        return True

    def _emit(self, events, level, typ, msg, key, cooldown=None):
        if not self._fresh(key, cooldown):
            return
        events.append({"level": level, "type": typ,
                       "msg": msg, "key": key})
        self.stats["events"] += 1

    @staticmethod
    def _prune(mapping, cutoff):
        for key in [k for k, ts in mapping.items() if ts < cutoff]:
            del mapping[key]

    # ------------------------------------------------------------ paquets
    def observe_packet(self, pkt, own_ips=frozenset()):
        """Analyse un paquet décodé et renvoie les évènements détectés."""
        events = []
        if not self.cfg.get("enabled", True) or not pkt:
            return events
        self.stats["packets"] += 1
        proto = pkt.get("proto")
        if proto == "tcp":
            self.stats["tcp"] += 1
            self._on_tcp(pkt, own_ips, events)
        elif proto == "udp":
            self.stats["udp"] += 1
            self._on_udp(pkt, own_ips, events)
        elif proto == "dns":
            self.stats["dns"] += 1
            self._on_dns(pkt, events)
        elif proto == "arp":
            self.stats["arp"] += 1
            self._on_arp(pkt, events)
        elif proto == "dhcp":
            self.stats["dhcp"] += 1
            self._on_dhcp(pkt, events)
        return events

    def _on_tcp(self, pkt, own_ips, events):
        src = pkt.get("src", "")
        dst = pkt.get("dst", "")
        dport = int(pkt.get("dport") or 0)
        flags = int(pkt.get("flags") or 0)
        now = self.now()
        own = src in own_ips

        # --- scans TCP exotiques (NULL / FIN / XMAS / sans flags utiles)
        if flags in (0, 0x01, 0x29) and dport not in (53, 80, 443):
            bucket = self._exotic[src]
            bucket.append(now)
            cutoff = now - self.cfg["scan_window"]
            self._exotic[src] = [t for t in bucket if t >= cutoff]
            if len(self._exotic[src]) >= 5:
                self._exotic[src].clear()
                self._emit(events, "WARN", "tcp_exotic",
                           f"paquets TCP anormaux (flags {flags:#04x}) depuis {src} "
                           f"— scan furtif probable",
                           f"exotic:{src}")

        # --- comptage de débit par source
        self._src_flows[src].append(now)
        cutoff = now - self.cfg["flow_window"]
        flows = [t for t in self._src_flows[src] if t >= cutoff]
        self._src_flows[src] = flows[-2000:]
        if len(flows) > self.cfg["max_flows_per_src"]:
            self._emit(events, "WARN", "flow_spike",
                       f"{len(flows)} connexions en {self.cfg['flow_window']} s "
                       f"depuis {src} — exfiltration ou balayage applicatif ?",
                       f"spike:{src}", cooldown=1800)

        # --- SYN sans ACK : scan de ports
        if not (flags & 0x02) or (flags & 0x10):
            return
        state = self._scan[src]
        state["ports"] = {p: t for p, t in state["ports"].items()
                          if t >= now - self.cfg["scan_window"]}
        state["targets"] = {t: ts for t, ts in state["targets"].items()
                            if ts >= now - self.cfg["scan_window"]}
        state["ports"][dport] = now
        state["targets"][dst] = now

        ports = len(state["ports"])
        targets = len(state["targets"])
        lan_targets = sum(1 for t in state["targets"] if not is_public(t))
        horizontal = (targets >= self.cfg["scan_targets"]
                      and lan_targets == targets)
        if ports >= self.cfg["scan_ports"] or horizontal:
            listing = ", ".join(str(p) for p in sorted(state["ports"])[:12])
            state["ports"].clear()
            state["targets"].clear()
            who = " (ton appareil)" if own else ""
            self._emit(events, "CRIT", "port_scan",
                       f"scan de ports depuis {src}{who} : {ports} ports → "
                       f"{targets} cible(s) [{listing}…]",
                       f"scan:{src}", cooldown=600)
        # chaque tentative de connexion alimente la détection de balise
        events.extend(self.note_flow(src, dst, dport))

    def _on_udp(self, pkt, own_ips, events):
        src = pkt.get("src", "")
        dport = int(pkt.get("dport") or 0)
        sport = int(pkt.get("sport") or 0)
        if dport in _RECON_PORTS or sport in _RECON_PORTS:
            now = self.now()
            bucket = self._src_flows[f"recon:{src}"]
            bucket.append(now)
            self._src_flows[f"recon:{src}"] = [
                t for t in bucket if t >= now - 60
            ]
            if len(self._src_flows[f"recon:{src}"]) >= 30:
                self._src_flows[f"recon:{src}"].clear()
                self._emit(events, "WARN", "lan_recon",
                           f"rafale de requêtes mDNS/SSDP depuis {src} — "
                           f"reconnaissance des services du réseau",
                           f"recon:{src}")

    def _on_dns(self, pkt, events):
        src = pkt.get("src", "")
        name = str(pkt.get("qname") or "").strip(".").lower()
        if not name:
            return
        labels = name.split(".")
        longest = max(labels, key=len) if labels else ""
        entropy = shannon_entropy(longest)
        suspicious = (
            len(longest) >= self.cfg["dns_label_max"]
            or len(name) >= self.cfg["dns_name_max"]
            or (len(longest) >= 12 and entropy >= self.cfg["dns_entropy_min"])
        )
        if not suspicious:
            return
        now = self.now()
        bucket = self._dns[src]
        bucket.append((now, name))
        self._dns[src] = bucket[-40:]
        recent = [n for t, n in bucket if t >= now - 120]
        if len(recent) >= 3:
            self._dns[src] = []
            self._emit(events, "WARN", "dns_tunnel",
                       f"requêtes DNS suspectes depuis {src} "
                       f"({len(recent)} noms longs/hautement variables, ex. "
                       f"« {name[:48]} ») — tunneling ou exfiltration DNS ?",
                       f"dns:{src}", cooldown=1200)

    def _on_arp(self, pkt, events):
        ip = pkt.get("src", "")
        mac = str(pkt.get("arp_mac") or "").upper()
        target = pkt.get("arp_target", "")
        op = int(pkt.get("arp_op") or 0)
        now = self.now()
        if not ip or not mac:
            return
        if op == 2:  # ARP reply
            seen = self._arp[ip]
            self._prune(seen, now - self.cfg["arp_window"])
            other = [m for m in seen if m != mac]
            seen[mac] = now
            if other:
                self._emit(events, "CRIT", "arp_spoof",
                           f"l'IP {ip} répond avec la MAC {mac} alors qu'elle "
                           f"était associée à {other[0]} — ARP-spoofing / "
                           f"interception probable",
                           f"arp:{ip}", cooldown=self.cfg["cooldown_crit"])
            if target and target == ip:  # ARP gratuit
                bucket = self._gratuitous[mac]
                bucket.append(now)
                self._gratuitous[mac] = [t for t in bucket if t >= now - 60]
                if len(self._gratuitous[mac]) >= self.cfg["arp_gratuitous_max"]:
                    self._gratuitous[mac].clear()
                    self._emit(events, "WARN", "arp_gratuitous",
                               f"rafale d'ARP gratuits de {mac} ({ip}) — "
                               f"empoisonnement de cache possible",
                               f"grat:{mac}")

    def _on_dhcp(self, pkt, events):
        server = str(pkt.get("server_id") or pkt.get("src") or "")
        if not server:
            return
        now = self.now()
        first = server not in self._dhcp_servers
        self._dhcp_servers[server] = now
        if first and len(self._dhcp_servers) > 1:
            self._emit(events, "CRIT", "dhcp_rogue",
                       f"réponse DHCP d'un second serveur ({server}) — "
                       f"DHCP pirate (passerelle/DNS détournés ?)",
                       f"dhcp:{server}", cooldown=self.cfg["cooldown_crit"])

    # ------------------------------------------------------------ scan
    def note_flow(self, src, dst, dport):
        """Enregistre un flux applicatif (PCAPdroid ou scan) pour le beaconing."""
        if not self.cfg.get("enabled", True):
            return []
        events = []
        now = self.now()
        key = (src, dst, int(dport or 0))
        hits = self._flows[key]
        hits.append(now)
        self._flows[key] = hits[-30:]

        if is_public(dst):
            if dst not in self._external:
                self._external[dst] = now
                if int(dport or 0) not in _COMMON_OUT:
                    self._emit(events, "INFO", "new_endpoint",
                               f"premier contact avec {dst}:{dport} depuis "
                               f"{src} — nouvel endpoint externe",
                               f"ext:{dst}:{dport}", cooldown=3600)

        if len(hits) >= self.cfg["beacon_min_hits"] and is_public(dst):
            gaps = [b - a for a, b in zip(hits, hits[1:]) if b > a]
            if gaps:
                med = _median(gaps)
                jitter = _stdev(gaps) / med if med else 9.9
                if med >= self.cfg["beacon_min_gap"] and jitter < self.cfg["beacon_jitter"]:
                    self._flows[key] = []
                    self._emit(events, "WARN", "beacon",
                               f"balise périodique : {len(gaps) + 1} contacts "
                               f"vers {dst}:{dport} toutes les {med:.0f} s "
                               f"(régularité {jitter:.0%}) — C2 possible",
                               f"beacon:{src}:{dst}:{dport}")
        return events

    def observe_devices(self, devices, baseline=None, now_ts=None):
        """Contrôle l'empreinte des appareils vus par le scan périodique."""
        events = []
        if not self.cfg.get("enabled", True):
            return events
        baseline = baseline or {}
        now = self.now()
        window = now - 300
        self._new_macs = [(t, m) for t, m in self._new_macs if t >= window]

        for mac, info in (devices or {}).items():
            mac_up = str(mac).upper()
            rec = baseline.get(mac_up) or baseline.get(mac) or {}

            # MAC aléatoire (localement administrée)
            if mac_up.count(":") == 5 and is_random_mac(mac_up):
                if mac_up not in {m for _t, m in self._new_macs}:
                    self._new_macs.append((now, mac_up))
                if len(self._new_macs) >= self.cfg["new_mac_burst"]:
                    self._emit(events, "WARN", "mac_burst",
                               f"{len(self._new_macs)} MAC aléatoires en 5 min — "
                               f"usurpation ou appareil qui change d'identité",
                               "mac_burst")

            # dérive TTL (OS qui change = usurpation possible)
            ttl = info.get("ttl")
            old_ttl = rec.get("ttl")
            if ttl and old_ttl and abs(int(ttl) - int(old_ttl)) > self.cfg["ttl_tolerance"]:
                self._emit(events, "WARN", "ttl_drift",
                           f"{mac_up} ({info.get('ip')}) : TTL {old_ttl} → {ttl} "
                           f"— empreinte OS différente",
                           f"ttl:{mac_up}")

            # hostname qui change
            host = (info.get("hostname") or "").strip().lower()
            old_host = (rec.get("hostname") or "").strip().lower()
            if host and old_host and host != old_host:
                self._emit(events, "WARN", "hostname_change",
                           f"{mac_up} ({info.get('ip')}) : nom d'hôte "
                           f"« {old_host} » → « {host} »",
                           f"host:{mac_up}")

        return events


def _demo():
    clock = [1000.0]
    shield = Shield(clock=lambda: clock[0])
    own = {"192.168.1.50"}

    print("— scan de ports (30 SYN) —")
    for port in range(20, 50):
        clock[0] += 0.2
        for ev in shield.observe_packet({
            "proto": "tcp", "src": "192.168.1.66", "dst": "192.168.1.10",
            "sport": 40000, "dport": port, "flags": 0x02,
        }, own):
            print(" ", ev["level"], ev["msg"])

    print("— tunneling DNS —")
    for i in range(3):
        clock[0] += 5
        for ev in shield.observe_packet({
            "proto": "dns", "src": "192.168.1.20", "dst": "1.1.1.1",
            "qname": f"a8f3c9d1e7b2{i}xq7z0k4m9p2v5n8.local.example.com",
        }):
            print(" ", ev["level"], ev["msg"])

    print("— balise périodique —")
    for i in range(9):
        clock[0] += 30
        for ev in shield.note_flow("192.168.1.30", "93.184.216.34", 443):
            print(" ", ev["level"], ev["msg"])

    print("— ARP-spoofing —")
    clock[0] += 1
    shield.observe_packet({"proto": "arp", "src": "192.168.1.1",
                           "arp_mac": "AA:BB:CC:00:00:01", "arp_op": 2})
    for ev in shield.observe_packet({"proto": "arp", "src": "192.168.1.1",
                                     "arp_mac": "AA:BB:CC:00:00:02",
                                     "arp_op": 2}):
        print(" ", ev["level"], ev["msg"])
    print("stats:", shield.stats)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Bouclier heuristique netmon")
    parser.add_argument("--demo", action="store_true", help="scénario de démonstration")
    args = parser.parse_args()
    if args.demo:
        _demo()
    else:
        parser.print_help()
