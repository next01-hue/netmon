#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
netmon — Monitoring réseau avec alertes Telegram (pensé pour Termux)

Fonctionnalités :
  - Scan du réseau local (nmap -sn) et détection des nouveaux appareils
  - Scan de ports/services (nmap -sV) sur les appareils inconnus détectés
  - Reconnaissance d'OS (nmap -O) optionnelle sur les nouveaux hôtes
  - Baseline persistante (devices.json) : la mémoire des appareils connus
  - Historique des scans (history.jsonl) consultable sur le dashboard web
  - Alertes Telegram (API officielle, via urllib — zéro dépendance)
  - Dashboard web intégré (http.server stdlib, aucune dépendance)
  - Dossier enrichi des appareils (v4) : hostname rDNS, TTL OS, bannière HTTP,
    classification heuristique (box, TV, imprimante, NAS, smartphone...)
  - Traces de présence : first_seen / last_seen / compteur de scans (v4)
  - Dossier détaillé par Telegram (/info) + export CSV/JSON (/export) (v4)
  - Dashboard web avec graphique de présence (v4)
  - Mode daemon : scan régulier en boucle
  - Mode bot : contrôle à distance via Telegram (/scan, /status...)

Utilisation :
  python3 netmon.py --scan           # un scan, affiche le résultat
  python3 netmon.py --baseline       # sauvegarde l'état actuel comme référence
  python3 netmon.py --daemon         # boucle : scan + alertes à chaque intervalle
  python3 netmon.py --bot            # scans automatiques + commandes Telegram
  python3 netmon.py --web            # dashboard web intégré (http://localhost:8080)
  python3 netmon.py --daemon --web   # charme absolu : daemon + dashboard
  python3 netmon.py --test-telegram  # envoie un message de test
"""

import argparse
import csv
import hmac
import html
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"
BASELINE_FILE = BASE_DIR / "devices.json"
HISTORY_FILE = BASE_DIR / "history.jsonl"
ALIAS_FILE = BASE_DIR / "aliases.json"
PORTS_FILE = BASE_DIR / "ports.json"
GWSTATE_FILE = BASE_DIR / "gw.json"
DNSSTATE_FILE = BASE_DIR / "dns.json"
EXPORT_DIR = BASE_DIR / "export"

# État partagé entre le daemon de scan et le bot Telegram
SCAN_LOCK = threading.Lock()
LAST_STATE = {"ts": "", "online": 0}
TP_OFFSET = 0  # offset de lecture des updates Telegram
SCAN_CYCLE = 0  # compteur de cycles pour l'IDS
LAST_ALERTS = {}  # clé d'alerte → ts (epoch) pour le cooldown anti-doublon
LAST_DIGEST = {"day": ""}  # date du dernier digest envoyé (YYYY-MM-DD)
ALERT_COOLDOWN = 3600  # secondes entre deux répétitions de la même alerte
VERSION = "5.3"
MAX_HISTORY = 500  # lignes max conservées dans history.jsonl

# ---------------------------------------------------------------- config

DEFAULT_CONFIG = {
    "network": "192.168.1.0/24",
    "interval_sec": 300,
    "notify_vanished": False,
    "os_detection": False,
    "enrich": {"enabled": True, "reverse_dns": True, "ping_ttl": True,
               "compare_gateway": True},
    "networks": [],
    "ids": {"enabled": True, "watch_known": True, "rescan_every": 2,
            "gateway_watch": True, "dns_watch": True,
            "suspicious_ports": [21, 23, 445, 3389, 5555, 5060],
            "timeout_sec": 120,
            "known_scan_args": ["-sT", "--top-ports", "100"]},
    "soc": {"enabled": True, "digest_hour": 8},
    "port_scan": {"enabled": True, "args": ["-sV", "--top-ports", "100"],
                  "timeout_sec": 120},
    "web": {"port": 8080, "bind": "0.0.0.0", "token": ""},
    "telegram": {"bot_token": "", "chat_id": ""},
}


def atomic_write_text(path, text):
    """Écriture atomique : fichier temporaire puis rename (anti-corruption)."""
    path = Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(path)
    except Exception as exc:
        print(f"[!] Écriture impossible {path} : {exc}")


def _load_json(path, default):
    """Lit un JSON ; renvoie `default` si absent ou corrompu."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except Exception as exc:
        print(f"[!] Fichier illisible {path} : {exc} (valeur par défaut)")
        return default


def _merge_defaults(cfg, defaults):
    """Fusionne la config utilisateur avec les valeurs par défaut (récursif)."""
    out = dict(defaults)
    for key, value in cfg.items():
        if isinstance(value, dict) and isinstance(defaults.get(key), dict):
            out[key] = {**defaults[key], **value}
        else:
            out[key] = value
    return out


def load_config():
    if not CONFIG_FILE.exists():
        sys.exit(
            "[!] config.json introuvable.\n"
            "    Copie le modèle :  cp config.example.json config.json\n"
            "    puis renseigne ta clé Telegram et ton réseau."
        )
    try:
        raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        sys.exit(f"[!] config.json invalide : {exc}")
    return _merge_defaults(raw, DEFAULT_CONFIG)


def load_baseline():
    return _load_json(BASELINE_FILE, {})


def save_baseline(devices):
    atomic_write_text(
        BASELINE_FILE, json.dumps(devices, indent=2, ensure_ascii=False)
    )


def load_aliases():
    """Alias lisibles des appareils : {mac: "TV du salon", ...}."""
    return _load_json(ALIAS_FILE, {})


def save_aliases(aliases):
    atomic_write_text(
        ALIAS_FILE, json.dumps(aliases, indent=2, ensure_ascii=False)
    )


def alias_of(mac):
    return load_aliases().get(mac, "")


def append_history(entry):
    """Ajoute une ligne à history.jsonl ; garde les MAX_HISTORY dernières."""
    with HISTORY_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    # historique borné : on ne garde que les MAX_HISTORY dernières lignes
    try:
        if HISTORY_FILE.stat().st_size > 500_000:
            lines = HISTORY_FILE.read_text(encoding="utf-8").splitlines()
            if len(lines) > MAX_HISTORY:
                atomic_write_text(
                    HISTORY_FILE,
                    "\n".join(lines[-MAX_HISTORY:]) + "\n",
                )
    except Exception:
        pass


def load_history(limit=200):
    if not HISTORY_FILE.exists():
        return []
    lines = HISTORY_FILE.read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    out.reverse()  # plus récent en premier
    return out


# ---------------------------------------------------------------- scan


def interface_networks():
    """[(interface, réseau IPv4)] détectés sur la machine."""
    pairs = []
    try:
        out = subprocess.run(
            ["ip", "-o", "addr", "show"],
            capture_output=True, text=True, timeout=10,
        ).stdout
        for line in out.splitlines():
            f = line.split()
            if len(f) < 4 or f[2] != "inet":
                continue
            iface, addr = f[1], f[3]
            if "/" not in addr:
                continue
            try:
                net = ipaddress.ip_network(addr, strict=False)
            except ValueError:
                continue
            if net.is_loopback or net.is_link_local:
                continue
            if (iface, str(net)) not in pairs:
                pairs.append((iface, str(net)))
    except Exception:
        pass
    return pairs


MOBILE_IFACE_PREFIXES = ("rmnet", "ccmni", "pdp", "wwan", "clat", "v4-")


def detect_subnets():
    """Détection de tous les sous-réseaux IPv4 actifs (WiFi, LTE, Ethernet)."""
    subnets = []
    for _iface, net in interface_networks():
        if net not in subnets:
            subnets.append(net)
    return subnets or ["192.168.1.0/24"]


def local_ipv4_addresses():
    """IPs IPv4 de cet appareil (pour ne pas se compter soi-même comme intrus)."""
    addrs = {"127.0.0.1"}
    try:
        out = subprocess.run(
            ["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=10
        ).stdout
        for line in out.splitlines():
            f = line.split()
            if len(f) >= 4 and f[2] == "inet":
                addrs.add(f[3].split("/")[0])
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except Exception:
        pass
    return addrs


def networks_to_scan(config):
    """Réseaux à surveiller : `networks` explicite, sinon auto-détection.

    Priorité au réseau local (Wi-Fi/Ethernet) : scanner la 4G en même temps
    n'a aucun intérêt et écrasait l'affichage avec « 0 appareil ».
    """
    raw = config.get("networks") or []
    if isinstance(raw, str):
        raw = [raw]
    nets = []
    for n in raw:
        n = str(n).strip()
        if n and n not in nets:
            nets.append(n)
    if nets:
        return nets

    pairs = interface_networks()
    lan = [net for iface, net in pairs
           if not iface.startswith(MOBILE_IFACE_PREFIXES)]
    if lan:
        return list(dict.fromkeys(lan))
    mobile = [net for _iface, net in pairs]
    if mobile:
        return list(dict.fromkeys(mobile))
    detected = detect_subnets()
    if detected == ["192.168.1.0/24"] and config.get("network"):
        return [config["network"]]
    return detected


def parse_nmap(output):
    """Parse la sortie de `nmap -sn` → {mac: {"ip":..., "vendor":...}}."""
    hosts = {}
    blocks = output.split("Nmap scan report for ")
    for block in blocks[1:]:
        ip_match = re.match(r"(\d+\.\d+\.\d+\.\d+)", block)
        if not ip_match:
            continue
        ip = ip_match.group(1)
        mac_match = re.search(
            r"MAC Address:\s*([0-9A-Fa-f:]{17})\s*(?:\(([^)]*)\))?", block
        )
        if mac_match:
            mac = mac_match.group(1).upper()
            vendor = (mac_match.group(2) or "").strip()
        else:
            # Appareil sur le même segment (pas de MAC vu par nmap) :
            # on utilise l'IP comme identifiant de secours.
            mac = f"IP:{ip}"
            vendor = ""
        hosts[mac] = {"ip": ip, "vendor": vendor}
    return hosts


def scan_network(network):
    """Scan passif (ping sweep) du réseau avec nmap."""
    nmap = shutil.which("nmap")
    if not nmap:
        raise RuntimeError("nmap est introuvable — sur Termux : pkg install nmap")
    # -sn : ping sweep seulement (pas de scan de ports) → rapide et discret
    result = subprocess.run(
        [nmap, "-sn", network],
        capture_output=True,
        text=True,
        timeout=180,
    )
    hosts = parse_nmap(result.stdout)
    combined = (result.stdout or "") + (result.stderr or "")
    # Sur Android/PRoot, nmap ne peut parfois pas lire la table de routage
    # (permission refusée) : il abandonne avec « failed to determine route ».
    # Le mode --unprivileged utilise des connexions TCP classiques et fonctionne.
    if not hosts and ("failed to determine route" in combined.lower()
                      or "quitting" in combined.lower()):
        print("[i] nmap restreint détecté — nouvelle tentative en mode non privilégié.")
        try:
            result = subprocess.run(
                [nmap, "--unprivileged", "-sn", network],
                capture_output=True, text=True, timeout=180,
            )
            hosts = parse_nmap(result.stdout)
        except Exception as exc:
            print(f"[!] Scan non privilégié échoué : {exc}")
    return hosts


# ---------------------------------------------------------------- ports


def parse_nmap_ports(output):
    """Parse la sortie `nmap -sV` → [(port, service, version)]."""
    ports = []
    for line in output.splitlines():
        m = re.match(r"^\s*(\d+)/tcp\s+open\s+(\S+)\s*(.*)$", line.strip())
        if m:
            port, service, version = m.groups()
            ports.append((port, service, version.strip()))
    return ports


def parse_nmap_os(output):
    """Récupère la conjecture d'OS dans la sortie `nmap -O`."""
    details = re.search(r"OS details:\s*(.+)", output)
    if details:
        return details.group(1).strip()
    running = re.search(r"Running:\s*(.+)", output)
    if running:
        return running.group(1).strip()
    return ""


def port_scan(ip, args, timeout):
    """Scan de ports (+ OS éventuel) sur une cible → (ports, os_guess)."""
    nmap = shutil.which("nmap")
    if not nmap:
        return [], ""
    try:
        result = subprocess.run(
            [nmap, *args, ip],
            capture_output=True, text=True, timeout=timeout
        )
        return parse_nmap_ports(result.stdout), parse_nmap_os(result.stdout)
    except Exception as exc:
        print(f"[!] Scan de ports échoué sur {ip} : {exc}")
        return [], ""


def format_port_line(entry):
    port, service, version = entry
    detail = f" ({version})" if version else ""
    return f"   • <code>{port}/tcp</code> {service}{detail}"


def build_scan_args(config):
    """Construit les arguments du scan d'enrichissement (ports + OS)."""
    ports_cfg = config.get("port_scan", {})
    args = ports_cfg.get("args", ["-sV", "--top-ports", "100"])
    if config.get("os_detection", False):
        args = args + ["-O"]
    return args, ports_cfg.get("timeout_sec", 120)


# ---------------------------------------------------------------- ids


def load_ports_base():
    """Baseline des ports ouverts par appareil : {mac: {"ts":..., "ports":[...]}}."""
    return _load_json(PORTS_FILE, {})


def save_ports_base(ports_base):
    atomic_write_text(
        PORTS_FILE, json.dumps(ports_base, indent=2, ensure_ascii=False)
    )


def _get_gateway_mac():
    """(ip, mac) de la passerelle. None si indéterminable."""
    gw_ip, gw_mac = None, None
    try:
        route = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=10,
        ).stdout
        gw_m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", route)
        if gw_m:
            gw_ip = gw_m.group(1)
    except Exception:
        pass
    if not gw_ip:
        # offshore : /proc/net/route (destination 00000000 = passerelle)
        try:
            for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                fields = line.split()
                if len(fields) > 2 and fields[1] == "00000000":
                    raw = fields[2]
                    gw_ip = ".".join(
                        str(int(raw[i:i + 2], 16)) for i in (6, 4, 2, 0)
                    )
                    break
        except Exception:
            pass
    if not gw_ip:
        return None
    try:
        neigh = subprocess.run(
            ["ip", "neigh", "show", gw_ip],
            capture_output=True, text=True, timeout=10,
        ).stdout
        mac_m = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", neigh)
        if mac_m:
            gw_mac = mac_m.group(1).upper()
    except Exception:
        pass
    if not gw_mac:
        # fallback : /proc/net/arp
        try:
            for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
                target, hw_flags, hw_addr = line.split()[0], line.split()[2], line.split()[3]
                if target == gw_ip and len(hw_addr.split(":")) == 6 and hw_addr != "00:00:00:00:00:00":
                    gw_mac = hw_addr.upper()
                    break
        except Exception:
            pass
    return (gw_ip, gw_mac) if gw_mac else None


def ids_gateway_guard(config, ids_events):
    """Gardien ARP : alerte si la MAC de la passerelle change (spoofing)."""
    cfg = config.get("ids", {})
    if not cfg.get("gateway_watch", True):
        return
    gw = _get_gateway_mac()
    if not gw:
        return
    ip, mac = gw
    state = {}
    if GWSTATE_FILE.exists():
        state = json.loads(GWSTATE_FILE.read_text(encoding="utf-8"))
    old_mac = state.get("mac", "")
    if old_mac and old_mac != mac:
        if alert_fresh(f"arp_change:{mac}", force=True):
            ids_events.append({
                "level": "CRIT",
                "type": "arp_change",
                "msg": (f"MAC de la passerelle {ip} a changé : "
                        f"{old_mac} → {mac} (attaque ARP-spoofing possible ?)"),
            })
    old_ip = state.get("ip", "")
    if old_ip and old_ip != ip:
        if alert_fresh(f"gateway_ip:{old_ip}->{ip}", force=True):
            ids_events.append({
                "level": "CRIT",
                "type": "gateway_ip_change",
                "msg": (f"IP de la passerelle {old_ip} → {ip} "
                        f"(changement de routeur ?)"),
            })
    state.update(ip=ip, mac=mac)
    atomic_write_text(GWSTATE_FILE, json.dumps(state, indent=2))


def ids_check_ports(config, ip, mac, entries, prior_ports, ids_events, warn_new=True):
    """Diff les ports + détecte les ports suspects. Retourne l'état actuel."""
    cfg = config.get("ids", {})
    suspicious = cfg.get("suspicious_ports", [21, 23, 445, 3389, 5555, 5060])
    alias = alias_of(mac)

    ports_now = []
    for port, service, _version in entries:
        ports_now.append(f"{port}/tcp {service}")
        if int(port) in suspicious:
            if not alert_fresh(f"suspicious:{ip}:{port}", force=True):
                continue
            ids_events.append({
                "level": "CRIT",
                "type": "suspicious_port",
                "msg": (f"port suspect {port}/tcp ({service}) ouvert sur {ip}"
                        + (f" ({alias})" if alias else "")),
            })
    if warn_new:
        known_refs = set(prior_ports or [])
        for ref in ports_now:
            if ref in known_refs:
                continue  # port connu et toujours ouvert → rien à signaler
            if not alert_fresh(f"new_port:{ip}:{ref}"):
                continue
            ids_events.append({
                "level": "WARN",
                "type": "new_port",
                "msg": (f"nouveau port ouvert sur {ip}"
                        + (f" ({alias})" if alias else "") + f" : {ref}"),
            })
    # ports qui disparaissent (fermeture / arrêt) → alerte INFO/WARN
    for ref in prior_ports or []:
        if ref in ports_now:
            continue
        if not alert_fresh(f"port_closed:{ip}:{ref}"):
            continue
        ids_events.append({
            "level": "WARN",
            "type": "port_closed",
            "msg": (f"port {ref} fermé sur {ip}"
                    + (f" ({alias})" if alias else "")),
        })
    return ports_now


def alert_fresh(key, cooldown=ALERT_COOLDOWN, force=False):
    """Cooldown anti-doublon : une même alerte (clé) n'est rejouée qu'après le cooldown.

    `force=True` pour les CRIT : l'alerte est toujours rejouée (escalade SOC).
    """
    now = time.time()
    last = LAST_ALERTS.get(key, 0.0)
    if not force and now - last < cooldown:
        return False
    LAST_ALERTS[key] = now
    return True


def read_dns_servers():
    """Liste les serveurs DNS visibles (resolv.conf). [] si indisponible."""
    servers = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].lower() == "nameserver":
                srv = parts[1]
                if srv not in servers:
                    servers.append(srv)
    except Exception:
        return []
    return servers


def ids_check_dns(config, ids_events):
    """Alerte CRIT si les DNS du réseau changent (détournement / rogue DNS)."""
    cfg = config.get("ids", {})
    if not cfg.get("dns_watch", True):
        return
    servers = read_dns_servers()
    if not servers:
        return
    state = {}
    if DNSSTATE_FILE.exists():
        try:
            state = json.loads(DNSSTATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            state = {}
    old = state.get("servers") or []
    if old and old != servers:
        if alert_fresh("dns_change", force=True):
            ids_events.append({
                "level": "CRIT",
                "type": "dns_change",
                "msg": (f"DNS modifié : {', '.join(old)} → {', '.join(servers)} "
                        f"(détournement / rogue DNS possible ?)"),
            })
    state["servers"] = servers
    atomic_write_text(DNSSTATE_FILE, json.dumps(state, indent=2))


def ids_check_known_changes(config, current, baseline, ids_events):
    """Anomalies sur les appareils CONNUS : IP déplacée, MAC changée."""
    cfg = config.get("ids", {})
    if not cfg.get("watch_known", True):
        return
    every = max(int(cfg.get("rescan_every", 2)), 1)
    if SCAN_CYCLE % every != 1:
        return
    ip_to_mac = {info["ip"]: mac for mac, info in current.items() if info.get("ip")}
    for mac, rec in baseline.items():
        if not isinstance(rec, dict) or not rec.get("ip"):
            continue
        now_mac = ip_to_mac.get(rec["ip"])
        if now_mac and now_mac != mac:
            if alert_fresh(f"mac_changed:{rec['ip']}"):
                ids_events.append({
                    "level": "WARN",
                    "type": "mac_changed",
                    "msg": (f"MAC de {rec['ip']} a changé : {mac} → {now_mac} "
                            f"(randomisation / usurpation ?)"),
                })
        # IP réassignée sur un même appareil connu → changement notable
        if mac in current:
            cur_ip = current[mac].get("ip")
            if rec.get("ip") and rec["ip"] != cur_ip:
                if alert_fresh(f"ip_changed:{mac}"):
                    ids_events.append({
                        "level": "WARN",
                        "type": "ip_changed",
                        "msg": (f"IP de l'appareil {mac} a changé : "
                                f"{rec['ip']} → {cur_ip}"),
                    })


# ---------------------------------------------------------------- enrich
# Dossier d'identité des appareils (v4) : hostname rDNS, TTL OS, bannière
# HTTP, classification heuristique — la partie « agent fédéral » 🕵️

OUI_EXTRA = {
    # Repli quand nmap ne fournit pas le vendeur (préfixes MAC connus)
    "00:09:B0": "Nintendo", "00:16:32": "Sony", "00:17:88": "Philips Hue",
    "00:1A:11": "Google", "3C:5A:B4": "Xiaomi", "50:C7:BF": "TP-Link",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
}

WELL_KNOWN = {
    21: "FTP", 22: "SSH (admin distante)", 23: "Telnet (⚠ non chiffré)",
    25: "SMTP (mail)", 53: "DNS", 80: "Web", 111: "RPC/NFS",
    135: "RPC Windows", 139: "NetBIOS (partage Windows)", 443: "HTTPS",
    445: "SMB (partage Windows)", 515: "Impression LPD",
    548: "Partage Apple (AFP)", 554: "RTSP (flux caméra)",
    631: "Impression IPP", 1900: "UPnP", 3389: "RDP (bureau distant)",
    5000: "NAS Synology", 5555: "ADB (⚠ Android)",
    5900: "VNC", 7000: "AirPlay", 8008: "Google Cast",
    8009: "Google Cast/Chromecast", 9100: "Impression brute (JetDirect)",
    62078: "usbmuxd (iPhone/iPad)",
}


def vendor_of(mac, nmap_vendor):
    """Vendeur : nmap en priorité, sinon banque OUI offline."""
    if nmap_vendor:
        return nmap_vendor
    return OUI_EXTRA.get(mac[:8], "")


def reverse_dns(ip):
    """Nom d'hôte (reverse DNS) d'une IP. '' si rien trouvé."""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host.rstrip(".")
    except Exception:
        return ""


def ttl_os_family(ttl):
    """Conjecture d'OS via le TTL ICMP (sur un LAN, pas de saut de routeur)."""
    if not ttl:
        return ""
    ttl = int(ttl)
    if ttl >= 240:
        return f"équipement réseau / Unix (TTL {ttl})"
    if ttl >= 120:
        return f"Windows (TTL {ttl})"
    if ttl >= 55:
        return f"Linux / Android / macOS (TTL {ttl})"
    return f"OS inconnu (TTL {ttl})"


def ping_ttl(ip):
    """TTL mesuré avec 1 ping ICMP → None si ping indisponible/échec."""
    ping = shutil.which("ping")
    if not ping:
        return None
    try:
        out = subprocess.run(
            [ping, "-c", "1", "-W", "1", ip],
            capture_output=True, text=True, timeout=5,
        ).stdout
        m = re.search(r"ttl[= ](\d+)", out, re.IGNORECASE)
        return int(m.group(1)) if m else None
    except Exception:
        return None


def http_banner(ip, port):
    """Entête HTTP « Server » / auth d'un service web. '' si rien."""
    if int(port) not in (80, 8080):
        return ""
    try:
        req = urllib.request.Request(
            f"http://{ip}:{port}/", headers={"User-Agent": "netmon/4"}
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            return (
                resp.headers.get("Server", "")
                or resp.headers.get("WWW-Authenticate", "")
            )
    except Exception:
        return ""


GW_CACHE = {"ip": ""}


def gateway_ip():
    """IP de la passerelle locale (détectée une fois puis mise en cache)."""
    if not GW_CACHE["ip"]:
        gw = _get_gateway_mac()
        if gw:
            GW_CACHE["ip"] = gw[0]
    return GW_CACHE["ip"]


def classify_device(ip, gw_ip, vendor, hostname, port_entries, os_guess):
    """Heuristique de classification → (type, confiance %, notes)."""
    apset = {int(p) for p, _s, _v in port_entries if str(p).isdigit()}
    vend = (vendor or "").lower()
    host = (hostname or "").lower()
    osl = (os_guess or "").lower()
    notes = []

    if gw_ip and ip == gw_ip:
        notes.append("c'est l'IP de la passerelle")
        return "Box / routeur", 98, notes

    if os_guess:
        notes.append(f"OS nmap : {os_guess}")

    # ---------- Apple
    if "apple" in vend:
        if 7000 in apset:
            return "Apple TV (AirPlay)", 92, notes
        if 62078 in apset:
            return "iPhone / iPad", 90, notes
        if apset & {22, 548}:
            return "Mac (SSH / partage)", 85, notes
        return "Appareil Apple (iPhone / iPad / Mac probable)", 60, notes

    # ---------- Raspberry Pi
    if "raspberry" in vend:
        return "Raspberry Pi", 95, notes

    # ---------- imprimante
    if apset & {9100, 631, 515}:
        return "Imprimante / serveur d'impression", 85, notes

    # ---------- TV / clés multimédia
    if apset & {8008, 8009}:
        if "chromecast" in host:
            return "Chromecast", 90, notes
        return "Clé HDMI / Google Cast (probable)", 75, notes
    if "roku" in vend or 9060 in apset:
        return "Box TV (Roku)", 85, notes
    if apset & {8001, 8002}:
        return "TV connectée (LG / Samsung)", 80, notes

    # ---------- caméra
    if 554 in apset:
        return "Caméra IP / NVR", 80, notes

    # ---------- NAS
    if apset & {5000, 5001, 9000}:
        return "NAS", 80, notes
    if apset & {445, 139} and "linux" in osl:
        return "Serveur / NAS Linux (Samba)", 70, notes

    # ---------- PC Windows
    if "windows" in osl:
        return "PC Windows", 85, notes
    if apset & {135, 3389}:
        return "PC Windows (RPC / RDP)", 75, notes

    # ---------- smartphones Android génériques
    if any(k in vend for k in (
            "xiaomi", "huawei", "honor", "oppo", "realme", "oneplus",
            "vivo", "motorola", "alcatel")):
        return "Smartphone / tablette Android (probable)", 70, notes

    # ---------- indices de nom d'hôte
    HOST_KEYWORDS = (
        ("iphone", "iPhone"), ("ipad", "iPad"),
        ("galaxy", "Smartphone Samsung"), ("pixel", "Smartphone Google"),
        ("android", "Smartphone Android"), ("chromecast", "Chromecast"),
        ("nest", "Enceinte / hub Google"), ("echo", "Enceinte Amazon"),
        ("syno", "NAS"), ("nas", "NAS"), ("printer", "Imprimante"),
        ("shelly", "Objet domotique (Shelly)"), ("esp-", "Objet domotique (ESP)"),
        ("hue", "Pont Hue / domotique"), ("tv", "TV / appareil multimédia"),
    )
    for kw, label in HOST_KEYWORDS:
        if kw in host:
            notes.append(f"hostname contient « {kw} »")
            return label, 80, notes

    return "À identifier (pas assez d'indices)", 15, notes


def enrich_device(ip, mac, vendor, port_entries, os_guess, enrich_cfg=None):
    """Construit le « dossier » d'un appareil (hostname, TTL, OS, type...)."""
    enrich_cfg = enrich_cfg or {}
    if not enrich_cfg.get("enabled", True):
        return {}
    host = reverse_dns(ip) if enrich_cfg.get("reverse_dns", True) else ""
    ttl = ping_ttl(ip) if enrich_cfg.get("ping_ttl", True) else None
    server = ""
    for port, _svc, _ver in port_entries:
        if int(port) in (80, 8080):
            server = http_banner(ip, int(port))
            if server:
                break
    ptype, conf, notes = classify_device(
        ip, gateway_ip() if enrich_cfg.get("compare_gateway", True) else "",
        vendor, host, port_entries, os_guess,
    )
    if server:
        notes.append(f"bannière HTTP : {server}")
    rec = {
        "hostname": host,
        "ttl": ttl,
        "os_family": ttl_os_family(ttl) if ttl else "",
        "type": ptype,
        "confidence": conf,
        "notes": notes,
    }
    if os_guess:
        rec["os"] = os_guess
    if server:
        rec["banner"] = server
    return rec




def send_telegram(config, message):
    telegram = config.get("telegram", {})
    token = telegram.get("bot_token", "")
    chat_id = telegram.get("chat_id", "")
    if not token or not chat_id:
        print("[i] Telegram non configuré — message ignoré :")
        print(message)
        return False
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = urllib.parse.urlencode(
        {
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
        }
    ).encode()
    try:
        with urllib.request.urlopen(url, data=payload, timeout=15) as resp:
            resp.read()
        return True
    except Exception as exc:
        print(f"[!] Erreur Telegram : {exc}")
        return False


def send_telegram_document(config, path, caption=""):
    """Envoie un fichier au chat (multipart/form-data, stdlib uniquement)."""
    t = config.get("telegram", {})
    if not t.get("bot_token") or not t.get("chat_id"):
        print("[i] Telegram non configuré — document non envoyé :", path)
        return False
    boundary = f"----netmon{uuid.uuid4().hex}"
    parts = []
    for key, value in (("chat_id", t["chat_id"]), ("caption", caption)):
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; "
            f"name=\"{key}\"\r\n\r\n{value}\r\n".encode()
        )
    mime = "text/csv" if path.suffix == ".csv" else "application/json"
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; "
        f"filename=\"{path.name}\"\r\nContent-Type: {mime}\r\n\r\n".encode()
    )
    parts.append(path.read_bytes() + f"\r\n--{boundary}--\r\n".encode())
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{t['bot_token']}/sendDocument",
        data=b"".join(parts),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            return bool(result.get("ok"))
    except Exception as exc:
        print(f"[!] Envoi document Telegram : {exc}")
        return False



def android_notify(title, content):
    """Notification native Android via Termux:API (silencieux si absent)."""
    binary = shutil.which("termux-notification") or "/data/data/com.termux/files/usr/bin/termux-notification"
    if not __import__("os").path.exists(binary):
        return False
    plain = re.sub(r"<[^>]+>", " ", content)
    plain = re.sub(r"\s+", " ", plain).strip()[:240]
    try:
        # Clic sur la notification → ouvre le dashboard netmon.
        # Action exécutée par Termux sans PATH : chemins absolus obligatoires.
        action = ('PATH=/data/data/com.termux/files/usr/bin am start --user 0 '
                  '-a android.intent.action.VIEW -d "http://127.0.0.1:8080"')
        subprocess.run([binary, "--title", title[:60], "--content", plain, "--id", "7373",
                        "--priority", "high", "--vibrate", "300", "--action", action],
                       timeout=15, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


def export_devices_csv(path):
    """Baseline + dossiers enrichis → tableau CSV lisible."""
    devices = load_baseline()
    aliases = load_aliases()
    ports_base = load_ports_base()
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["mac", "ip", "alias", "fabricant", "hostname", "type",
                         "confiance", "os", "premier_contact",
                         "dernier_apercu", "vus", "ports"])
        for mac, rec in devices.items():
            writer.writerow([
                mac, rec.get("ip", ""), aliases.get(mac, ""),
                rec.get("vendor", ""), rec.get("hostname", ""),
                rec.get("type", ""), rec.get("confidence", ""),
                rec.get("os_family", "") or rec.get("os", ""),
                rec.get("first_seen", ""), rec.get("last_seen", ""),
                rec.get("seen", ""),
                "; ".join(ports_base.get(mac, {}).get("ports", [])),
            ])
    return path


def export_devices_json(path):
    """« Dossier complet » JSON : baseline + alias + baseline ports."""
    payload = {
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "aliases": load_aliases(),
        "ports": load_ports_base(),
        "devices": load_baseline(),
    }
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return path


# ---------------------------------------------------------------- logique


def compare(baseline, current, notify_vanished=False):
    """Retourne les listes de nouveaux appareils et d'appareils disparus."""
    new_devices = {mac: info for mac, info in current.items() if mac not in baseline}
    vanished = (
        {mac: info for mac, info in baseline.items() if mac not in current}
        if notify_vanished
        else {}
    )
    return new_devices, vanished


def describe(mac, info):
    vendor = info.get("vendor") or "fabricant inconnu"
    typ = info.get("type", "")
    extra = f" · {typ}" if typ else ""
    line = f"📱 <code>{mac}</code> @ <code>{info['ip']}</code> ({vendor}){extra}"
    alias = alias_of(mac)
    if alias:
        line += f"\n   👤 <b>{html.escape(alias)}</b>"
    return line


def run_scan(config, baseline):
    """Point d'entrée de scan : thread-safe (daemon et bot cohabitent).

    Parcourt toutes les interfaces actives détectées (WiFi, LTE/WWAN, Ethernet).
    """
    with SCAN_LOCK:
        results = []
        for network in networks_to_scan(config):
            results.append(_scan_once(config, baseline, network))
        return results[-1] if results else {}


def _scan_once(config, baseline, network):
    """Scan d'un réseau donné → {mac: {"ip":..., "vendor":...}}."""
    print(f"[*] Scan de {network} ...")
    current = scan_network(network)
    own = local_ipv4_addresses()
    current = {mac: info for mac, info in current.items()
               if info.get("ip") not in own}
    print(f"[*] {len(current)} appareil(s) en ligne.")

    new_devices, vanished = compare(baseline, current, config.get("notify_vanished", False))

    messages = []
    ids_events = []
    history_entry = {
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "online": len(current),
        "online_ips": sorted(info["ip"] for info in current.values()),
        "new": [],
        "vanished": [info["ip"] for info in vanished.values()],
        "ids": ids_events,
    }

    ids_cfg = config.get("ids", {})
    global SCAN_CYCLE
    SCAN_CYCLE += 1
    if ids_cfg.get("enabled", True):
        ids_gateway_guard(config, ids_events)
        ids_check_dns(config, ids_events)
        ids_check_known_changes(config, current, baseline, ids_events)

    if new_devices:
        lines = "\n".join(describe(mac, info) for mac, info in new_devices.items())
        messages.append(f"🚨 <b>Nouveaux appareils sur le réseau</b>\n{lines}")
        for mac, info in new_devices.items():
            print(f"  [+] NOUVEAU : {mac} @ {info['ip']} ({info['vendor'] or '?'})")

        # Scan d'enrichissement (ports, services, OS) sur les nouveaux appareils
        ports_cfg = config.get("port_scan", {})
        if ports_cfg.get("enabled", False):
            args, timeout = build_scan_args(config)
            for mac, info in new_devices.items():
                ip = info["ip"]
                print(f"  [*] Scan de ports sur {ip} ...")
                entries, os_guess = port_scan(ip, args, timeout)
                dossier = enrich_device(
                    ip, mac, info.get("vendor", ""), entries, os_guess,
                    config.get("enrich", {}),
                )
                baseline.setdefault(mac, {}).update(dossier)
                device_record = {
                    "mac": mac,
                    "ip": ip,
                    "vendor": info.get("vendor", ""),
                    "ports": [f"{p}/tcp {s}" for p, s, _ in entries[:15]],
                    "os": os_guess,
                    **dossier,
                }
                history_entry["new"].append(device_record)

                if entries:
                    print(f"      {len(entries)} port(s) ouvert(s).")
                    details = "\n".join(format_port_line(e) for e in entries[:15])
                    msg = f"🔍 <b>{ip}</b> — {len(entries)} port(s) ouvert(s)\n{details}"
                else:
                    msg = f"🔍 <b>{ip}</b> — aucun port ouvert détecté"

                if os_guess:
                    msg += f"\n💻 OS probable : {os_guess}"
                    print(f"      OS : {os_guess}")
                messages.append(msg)

                # IDS : premier état des ports d'un nouvel appareil
                if entries:
                    ports_base = load_ports_base()
                    ports_now = ids_check_ports(
                        config, ip, mac, entries, [], ids_events, warn_new=False
                    )
                    ports_base[mac] = {"ts": history_entry["ts"], "ports": ports_now}
                    save_ports_base(ports_base)

        else:
            # Scan de ports désactivé : dossier léger (rDNS, TTL, classification)
            for mac, info in new_devices.items():
                dossier = enrich_device(
                    info["ip"], mac, info.get("vendor", ""), [], "",
                    config.get("enrich", {}),
                )
                baseline.setdefault(mac, {}).update(dossier)

    # IDS : pulse périodique sur les appareils CONNUS, même sans nouveaux
    # (diff des ports + rafraîchissement du dossier d'identité)
    if ids_cfg.get("watch_known", True):
        every = max(int(ids_cfg.get("rescan_every", 2)), 1)
        if SCAN_CYCLE % every == 1:
            args_known = ids_cfg.get(
                "known_scan_args", ["-sT", "--top-ports", "100"]
            )
            timeout = int(ids_cfg.get("timeout_sec", 120))
            ports_base = load_ports_base()
            for mac, info in current.items():
                if mac not in baseline:  # nouveaux : déjà traités ci-dessus
                    continue
                ip_known = info["ip"]
                print(f"  [*] IDS pulse sur {ip_known} ...")
                entries_k, os_k = port_scan(ip_known, args_known, timeout)
                if not entries_k:
                    continue  # scan vide (éteint/bloqué) : on ne casse pas la base
                prior = ports_base.get(mac, {}).get("ports", [])
                ports_now = ids_check_ports(
                    config, ip_known, mac, entries_k, prior, ids_events
                )
                ports_base[mac] = {"ts": history_entry["ts"], "ports": ports_now}
                save_ports_base(ports_base)
                # le dossier d'identité se rafraîchit au même rythme
                baseline.setdefault(mac, {}).update(
                    enrich_device(
                        ip_known, mac, info.get("vendor", ""), entries_k, os_k,
                        config.get("enrich", {}),
                    )
                )

    if vanished:
        lines = "\n".join(describe(mac, info) for mac, info in vanished.items())
        messages.append(f"💤 <b>Appareils absents</b>\n{lines}")

    for ev in ids_events:
        icon = "🔴" if ev["level"] == "CRIT" else "🟠"
        print(f"  ⚠️ IDS [{ev['level']}] {ev['msg']}")
        messages.append(f"🛡️ <b>netmon IDS</b>\n{icon} <b>{ev['level']}</b> — {ev['msg']}")

    append_history(history_entry)

    for msg in messages:
        send_telegram(config, msg)
        # Notification Android native (Termux:API)
        title = msg.splitlines()[0].replace("<b>", "").replace("</b>", "")[:60] or "netmon"
        android_notify(title, msg)

    # Suivi de présence : first_seen / last_seen / compteur, sans écraser
    # les dossiers enrichis déjà enregistrés.
    now_ts = history_entry["ts"]
    for mac, info in current.items():
        rec = baseline.setdefault(mac, {})
        rec["ip"] = info["ip"]
        rec["vendor"] = info.get("vendor", "") or rec.get("vendor", "")
        rec.setdefault("first_seen", now_ts)
        rec["last_seen"] = now_ts
        rec["seen"] = int(rec.get("seen", 0)) + 1
        rec.setdefault("ports", [])
    save_baseline(baseline)

    LAST_STATE.update(ts=history_entry["ts"], online=len(current))
    print(f"[*] Baseline mise à jour ({time.strftime('%H:%M:%S')}).")
    return current


def compose_daily_digest(config):
    """Compose le digest quotidien : résumé des scans + alertes IDS."""
    hist = load_history(200)
    scans = [h for h in hist if h.get("ts")]
    news = [n for h in hist for n in h.get("new") or []]
    events = [e for h in hist for e in h.get("ids") or []]
    crits = [e for e in events if e.get("level") == "CRIT"]
    warns = [e for e in events if e.get("level") == "WARN"]
    lines = [
        f"📅 <b>Digest journalier netmon</b> — {datetime.now().strftime('%Y-%m-%d')}",
        f"🕐 Scans enregistrés : {len(scans)}",
        f"📱 Nouveaux appareils détectés (historique) : {len(news)}",
        f"🛡️ Alertes IDS : {len(events)} (🔴 {len(crits)} critiques · 🟠 {len(warns)} warnings)",
    ]
    if news:
        lines.append("🚨 Nouveaux (derniers) : " + ", ".join(
            f"<code>{html.escape(str(n.get('ip') or '?'))}</code>" for n in news[-5:]
        ))
    if crits:
        lines.append("🔴 Dernières critiques :")
        for e in crits[-5:]:
            lines.append(f"• {html.escape(str(e.get('msg') or ''))}")
    lines.append("🏛️ Tape /status, /events ou /scan pour intervenir en direct.")
    return "\n".join(lines)


def send_daily_digest(config):
    """Envoie le digest quotidien sur Telegram (+ notification Android)."""
    msg = compose_daily_digest(config)
    send_telegram(config, msg)
    title = msg.splitlines()[0].replace("<b>", "").replace("</b>", "")[:60] or "netmon"
    android_notify(title, msg)
    LAST_DIGEST["day"] = datetime.now().strftime("%Y-%m-%d")


def run_daemon(config):
    interval = config.get("interval_sec", 300)
    soc_cfg = config.get("soc", {})
    digest_hour = int(soc_cfg.get("digest_hour", 8))
    print(f"[*] Mode daemon : scan toutes les {interval} s. Ctrl+C pour arrêter.")
    baseline = load_baseline()
    last_digest_day = ""
    while True:
        try:
            run_scan(config, baseline)
        except Exception as exc:
            print(f"[!] Erreur pendant le scan : {exc}")
        now = datetime.now()
        if soc_cfg.get("enabled", True) and now.hour >= digest_hour:
            day = now.strftime("%Y-%m-%d")
            if last_digest_day != day:
                last_digest_day = day
                try:
                    send_daily_digest(config)
                except Exception as exc:
                    print(f"[!] Envoi digest : {exc}")
        time.sleep(interval)


# ---------------------------------------------------------------- bot telegram


def telegram_get_updates(config, wait=15):
    """Récupère les messages reçus par le bot (polling). → tokens safe"""
    global TP_OFFSET
    t = config.get("telegram", {})
    url = (
        f"https://api.telegram.org/bot{t['bot_token']}/getUpdates"
        f"?timeout={wait}&offset={TP_OFFSET}"
    )
    try:
        with urllib.request.urlopen(url, timeout=wait + 10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        print(f"[!] getUpdates : {exc}")
        return []
    out = []
    for upd in data.get("result", []):
        TP_OFFSET = max(TP_OFFSET, upd["update_id"] + 1)
        msg = upd.get("message") or {}
        text = (msg.get("text") or "").strip()
        chat_id = (msg.get("chat") or {}).get("id")
        if text and chat_id:
            out.append((chat_id, text))
    return out



def network_context(config):
    devices = load_baseline()
    hist = load_history(5)
    last = hist[-1] if hist else {}
    ports_base = load_ports_base()
    events = [e for h in hist for e in h.get("ids", [])]
    lines = []
    lines.append(f"Appareils connus : {len(devices)}")
    lines.append(f"Dernier scan : {last.get('ts', 'aucun')} — {last.get('online', 0)} en ligne, {len(last.get('new', []))} nouveau(x)")
    # ports à risque
    risky = []
    for mac, rec in devices.items():
        for port in (rec.get("ports") or ports_base.get(mac, {}).get("ports", []) or []):
            num = None
            try:
                num = int(str(port).split("/")[0])
            except ValueError:
                pass
            if num in (21, 23, 135, 139, 445, 3306, 3389, 5432, 5900, 6379, 27017):
                risky.append((rec.get("ip", mac), num))
    if risky:
        lines.append("Ports à risque détectés : " + ", ".join(f"{ip}:{port}" for ip, port in risky[:8]))
    else:
        lines.append("Aucun port à haut risque détecté.")
    if events:
        lines.append(f"Événements IDS récents : {len(events)}")
        for e in events[-5:]:
            lines.append(f"• [{e.get('level')}] {e.get('msg', '')}")
    return "\n".join(lines)


def network_tips(config):
    devices = load_baseline()
    hist = load_history(5)
    last = hist[-1] if hist else {}
    tips = []
    tips.append("🛡️ <b>Conseils pour sécuriser ton réseau</b>")
    tips.append("• Change le mot de passe admin de ta box et désactive le WPS.")
    tips.append("• Utilise WPA3 (ou WPA2 + mot de passe long) pour le Wi-Fi.")
    tips.append("• Ferme les ports inutiles (21 FTP, 23 Telnet, 445 SMB, 3389 RDP).")
    tips.append("• Garde le firmware de la box à jour.")
    tips.append("• Surveille les nouveaux appareils : un inconnu = alerte immédiate.")
    if (last.get("new") or []):
        tips.append("• Des nouveaux appareils ont été détectés au dernier scan — vérifie qu'ils sont légitimes.")
    if not devices:
        tips.append("• Lance d'abord /scan pour établir la baseline.")
    tips.append("\nTape /status, /devices, /info <ip>, /events ou /export pour plus de détails.")
    return "\n".join(tips)


def chat_reply(config, text):
    low = text.lower()
    if any(w in low for w in ("combien", "nombre", "appareil")):
        n = len(load_baseline())
        return f"📱 Tu as <b>{n}</b> appareil(s) connu(s) dans la baseline.\nTape /devices pour la liste."
    if any(w in low for w in ("nouveau", "intrusion", "suspect")):
        hist = load_history(1)
        news = hist[0].get("new", []) if hist else []
        if not news:
            return "✅ Aucun nouvel appareil au dernier scan.\nJe t'alerterai sur Telegram si un inconnu se connecte."
        lines = [f"• <code>{n['ip']}</code> {n.get('vendor','?')}" for n in news]
        return "🚨 <b>Nouveaux appareils :</b>\n" + "\n".join(lines)
    if any(w in low for w in ("port", "risque", "danger")):
        return network_context(config) + "\n\n" + "Ports à haut risque : 21, 23, 445, 3306, 3389, 5900. Ferme-les si inutiles."
    if any(w in low for w in ("conseil", "tip", "astuce", "aide", "help")):
        return network_tips(config)
    if any(w in low for w in ("statut", "status", "etat", "état")):
        ctx = network_context(config)
        return "📊 <b>Statut réseau</b>\n" + ctx
    # défaut
    return ("Je suis ton assistant réseau. Je peux t'aider avec :\n"
            "• /status — état du réseau\n"
            "• /devices — appareils connus\n"
            "• /info <ip> — dossier détaillé\n"
            "• /events — alertes IDS\n"
            "• /scan — scan immédiat\n"
            "• /export — export CSV/JSON\n\n"
            "Ou pose-moi une question en français (ex. « combien d'appareils ? », « conseil sécurité »).")


def bot_respond(config, chat_id, text):
    """Traite une commande Telegram (/scan, /status...) et répond."""
    cmd = text.split()[0].split("@")[0].lower()

    if cmd in ("/start", "/help", "/commands"):
        send_telegram(config, (
            "🤖 <b>netmon — commandes</b>\n"
            "/status — dernier scan (heure, nb en ligne)\n"
            "/diag — diagnostic réseau (Wi-Fi, IP, cibles du scan)\n"
            "/scan — lancer un scan immédiatement\n"
            "/devices — appareils connus\n"
            "/name <ip> <nom> — renommer un appareil (ex : /name 192.168.1.42 TV salon)\n"
            "/unknown — nouveaux du dernier scan\n"
            "/recent — 5 derniers scans\n"
            "/events — dernières alertes IDS\n"
            "/info <ip> — dossier détaillé d'un appareil 🕵️\n"
            "/tip — conseils de sécurité\n"
            "/analyse — analyse complète du réseau\n"
            "/digest — résumé quotidien SOC (scans + alertes)\n"
            "/export — récupérer la base en document (csv ou json)\n"
            "Ou écris en français : combien d'appareils, ports à risque, conseil…"
        ))
    elif cmd == "/status":
        if LAST_STATE["ts"]:
            send_telegram(config, (
                f"📊 <b>Dernier scan</b>\n"
                f"🕐 {html.escape(LAST_STATE['ts'])}\n"
                f"📶 {LAST_STATE['online']} appareil(s) en ligne"
            ))
        else:
            send_telegram(config, "⏳ Aucun scan effectué — attends le premier scan.")
    elif cmd == "/diag":
        d = network_diagnostics(config)
        w = d.get("wifi") or {}
        send_telegram(config, (
            "🛰️ <b>Diagnostic réseau</b>\n"
            f"🎯 Cibles du scan : {html.escape(', '.join(d.get('targets') or []) or '—')}\n"
            f"📍 IP locale : {html.escape(', '.join(d.get('local_ips') or []) or '—')}\n"
            f"📶 Wi-Fi : {html.escape(str(w.get('ssid') or '—'))} "
            f"({html.escape(str(w.get('state') or 'inconnu'))})\n"
            f"🧭 nmap : {'OK' if d.get('nmap') else 'absent'}"
        ))
    elif cmd == "/scan":
        send_telegram(config, "⏳ Scan en cours...")
        run_scan(config, load_baseline())
    elif cmd == "/name":
        parts = text.split(maxsplit=2)
        if len(parts) < 3:
            send_telegram(config,
                          "💡 Usage : /name <ip_ou_mac> <petit nom>\n"
                          "ex : /name 192.168.1.42 TV du salon")
            return
        target, label = parts[1], parts[2].strip()
        devices = load_baseline()
        mac = None
        if target.upper() in devices:
            mac = target.upper()
        else:
            for m, info in devices.items():
                if info["ip"] == target:
                    mac = m
                    break
        if not mac:
            send_telegram(config, f"🤔 {target} introuvable — regarde /devices")
            return
        aliases = load_aliases()
        aliases[mac] = label
        save_aliases(aliases)
        info = devices[mac]
        send_telegram(config, (
            f"🏷️ Alias enregistré !\n"
            f"<code>{html.escape(info['ip'])}</code> → "
            f"<b>{html.escape(label)}</b>"
        ))
    elif cmd == "/devices":
        devices = load_baseline()
        if not devices:
            send_telegram(config, "📭 Baseline vide — lance d'abord /scan")
            return
        aliases = load_aliases()
        lines = []
        for info in list(devices.values())[:15]:
            ip = html.escape(info["ip"])
            vendor = html.escape(info.get("vendor") or "inconnu")
            alias = next(
                (a for m, a in aliases.items() if devices[m]["ip"] == info["ip"]),
                ""
            )
            tag = f" 👤 <b>{html.escape(alias)}</b>" if alias else ""
            typ = f" · {html.escape(str(info['type']))}" if info.get("type") else ""
            last_seen = info.get("last_seen", "")
            last = f" ({html.escape(last_seen)})" if last_seen else ""
            lines.append(f"• <code>{ip}</code> {vendor}{typ}{tag}{last}")
        more = f"\n... et {len(devices) - 15} autres" if len(devices) > 15 else ""
        send_telegram(config, f"📱 <b>{len(devices)} appareil(s) connu(s)</b>\n" + "\n".join(lines) + more)
    elif cmd == "/events":
        evts = [e for h in load_history(10) for e in h.get("ids", [])]
        if not evts:
            send_telegram(config, "✅ Aucun événement IDS — réseau calme.")
            return
        lines = []
        for e in evts[:10]:
            icon = "🔴" if e["level"] == "CRIT" else "🟠"
            lines.append(f"{icon} <b>{e['level']}</b> — {html.escape(e['msg'])}")
        send_telegram(config, "🛡️ <b>Alertes IDS récentes</b>\n" + "\n".join(lines))
    elif cmd == "/unknown":
        hist = load_history(1)
        news = hist[0]["new"] if hist else []
        if news:
            lines = []
            for n in news:
                os_part = f" · OS: {n['os']}" if n.get("os") else ""
                lines.append(
                    f"🚨 <code>{html.escape(n['ip'])}</code> "
                    f"{html.escape(n['vendor'] or '?')}{os_part}"
                )
            send_telegram(config,
                          f"🔍 <b>Appareils du dernier scan</b>\n" + "\n".join(lines))
        else:
            send_telegram(config, "✅ Aucun nouvel appareil au dernier scan.")
    elif cmd == "/recent":
        hist = load_history(5)
        if not hist:
            send_telegram(config, "📭 Aucun historique pour l'instant.")
            return
        lines = "\n".join(
            f"• {html.escape(h['ts'])} — {h['online']} en ligne — "
            f"{len(h['new'])} nouveau(x)"
            for h in hist
        )
        send_telegram(config, f"📜 <b>5 derniers scans</b>\n{lines}")
    elif cmd == "/info":
        parts = text.split()
        if len(parts) < 2:
            send_telegram(config, "💡 Usage : /info <ip_ou_mac>")
            return
        target = parts[1]
        devices = load_baseline()
        mac = next(
            (m for m in devices
             if devices[m].get("ip") == target or m == target.upper()),
            None,
        )
        if not mac:
            send_telegram(config,
                          f"🤔 {html.escape(target)} inconnu — regarde /devices")
            return
        rec = devices[mac]
        alias = alias_of(mac)
        ports_base = load_ports_base().get(mac, {}).get("ports", [])
        lines = [
            f"🕵️ <b>Dossier : {html.escape(rec.get('ip', '?'))}</b>",
            f"• MAC : <code>{mac}</code>",
        ]
        if alias:
            lines.append(f"• 👤 Alias : <b>{html.escape(alias)}</b>")
        if rec.get("vendor"):
            lines.append(f"• Fabricant : {html.escape(rec['vendor'])}")
        if rec.get("hostname"):
            lines.append(f"• Hostname : {html.escape(rec['hostname'])}")
        if rec.get("type"):
            lines.append(
                f"• Type : <b>{html.escape(str(rec['type']))}</b>"
                f" (confiance {rec.get('confidence', '?')}%)"
            )
        if rec.get("os_family"):
            lines.append(f"• OS : {html.escape(rec['os_family'])}")
        if rec.get("os"):
            lines.append(f"• OS nmap : {html.escape(rec['os'])}")
        if rec.get("banner"):
            lines.append(f"• Bannière HTTP : {html.escape(str(rec['banner']))}")
        if rec.get("first_seen"):
            lines.append(
                f"• 1er contact : {html.escape(str(rec['first_seen']))} · dernier : "
                f"{html.escape(str(rec.get('last_seen', '')))} · vu "
                f"{rec.get('seen', '?')} fois"
            )
        if ports_base:
            lines.append("• Ports ouverts : " +
                         html.escape(" , ".join(ports_base[:10])))
        for note in rec.get("notes", [])[:5]:
            lines.append(f"   ℹ️ {html.escape(str(note))}")
        send_telegram(config, "\n".join(lines))
    elif cmd == "/export":
        kind = "json" if "json" in text.lower() else "csv"
        EXPORT_DIR.mkdir(exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = EXPORT_DIR / f"netmon_{stamp}.{kind}"
        if kind == "json":
            export_devices_json(path)
        else:
            export_devices_csv(path)
        ok = send_telegram_document(config, path, caption="📦 Export netmon v4")
        if not ok:
            send_telegram(config, f"📄 Export écrit ici : {path}")
    elif cmd == "/digest":
        send_telegram(config, compose_daily_digest(config))
    elif cmd in ("/tip", "/conseil", "/astuce"):
        send_telegram(config, network_tips(config))
    elif cmd in ("/analyse", "/analyse_reseau", "/analyse-reseau"):
        send_telegram(config, "📊 <b>Analyse réseau</b>\n" + network_context(config) + "\n\n" + network_tips(config))
    elif cmd in ("/aide",):
        send_telegram(config, "🤖 <b>netmon — aide</b>\n"
                      "/status /devices /info <ip> /events /scan /export /tip /analyse\n"
                      "Ou écris en français : « combien d'appareils », « conseil sécurité », « ports à risque »…")
    elif not text.startswith("/"):
        send_telegram(config, chat_reply(config, text))
    else:
        send_telegram(config, "🤔 Commande inconnue — /help pour la liste. Ou écris en français, je comprends plusieurs questions.")


def run_bot(config):
    """Mode bot : scans périodiques en tâche de fond + commandes Telegram."""
    interval = config.get("interval_sec", 300)

    def periodic():
        baseline = load_baseline()
        while True:
            try:
                run_scan(config, baseline)
            except Exception as exc:
                print(f"[!] Scan périodique : {exc}")
            time.sleep(interval)

    threading.Thread(target=periodic, daemon=True).start()

    allowed_chat = str(config["telegram"]["chat_id"])
    print("[*] Bot Telegram lancé — envoie /help dans ton chat !")
    while True:
        try:
            updates = telegram_get_updates(config)
        except Exception as exc:  # ne jamais laisser mourir le daemon
            print(f"[!] Boucle Telegram : {exc}")
            updates = []
        for chat_id, text in updates:
            if str(chat_id) != allowed_chat:
                print(f"[!] Commande refuse de champ {chat_id} (non autorise).")
                continue
            print(f"[*] Commande Telegram : {text}")
            try:
                bot_respond(config, chat_id, text)
            except Exception as exc:
                # une commande qui plante ne doit pas arrêter la surveillance
                print(f"[!] Erreur de traitement de « {text} » : {exc}")
        time.sleep(1)


# ---------------------------------------------------------------- web


def local_ips():
    """IPs où le dashboard est joignable (pour l'affichage de l'URL)."""
    ips = sorted(ip for ip in local_ipv4_addresses() if ip != "127.0.0.1")
    if ips:
        return ips
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ("127.0.0.1", "0.0.0.0") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


_DIAG_CACHE = {"ts": 0.0, "wifi": {}}


def wifi_status():
    """État Wi-Fi Android via Termux:API (mis en cache 30 s)."""
    now = time.time()
    if now - _DIAG_CACHE["ts"] < 30:
        return _DIAG_CACHE["wifi"]
    wifi = {}
    exe = shutil.which("termux-wifi-connectioninfo")
    if exe:
        try:
            out = subprocess.run([exe], capture_output=True, text=True, timeout=8).stdout
            raw = json.loads(out or "{}")
            wifi = {
                "ssid": raw.get("ssid") or "",
                "ip": raw.get("ip") or "",
                "state": raw.get("supplicant_state") or "",
                "connected": bool(raw.get("ip") and raw.get("ip") != "0.0.0.0"
                                  and raw.get("supplicant_state") == "COMPLETED"),
            }
        except Exception as exc:
            wifi = {"error": str(exc)}
    _DIAG_CACHE.update(ts=now, wifi=wifi)
    return wifi


def network_diagnostics(config):
    """Photo de l'environnement réseau : interfaces, cibles, Wi-Fi, nmap."""
    return {
        "ok": True,
        "local_ips": local_ips(),
        "subnets": detect_subnets(),
        "targets": networks_to_scan(config),
        "wifi": wifi_status(),
        "nmap": shutil.which("nmap") or "",
    }


PAGE = """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>netmon 🛡️</title>
<meta name="theme-color" content="#f6f8fb">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect x='3' y='3' width='58' height='58' rx='15' fill='%232563eb'/%3E%3Cg fill='none' stroke='%23ffffff' stroke-width='3' stroke-linecap='round'%3E%3Cpath d='M24 20a17 17 0 0 0 0 24'/%3E%3Cpath d='M40 20a17 17 0 0 1 0 24'/%3E%3Cpath d='M29 25a10 10 0 0 0 0 14'/%3E%3Cpath d='M35 25a10 10 0 0 1 0 14'/%3E%3C/g%3E%3Ccircle cx='32' cy='32' r='4' fill='%23ffffff'/%3E%3C/svg%3E">
<link rel="manifest" href="/manifest.webmanifest">
<style>
  :root {
    color-scheme: light;
    --bg:#f6f8fb;
    --surface:#ffffff;
    --line:#e5eaf1;
    --soft:#f1f5f9;
    --text:#0f172a;
    --muted:#64748b;
    --blue:#2563eb;
    --blue-dark:#1d4ed8;
    --blue-soft:#eff6ff;
    --teal:#0d9488;
    --green:#16a34a;
    --orange:#d97706;
    --purple:#7c3aed;
    --red:#dc2626;
    --shadow:0 1px 2px rgba(15,23,42,.04), 0 12px 32px -22px rgba(15,23,42,.35);
    --hx-mint:#0d9488;
    --hx-blue:#2563eb;
    --hx-violet:#7c3aed;
    --hx-gold:#d97706;
    --hx-rose:#dc2626;
  }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin:0; min-width:320px; color:var(--text);
    background:
      radial-gradient(900px 380px at 12% -10%, #e0ecff 0%, transparent 60%),
      radial-gradient(700px 320px at 92% -6%, #e6fffb 0%, transparent 55%),
      var(--bg);
    font:14px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }
  button, a { font:inherit; }
  button { border:0; cursor:pointer; }
  a { color:var(--blue); text-decoration:none; }
  a:hover { text-decoration:underline; }
  .app { max-width:1180px; margin:0 auto; padding:0 20px 32px; }

  /* ---------- topbar ---------- */
  .topbar {
    position:sticky; top:0; z-index:20;
    display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;
    height:70px; margin:0 -20px 18px; padding:0 20px;
    background:rgba(255,255,255,.82); backdrop-filter:blur(14px);
    border-bottom:1px solid var(--line);
  }
  .brand { display:flex; align-items:center; gap:11px; font-weight:800; font-size:21px; letter-spacing:-.5px; color:#0b1220; }
  .brand-logo { display:inline-flex; width:34px; height:34px; }
  .brand-logo svg { width:100%; height:100%; display:block; animation:logoGlow 5s ease-in-out infinite; border-radius:10px; }
  @keyframes logoGlow { 0%,100% { filter:drop-shadow(0 3px 8px rgba(37,99,235,.22)); } 50% { filter:drop-shadow(0 5px 16px rgba(37,99,235,.42)); } }
  .live {
    display:flex; align-items:center; gap:6px; padding:6px 10px;
    color:#047857; background:#ecfdf5; border:1px solid #a7f3d0; border-radius:999px;
    font-size:9px; font-weight:800; letter-spacing:.09em;
  }
  .live i { width:6px; height:6px; border-radius:50%; background:#10b981; box-shadow:0 0 0 3px rgba(16,185,129,.16); animation:netmonPulse 1.8s ease-in-out infinite; }
  .top-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .top-actions button {
    position:relative; display:grid; place-items:center; width:38px; height:38px; padding:0;
    color:#475569; background:#fff; border:1px solid var(--line); border-radius:11px;
    box-shadow:0 1px 2px rgba(15,23,42,.04);
    transition:transform .16s, border-color .16s, box-shadow .16s, color .16s, background .16s;
  }
  .top-actions button:hover { color:var(--blue); border-color:#bfdbfe; background:var(--blue-soft); transform:translateY(-1px); box-shadow:0 8px 20px -14px rgba(37,99,235,.5); }
  .top-actions button:active { transform:translateY(0) scale(.97); }
  .top-actions .pill { width:auto; min-width:74px; padding:0 12px; font-size:10px; font-weight:800; letter-spacing:.07em; color:var(--blue); }
  .top-actions .pill:hover { color:#fff; background:var(--blue); border-color:transparent; }
  .top-actions .top-avatar { width:36px; height:36px; border-radius:50%; font-size:12px; font-weight:800; color:#fff; background:linear-gradient(135deg,#60a5fa,#2563eb); border:0; }

  /* ---------- stats ---------- */
  .hero { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:0 0 16px; animation:panelIn .5s ease both; }
  .stat {
    position:relative; overflow:hidden;
    border:1px solid var(--line); border-top:3px solid var(--blue); border-radius:14px;
    background:var(--surface); padding:14px 15px; box-shadow:var(--shadow);
    cursor:pointer; transition:transform .18s, border-color .18s, box-shadow .18s;
  }
  .stat:nth-child(2) { border-top-color:var(--teal); }
  .stat:nth-child(3) { border-top-color:var(--orange); }
  .stat:nth-child(4) { border-top-color:var(--purple); }
  .stat:nth-child(5) { border-top-color:var(--red); }
  .stat:hover { transform:translateY(-2px); box-shadow:0 2px 4px rgba(15,23,42,.05), 0 18px 34px -22px rgba(37,99,235,.55); }
  .stat:focus-visible { outline:2px solid var(--blue); outline-offset:2px; }
  .stat span { display:block; font-size:10px; letter-spacing:.05em; text-transform:uppercase; color:var(--muted); font-weight:700; }
  .stat b { display:block; margin-top:7px; font-size:26px; font-weight:800; letter-spacing:-.8px; color:#0b1220; font-variant-numeric:tabular-nums; }
  .stat small { display:block; margin-top:3px; color:#94a3b8; font-size:10px; }

  /* ---------- tabs ---------- */
  .tabs {
    display:inline-flex; gap:4px; margin:0 0 16px; padding:4px;
    background:#eef2f7; border:1px solid #e2e8f0; border-radius:12px;
  }
  .tab {
    padding:8px 15px; border-radius:9px; border:1px solid transparent; background:transparent;
    color:#64748b; font-size:12px; font-weight:700; white-space:nowrap;
    transition:background .16s, color .16s, box-shadow .16s, transform .16s;
  }
  .tab:hover { color:#0f172a; background:rgba(255,255,255,.7); }
  .tab.active { color:var(--blue-dark); background:#fff; box-shadow:0 1px 3px rgba(15,23,42,.12); }
  .net-hint {
    margin:0 0 16px; padding:11px 14px; border-radius:11px; font-size:12px; line-height:1.5;
    color:#92400e; background:#fffbeb; border:1px solid #fde68a;
  }
  .net-hint b { color:#78350f; }
  .net-hint code { background:#fef3c7; color:#92400e; }

  /* ---------- panels ---------- */
  .panel {
    border:1px solid var(--line); border-radius:16px; background:var(--surface);
    box-shadow:var(--shadow); padding:18px 20px; margin-bottom:16px;
    animation:panelIn .45s cubic-bezier(.2,.8,.2,1) both;
  }
  .panel-head { display:flex; align-items:flex-start; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:14px; }
  .panel h2 { margin:3px 0 0; font-size:17px; font-weight:800; letter-spacing:-.3px; color:#0b1220; }
  .eyebrow { margin:0; color:#94a3b8; font-size:9.5px; font-weight:800; letter-spacing:1.3px; }

  /* ---------- controls ---------- */
  .toolbar { display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:10px; }
  .toolbar input, .toolbar select {
    background:#f8fafc; border:1px solid var(--line); border-radius:10px; padding:9px 11px;
    color:var(--text); font-size:12.5px; outline:none; transition:border-color .16s, box-shadow .16s, background .16s;
  }
  .toolbar input[type="search"] { min-width:250px; }
  .toolbar input:focus, .toolbar select:focus { background:#fff; border-color:#93c5fd; box-shadow:0 0 0 3px rgba(37,99,235,.12); }
  .btn {
    display:inline-flex; align-items:center; justify-content:center; gap:6px;
    padding:9px 13px; border-radius:10px; background:#fff; border:1px solid var(--line);
    color:#334155; font-size:12px; font-weight:700; text-decoration:none;
    box-shadow:0 1px 2px rgba(15,23,42,.04);
    transition:transform .16s, border-color .16s, box-shadow .16s, color .16s, background .16s;
  }
  .btn:hover { color:var(--blue); border-color:#bfdbfe; background:var(--blue-soft); text-decoration:none; transform:translateY(-1px); box-shadow:0 8px 18px -14px rgba(37,99,235,.5); }
  .btn:active { transform:translateY(0) scale(.98); }
  .btn.primary { color:#fff; background:var(--blue); border-color:var(--blue); box-shadow:0 8px 18px -14px rgba(37,99,235,.9); }
  .btn.primary:hover { background:var(--blue-dark); border-color:var(--blue-dark); color:#fff; }
  .btn.danger { color:var(--red); border-color:#fecaca; background:#fff; }
  .btn.danger:hover { color:#991b1b; border-color:#fca5a5; background:#fef2f2; box-shadow:0 8px 18px -14px rgba(220,38,38,.5); }

  /* ---------- tables ---------- */
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:.62rem .6rem; border-bottom:1px solid var(--soft); vertical-align:top; }
  th { color:#94a3b8; font-size:9px; text-transform:uppercase; letter-spacing:.8px; font-weight:800; background:#fbfcfe; }
  tr:hover td { background:#f8fafc; }
  .table-scroll { overflow:auto; border:1px solid var(--line); border-radius:12px; }
  .table-scroll table { min-width:900px; }
  .table-scroll thead th { position:sticky; top:0; background:#fbfcfe; z-index:2; cursor:pointer; user-select:none; }
  .table-scroll thead th:hover { color:#0f172a; }
  .table-scroll thead th.sorted { color:var(--blue); }
  .device-row { cursor:pointer; }

  .badge { display:inline-block; padding:3px 8px; border-radius:999px; font-size:9.5px; font-weight:800; letter-spacing:.03em; }
  .badge.new { color:#047857; background:#d1fae5; border:1px solid #a7f3d0; }
  .badge.type { color:#475569; background:#f1f5f9; border:1px solid #e2e8f0; }
  .badge.os { color:#b45309; background:#fef3c7; border:1px solid #fde68a; }
  .badge.risk-high { color:#fff; background:var(--hx-rose); }
  .badge.risk-med { color:#78350f; background:#fde68a; }
  .badge.risk-low { color:#065f46; background:#a7f3d0; }
  code { font-family:ui-monospace, SFMono-Regular, Menlo, monospace; font-size:11px; color:var(--blue-dark); background:var(--blue-soft); padding:1px 5px; border-radius:5px; }
  .muted { color:var(--muted); font-size:11px; }
  .ports { color:var(--teal); font-size:11px; }
  .os { color:var(--orange); font-size:11px; }
  .port-count { font-family:ui-monospace, monospace; font-size:11px; color:var(--blue-dark); }
  .history-detail { font-size:11px; color:#64748b; line-height:1.5; }
  .empty { color:#94a3b8; font-size:12px; padding:14px; text-align:center; }

  /* ---------- chart ---------- */
  .chart-wrap { position:relative; height:220px; border:1px solid var(--line); border-radius:12px; background:#fff; overflow:hidden; }
  .chart-wrap canvas { width:100%; height:100%; display:block; }

  /* ---------- device cards (mobile) ---------- */
  .device-card { border:1px solid var(--line); border-radius:12px; background:#fff; padding:13px; margin-bottom:10px; box-shadow:0 1px 2px rgba(15,23,42,.03); }
  .device-card-head { display:flex; align-items:center; justify-content:space-between; gap:8px; margin-bottom:6px; }
  .device-card-head b { font-size:13px; color:#0b1220; }
  .device-card-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:6px; margin-top:8px; }
  .device-card-grid div { background:#f8fafc; border:1px solid #eef2f7; border-radius:9px; padding:7px 9px; }
  .device-card-grid span { display:block; font-size:8.5px; text-transform:uppercase; letter-spacing:.05em; color:#94a3b8; }
  .device-card-grid b { display:block; margin-top:2px; font-size:11.5px; color:#0b1220; font-variant-numeric:tabular-nums; }

  /* ---------- SOC ---------- */
  .soc-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; }
  .soc-card { border:1px solid var(--line); border-radius:13px; background:#fff; padding:14px; }
  .soc-card h3 { margin:0 0 10px; font-size:10.5px; letter-spacing:.07em; text-transform:uppercase; color:#94a3b8; font-weight:800; }
  .soc-card.soc-wide { grid-column:1/-1; }
  .soc-team { display:grid; gap:8px; }
  .soc-member { display:flex; align-items:center; gap:10px; padding:9px 11px; border:1px solid #eef2f7; border-radius:10px; background:#f8fafc; }
  .soc-member > span { font-size:18px; }
  .soc-member div { flex:1; min-width:0; }
  .soc-member b { display:block; font-size:12px; color:#0b1220; }
  .soc-member small { display:block; font-size:10px; color:var(--muted); }
  .soc-status { font-size:9px; font-weight:800; letter-spacing:.05em; text-transform:uppercase; padding:3px 8px; border-radius:999px; }
  .soc-status.ok { color:#047857; background:#d1fae5; }
  .soc-status.warn { color:#b91c1c; background:#fee2e2; }
  .soc-status-list { display:grid; gap:6px; }
  .soc-status-row { display:flex; justify-content:space-between; gap:8px; padding:7px 9px; border:1px solid #eef2f7; border-radius:9px; background:#f8fafc; font-size:11.5px; }
  .soc-status-row b { color:#0b1220; font-variant-numeric:tabular-nums; }
  .soc-status-row .pos { color:var(--green); }
  .soc-status-row .neg { color:var(--red); }
  .soc-events { display:grid; gap:7px; max-height:240px; overflow:auto; }
  .soc-event { padding:9px 11px; border:1px solid #eef2f7; border-radius:9px; background:#f8fafc; font-size:11.5px; line-height:1.5; }
  .soc-event.crit { border-color:#fecaca; background:#fef2f2; }
  .soc-event.warn { border-color:#fde68a; background:#fffbeb; }
  .soc-event .soc-event-title { font-weight:700; color:#0b1220; }
  .soc-actions { display:grid; gap:7px; }
  .soc-action { padding:9px 11px; border:1px solid #eef2f7; border-radius:9px; background:#f8fafc; font-size:11.5px; line-height:1.5; color:#334155; }
  .soc-action.crit { border-color:#fecaca; background:#fef2f2; color:#991b1b; }
  .soc-action.warn { border-color:#fde68a; background:#fffbeb; color:#92400e; }
  .soc-action.ok { border-color:#a7f3d0; background:#ecfdf5; color:#047857; }

  /* ---------- toast ---------- */
  .toast {
    position:fixed; right:18px; bottom:18px; z-index:80; max-width:330px; padding:11px 15px;
    color:#f8fafc; border:1px solid #334155; border-radius:11px; background:#0f172a;
    box-shadow:0 18px 40px -18px rgba(15,23,42,.6); font-size:12px;
    opacity:0; pointer-events:none; transform:translateY(10px); transition:.22s;
  }
  .toast.visible { opacity:1; transform:translateY(0); }

  /* ---------- footer ---------- */
  .footer { color:#94a3b8; font-size:10px; margin-top:16px; display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; }
  .footer a { color:var(--blue); }

  /* ---------- modal ---------- */
  .modal { position:fixed; inset:0; z-index:60; display:grid; place-items:center; padding:16px; }
  .modal[hidden] { display:none; }
  .modal-backdrop { position:absolute; inset:0; background:rgba(15,23,42,.45); backdrop-filter:blur(4px); }
  .modal-card {
    position:relative; z-index:1; width:min(580px,95vw); max-height:84vh; overflow:auto;
    border:1px solid var(--line); border-radius:16px; background:#fff; padding:18px;
    box-shadow:0 30px 90px rgba(15,23,42,.28);
  }
  .modal-head { display:flex; align-items:center; justify-content:space-between; gap:10px; margin-bottom:12px; }
  .modal-head h3 { margin:0; font-size:17px; font-weight:800; color:#0b1220; }
  .modal-body { font-size:12px; line-height:1.6; color:#334155; }
  .modal-body .kv { display:flex; justify-content:space-between; gap:10px; padding:6px 0; border-bottom:1px dashed #eef2f7; }
  .modal-body .kv:last-child { border-bottom:0; }
  .modal-body .kv b { color:#0b1220; font-variant-numeric:tabular-nums; text-align:right; }
  .modal-body .kv span { color:var(--muted); }
  .modal-body .notes { margin-top:8px; padding-left:18px; }
  .modal-body .notes li { margin:3px 0; }

  /* ---------- forms ---------- */
  .form-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:9px; }
  .form-grid label { display:grid; gap:4px; font-size:9.5px; color:var(--muted); font-weight:800; text-transform:uppercase; letter-spacing:.05em; }
  .form-grid input, .form-grid textarea {
    background:#f8fafc; border:1px solid var(--line); border-radius:9px; padding:9px 10px;
    color:var(--text); font-size:12.5px; outline:none; font-family:inherit;
    transition:border-color .16s, box-shadow .16s, background .16s;
  }
  .form-grid input:focus, .form-grid textarea:focus { background:#fff; border-color:#93c5fd; box-shadow:0 0 0 3px rgba(37,99,235,.12); }
  .form-grid .full { grid-column:1/-1; }

  /* ---------- ports ---------- */
  .port-guide { display:grid; gap:5px; }
  .port-guide-row { display:grid; grid-template-columns:52px 96px 96px 1fr; gap:8px; align-items:center; padding:7px 10px; border:1px solid #eef2f7; border-radius:9px; background:#f8fafc; font-size:11.5px; }
  .port-num { font-family:ui-monospace, monospace; font-weight:700; color:var(--blue-dark); }
  .port-name { color:#0b1220; font-weight:700; }
  .port-risk { font-size:9px; font-weight:800; padding:2px 7px; border-radius:999px; white-space:nowrap; text-align:center; }
  .port-risk.high { color:#fff; background:var(--red); }
  .port-risk.med { color:#78350f; background:#fde68a; }
  .port-risk.low { color:#065f46; background:#a7f3d0; }
  .port-desc { color:var(--muted); }
  .modal-port { display:flex; align-items:center; gap:8px; padding:6px 9px; border:1px solid #eef2f7; border-radius:9px; background:#f8fafc; margin-bottom:5px; font-size:11px; }
  .modal-port .port-num { min-width:44px; }
  .modal-port .port-svc { flex:1; color:#334155; }

  /* ---------- motion ---------- */
  @keyframes netmonPulse { 0%,100% { opacity:1; transform:scale(1); } 50% { opacity:.4; transform:scale(.72); } }
  @keyframes panelIn { from { opacity:0; transform:translateY(9px); } to { opacity:1; transform:translateY(0); } }
  @keyframes threatBlink { 0%,100% { box-shadow:0 0 0 0 rgba(220,38,38,.35); } 50% { box-shadow:0 0 0 5px rgba(220,38,38,.12); } }
  #threatBadge.crit { animation:threatBlink 1.4s ease-in-out infinite; }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation:none !important; transition:none !important; }
  }

  [hidden] { display:none !important; }

  @media (max-width:760px) {
    .app { padding:0 12px 24px; }
    .topbar { height:auto; margin:0 -12px 14px; padding:10px 12px; }
    .brand { font-size:19px; }
    .panel { padding:14px; border-radius:14px; }
    .hero { grid-template-columns:repeat(2,minmax(0,1fr)); gap:9px; }
    .stat b { font-size:22px; }
    .tabs { display:flex; width:100%; overflow:auto; }
    .tab { flex:1; text-align:center; padding:8px 10px; font-size:11px; }
    .toolbar input[type="search"] { min-width:100%; }
    table { font-size:11px; }
    th, td { padding:.45rem .5rem; }
    .port-guide-row { grid-template-columns:52px 1fr; }
    .port-guide-row .port-name, .port-guide-row .port-risk { display:none; }
    .port-guide-row .port-desc { grid-column:1/-1; }
  }

</style>
</head>
<body>
<div class="app">
  <header class="topbar">
    <div class="brand"><span class="brand-logo"><svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs><linearGradient id="nbGrad" x1="0" y1="0" x2="64" y2="64"><stop offset="0" stop-color="#3b82f6"/><stop offset="1" stop-color="#1d4ed8"/></linearGradient></defs><rect x="3" y="3" width="58" height="58" rx="15" fill="url(#nbGrad)"/><g fill="none" stroke="#ffffff" stroke-width="3" stroke-linecap="round"><path d="M24 20a17 17 0 0 0 0 24"/><path d="M40 20a17 17 0 0 1 0 24"/><path d="M29 25a10 10 0 0 0 0 14"/><path d="M35 25a10 10 0 0 1 0 14"/></g><circle cx="32" cy="32" r="4" fill="#ffffff"/></svg></span>netmon</div>
    <div class="live"><i></i> EN DIRECT</div>
    <div class="top-actions">
      <button id="refreshBtn" class="btn" type="button" title="Rafraîchir">↻</button>
      <button id="scanBtn" class="btn primary" type="button" title="Lancer un scan">📡 Scanner</button>
    </div>
  </header>

  <div class="hero" id="hero">
    <div class="stat" data-stat="devices" tabindex="0" role="button"><span>Appareils connus</span><b id="statDevices">—</b><small>baseline · cliquer</small></div>
    <div class="stat" data-stat="online" tabindex="0" role="button"><span>En ligne (dernier scan)</span><b id="statOnline">—</b><small>appareils · cliquer</small></div>
    <div class="stat" data-stat="new" tabindex="0" role="button"><span>Nouveaux (dernier scan)</span><b id="statNew">—</b><small>détectés · cliquer</small></div>
    <div class="stat" data-stat="scans" tabindex="0" role="button"><span>Scans enregistrés</span><b id="statScans">—</b><small>historique · cliquer</small></div>
    <div class="stat" data-stat="threat" tabindex="0" role="button"><span>Niveau de menace</span><b id="statThreat">—</b><small>SOC · cliquer</small></div>
  </div>

  <nav class="tabs">
    <button class="tab active" data-tab="overview" type="button">📡 Vue d'ensemble</button>
    <button class="tab" data-tab="devices" type="button">🕵️ Appareils</button>
    <button class="tab" data-tab="activity" type="button">📈 Activité</button>
  </nav>

  <div id="netHint" class="net-hint" hidden></div>

  <section class="panel" id="socPanel" data-tab="overview">
    <div class="panel-head">
      <div>
        <p class="eyebrow">SÉCURITÉ</p>
        <h2>🛡️ Équipe SOC — surveillance d'intrusion</h2>
      </div>
      <span class="badge" id="threatBadge">Analyse…</span>
    </div>
    <div class="soc-grid">
      <div class="soc-card">
        <h3>Équipe de défense</h3>
        <div class="soc-team">
          <div class="soc-member"><span>🛰️</span><div><b>Radar</b><small>Scan réseau 24/7</small></div><span class="soc-status ok" id="socRadar">actif</span></div>
          <div class="soc-member"><span>🔍</span><div><b>IDS</b><small>Ports & nouveaux appareils</small></div><span class="soc-status ok" id="socIds">actif</span></div>
          <div class="soc-member"><span>🚨</span><div><b>Alertes</b><small>Telegram + Android</small></div><span class="soc-status ok" id="socAlerts">actif</span></div>
          <div class="soc-member"><span>🧠</span><div><b>Analyse</b><small>Corrélation & historique</small></div><span class="soc-status ok" id="socAnalyse">actif</span></div>
        </div>
      </div>
      <div class="soc-card">
        <h3>État de sécurité</h3>
        <div id="socStatus" class="soc-status-list"></div>
      </div>
      <div class="soc-card soc-wide">
        <h3>Événements IDS récents</h3>
        <div id="socEvents" class="soc-events"></div>
      </div>
      <div class="soc-card soc-wide">
        <h3>📋 Plan d'action</h3>
        <div id="socActions" class="soc-actions"></div>
      </div>
    </div>
  </section>

  <section class="panel" data-tab="devices">
    <div class="panel-head">
      <div>
        <p class="eyebrow">RÉSEAU</p>
        <h2>📱 Appareils connus</h2>
      </div>
      <div class="toolbar">
        <input id="search" type="search" placeholder="Rechercher (IP, nom, MAC, vendor…)">
        <select id="typeFilter">
          <option value="">Tous les types</option>
        </select>
        <button id="addDeviceBtn" class="btn primary" type="button">+ Ajouter un appareil</button>
      </div>
    </div>
    <div id="devicesWrap"></div>
  </section>

  <section class="panel" data-tab="devices">
    <div class="panel-head">
      <div>
        <p class="eyebrow">GUIDE</p>
        <h2>📖 Ports ouverts — que risquent-ils ?</h2>
      </div>
    </div>
    <p class="muted" style="margin-bottom:8px">Un port ouvert = une porte d'entrée sur l'appareil. Plus il y en a, plus la surface d'attaque est grande. Vérifie régulièrement.</p>
    <div class="port-guide">
      <div class="port-guide-row"><span class="port-num">21</span><span class="port-name">FTP</span><span class="port-risk high">⚠️ Élevé</span><span class="port-desc">Transfert de fichiers non chiffré — éviter, remplacer par SFTP/SCP</span></div>
      <div class="port-guide-row"><span class="port-num">22</span><span class="port-name">SSH</span><span class="port-risk med">🟡 Moyen</span><span class="port-desc">Accès à distance — OK si mot de passe fort + clé, sinon risque</span></div>
      <div class="port-guide-row"><span class="port-num">23</span><span class="port-name">Telnet</span><span class="port-risk high">⚠️ Élevé</span><span class="port-desc">Accès non chiffré — à désactiver immédiatement</span></div>
      <div class="port-guide-row"><span class="port-num">80</span><span class="port-name">HTTP</span><span class="port-risk low">🟢 Faible</span><span class="port-desc">Web non chiffré — normal pour une box, éviter pour l'admin</span></div>
      <div class="port-guide-row"><span class="port-num">443</span><span class="port-name">HTTPS</span><span class="port-risk low">🟢 Faible</span><span class="port-desc">Web chiffré — normal et recommandé</span></div>
      <div class="port-guide-row"><span class="port-num">445</span><span class="port-name">SMB</span><span class="port-risk high">⚠️ Élevé</span><span class="port-desc">Partage Windows — cible fréquente (WannaCry), à fermer si inutile</span></div>
      <div class="port-guide-row"><span class="port-num">3306</span><span class="port-name">MySQL</span><span class="port-risk high">⚠️ Élevé</span><span class="port-desc">Base de données exposée — ne devrait pas être sur le réseau</span></div>
      <div class="port-guide-row"><span class="port-num">3389</span><span class="port-name">RDP</span><span class="port-risk high">⚠️ Élevé</span><span class="port-desc">Bureau à distance Windows — cible #1 des ransomwares</span></div>
      <div class="port-guide-row"><span class="port-num">5432</span><span class="port-name">PostgreSQL</span><span class="port-risk high">⚠️ Élevé</span><span class="port-desc">Base de données exposée — à fermer</span></div>
      <div class="port-guide-row"><span class="port-num">5900</span><span class="port-name">VNC</span><span class="port-risk high">⚠️ Élevé</span><span class="port-desc">Contrôle à distance — souvent sans mot de passe</span></div>
      <div class="port-guide-row"><span class="port-num">8080</span><span class="port-name">HTTP alt.</span><span class="port-risk med">🟡 Moyen</span><span class="port-desc">Interface d'admin de box/routeur — à protéger</span></div>
      <div class="port-guide-row"><span class="port-num">8443</span><span class="port-name">HTTPS alt.</span><span class="port-risk med">🟡 Moyen</span><span class="port-desc">Interface d'admin chiffrée — normal pour une box</span></div>
    </div>
    <p class="muted" style="margin-top:8px">🟢 Faible = normal · 🟡 Moyen = à surveiller · ⚠️ Élevé = à fermer si inutile</p>
  </section>

  <section class="panel" data-tab="activity">
    <div class="panel-head">
      <div>
        <p class="eyebrow">PRÉSENCE</p>
        <h2>📈 Appareils en ligne par scan</h2>
      </div>
    </div>
    <div class="chart-wrap"><canvas id="chart"></canvas></div>
  </section>

  <section class="panel" data-tab="activity">
    <div class="panel-head">
      <div>
        <p class="eyebrow">HISTORIQUE</p>
        <h2>📜 Scans récents</h2>
      </div>
      <div class="toolbar">
        <a class="btn" href="/api/export">📦 CSV</a>
        <a class="btn" href="/api/export?kind=json">📦 JSON</a>
      </div>
    </div>
    <div id="historyWrap"></div>
  </section>

  <div class="footer">
    <span>netmon v__VERSION__ · API : <a href="/api/state">/api/state</a></span>
    <span>Rafraîchissement auto : 10 s</span>
  </div>
</div>

<div id="addDeviceModal" class="modal" hidden>
  <div class="modal-backdrop" id="addBackdrop"></div>
  <div class="modal-card">
    <div class="modal-head">
      <h3>Ajouter un appareil</h3>
      <button id="addClose" class="btn" type="button">✕</button>
    </div>
    <div class="modal-body">
      <div class="form-grid">
        <label>MAC <input id="addMac" type="text" placeholder="AA:BB:CC:DD:EE:FF"></label>
        <label>IP <input id="addIp" type="text" placeholder="192.168.1.42"></label>
        <label>Alias <input id="addAlias" type="text" placeholder="TV du salon"></label>
        <label>Type <input id="addType" type="text" placeholder="TV, NAS, smartphone…"></label>
        <label>Fabricant <input id="addVendor" type="text" placeholder="Samsung, Apple…"></label>
        <label>OS <input id="addOs" type="text" placeholder="Linux, Android…"></label>
        <label class="full">Notes <textarea id="addNotes" rows="2" placeholder="Une note par ligne"></textarea></label>
      </div>
      <div style="margin-top:10px;display:flex;gap:8px;align-items:center">
        <button id="addSave" class="btn primary" type="button">Enregistrer</button>
        <span id="addStatus" class="muted"></span>
      </div>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>


<div id="deviceModal" class="modal" hidden>
  <div class="modal-backdrop" id="modalBackdrop"></div>
  <div class="modal-card">
    <div class="modal-head">
      <h3 id="modalTitle">Appareil</h3>
      <button id="modalClose" class="btn" type="button">✕</button>
    </div>
    <div id="modalBody" class="modal-body"></div>
  </div>
</div>

<script>
const $ = (id) => document.getElementById(id);
const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ESC_MAP[c] || c);
let state = { devices: {}, history: [] };
let typeFilterValue = "";

function toast(msg) {
  const t = $("toast");
  if (!t) return;
  t.textContent = msg;
  t.classList.add("visible");
  setTimeout(() => t.classList.remove("visible"), 3200);
}

function matches(d, q, type) {
  if (type && (d.type || "") !== type) return false;
  if (!q) return true;
  const hay = [d.alias, d.type, d.vendor, d.ip, d.hostname, d.os_family, d.os, d.mac].join(" ").toLowerCase();
  return hay.includes(q.toLowerCase());
}

function renderDevices() {
  const wrap = $("devicesWrap");
  if (!wrap) return;
  const q = $("search")?.value || "";
  const type = $("typeFilter")?.value || "";
  let entries = Object.entries(state.devices || {}).filter(([mac, d]) => matches(d, q, type));
  // sort
  const key = window._sortKey || "ip";
  const dir = window._sortDir || 1;
  entries.sort((a, b) => {
    const va = (a[1][key] ?? a[0] ?? "").toString().toLowerCase();
    const vb = (b[1][key] ?? b[0] ?? "").toString().toLowerCase();
    if (va < vb) return -1 * dir;
    if (va > vb) return 1 * dir;
    return 0;
  });

  // populate type filter
  const sel = $("typeFilter");
  if (sel && sel.options.length <= 1) {
    const types = [...new Set(Object.values(state.devices || {}).map(d => d.type).filter(Boolean))].sort();
    types.forEach(ty => { const o = document.createElement("option"); o.value = ty; o.textContent = ty; sel.appendChild(o); });
  }

  if (!entries.length) { wrap.innerHTML = `<div class="empty">Aucun appareil correspondant.</div>`; return; }

  const riskOf = (d) => {
    const ports = (d.ports || []).map(p => parseInt(String(p).split("/")[0], 10)).filter(n => !isNaN(n));
    const high = ports.some(n => [21,23,135,139,445,3306,3389,5432,5900,6379,27017].includes(n));
    const med = ports.some(n => [22,25,80,110,143,8080,8443].includes(n));
    if (high) return "high";
    if (med) return "med";
    if (ports.length) return "low";
    return "low";
  };
  const riskLabel = (r) => r === "high" ? "⚠️ Risque" : r === "med" ? "🟡 Moyen" : "🟢 OK";

  const header = (key, label) => `<th data-sort="${key}" class="${window._sortKey === key ? "sorted" : ""}">${label}${window._sortKey === key ? (window._sortDir === 1 ? " ▲" : " ▼") : ""}</th>`;

  const rows = entries.map(([mac, d]) => {
    const ports = d.ports || [];
    const risk = riskOf(d);
    return `
    <tr data-mac="${esc(mac)}">
      <td><strong>${esc(d.alias || "—")}</strong><div class="muted">${esc(mac)}</div></td>
      <td>${esc(d.type || "?")}${d.confidence ? ` <span class="badge">${esc(d.confidence)}%</span>` : ""}</td>
      <td>${esc(d.vendor || "?")}</td>
      <td><code>${esc(d.ip)}</code></td>
      <td>${esc(d.hostname || "—")}</td>
      <td class="os">${esc(d.os_family || d.os || "—")}</td>
      <td><span class="port-count">${ports.length}</span> <span class="badge risk-${risk}">${riskLabel(risk)}</span></td>
      <td class="muted">${esc(d.last_seen || "—")}</td>
      <td class="muted">${esc(d.seen ? d.seen + "×" : "—")}</td>
    </tr>`;
  }).join("");

  const cards = entries.map(([mac, d]) => {
    const ports = d.ports || [];
    const risk = riskOf(d);
    return `
    <div class="device-card" data-mac="${esc(mac)}">
      <div class="device-card-head">
        <b>${esc(d.alias || d.hostname || d.ip)}</b>
        <span class="badge risk-${risk}">${riskLabel(risk)}</span>
      </div>
      <div class="muted">${esc(mac)} · ${esc(d.vendor || "?")} · ${esc(d.type || "?")}</div>
      <div class="device-card-grid">
        <div><span>IP</span><b>${esc(d.ip)}</b></div>
        <div><span>Hostname</span><b>${esc(d.hostname || "—")}</b></div>
        <div><span>OS</span><b class="os">${esc(d.os_family || d.os || "—")}</b></div>
        <div><span>Dernier aperçu</span><b>${esc(d.last_seen || "—")}</b></div>
        <div><span>Vu</span><b>${esc(d.seen ? d.seen + "×" : "—")}</b></div>
        <div><span>Ports</span><b class="port-count">${ports.length}</b></div>
      </div>
      ${ports && ports.length ? `<div class="muted" style="margin-top:6px">Ports : <span class="ports">${esc(ports.slice(0,15).join(", "))}</span></div>` : ""}
    </div>`;
  }).join("");

  wrap.innerHTML = `
    <div class="desktop-only">
      <div class="table-scroll">
        <table>
          <thead><tr>
            ${header("alias", "Appareil")}
            ${header("type", "Type")}
            ${header("vendor", "Fabricant")}
            ${header("ip", "IP")}
            ${header("hostname", "Hostname")}
            ${header("os_family", "OS")}
            ${header("ports", "Ports / Risque")}
            ${header("last_seen", "Dernier aperçu")}
            ${header("seen", "Vu")}
          </tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
    <div class="mobile-only">${cards}</div>`;

  // sortable headers
  wrap.querySelectorAll("th[data-sort]").forEach(th => {
    th.onclick = () => {
      const key = th.dataset.sort;
      if (window._sortKey === key) window._sortDir = (window._sortDir || 1) * -1;
      else { window._sortKey = key; window._sortDir = 1; }
      renderDevices();
    };
  });

  // clickable rows/cards
  wrap.querySelectorAll("tr[data-mac], .device-card[data-mac]").forEach(el => {
    el.style.cursor = "pointer";
    el.onclick = () => openDevice(el.dataset.mac);
  });
}

function renderHistory() {
  const wrap = $("historyWrap");
  if (!wrap) return;
  const hist = state.history || [];
  if (!hist.length) { wrap.innerHTML = `<div class="empty">Aucun scan enregistré.</div>`; return; }
  const rows = hist.slice(0, 200).map(h => {
    const news = (h.new || []).map(n => `
      <div style="margin-bottom:6px;padding:6px 8px;border:1px solid #22303f;border-radius:8px;background:#0e151e">
        <span class="badge new">${esc(n.ip)}</span> ${esc(n.vendor || "?")}
        ${n.ports && n.ports.length ? `<div class="ports">${esc(n.ports.slice(0,12).join(", "))}</div>` : ""}
        ${n.os ? `<div class="os">OS : ${esc(n.os)}</div>` : ""}
      </div>`).join("") || "<span class='muted'>—</span>";
    return `<tr><td>${esc(h.ts)}</td><td><b>${esc(h.online)}</b></td><td>${(h.new||[]).length}</td><td class="history-detail">${news}</td></tr>`;
  }).join("");
  wrap.innerHTML = `<table><thead><tr><th>Quand</th><th>En ligne</th><th>Nouveaux</th><th>Détails</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function renderChart() {
  const cvs = $("chart");
  if (!cvs) return;
  const ctx = cvs.getContext("2d");
  const pts = (state.history || []).slice(0, 60).reverse();
  const dpr = window.devicePixelRatio || 1;
  const w = cvs.clientWidth * dpr, h = cvs.clientHeight * dpr;
  cvs.width = w; cvs.height = h;
  const bg = "#ffffff";
  const grid = "#eef2f7";
  const line = "#2563eb";
  const text = "#94a3b8";
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);
  if (!pts.length) {
    ctx.fillStyle = text; ctx.font = "12px system-ui"; ctx.textAlign = "center";
    ctx.fillText("Pas encore de données", w/2, h/2);
    return;
  }
  const maxY = Math.max(1, ...pts.map(p => p.online || 0));
  const pad = 16 * dpr;
  // grid
  ctx.strokeStyle = grid; ctx.lineWidth = 1 * dpr;
  for (let i = 0; i <= 4; i++) {
    const y = pad + (h - 2*pad) * (1 - i/4);
    ctx.beginPath(); ctx.moveTo(pad, y); ctx.lineTo(w - pad, y); ctx.stroke();
  }
  ctx.strokeStyle = line; ctx.lineWidth = 2 * dpr;
  ctx.beginPath();
  pts.forEach((p, i) => {
    const x = pad + i * (w - 2*pad) / Math.max(pts.length - 1, 1);
    const y = h - pad - (p.online || 0) * (h - 2*pad) / maxY;
    i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
  });
  ctx.stroke();
  // dots
  ctx.fillStyle = line;
  pts.forEach((p, i) => {
    const x = pad + i * (w - 2*pad) / Math.max(pts.length - 1, 1);
    const y = h - pad - (p.online || 0) * (h - 2*pad) / maxY;
    ctx.beginPath(); ctx.arc(x, y, 3*dpr, 0, Math.PI*2); ctx.fill();
  });
  ctx.fillStyle = text; ctx.font = `${10*dpr}px system-ui`; ctx.textAlign = "left";
  ctx.fillText(`max ${maxY} appareils`, pad, 12*dpr);
}

function renderStats() {
  const devices = state.devices || {};
  const hist = state.history || [];
  const last = hist[0];  // l'API renvoie le plus récent en premier
  $("statDevices").textContent = Object.keys(devices).length;
  $("statOnline").textContent = last ? last.online : "—";
  $("statNew").textContent = last ? (last.new || []).length : "—";
  $("statScans").textContent = hist.length;
}

function renderAll() {
  renderStats();
  renderDevices();
  renderSOC();
  renderHistory();
  renderChart();
}


// --- Ajout manuel d'un appareil ---
const addModal = $("addDeviceModal");
const addBackdrop = $("addBackdrop");
const addClose = $("addClose");
function closeAdd() { if (addModal) addModal.hidden = true; }
addBackdrop?.addEventListener("click", closeAdd);
addClose?.addEventListener("click", closeAdd);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAdd(); });
$("addDeviceBtn")?.addEventListener("click", () => {
  if (addModal) addModal.hidden = false;
  ["addMac","addIp","addAlias","addType","addVendor","addOs","addNotes"].forEach(id => { const el=$(id); if (el) el.value=""; });
  const st=$("addStatus"); if (st) st.textContent="";
});
$("addSave")?.addEventListener("click", async () => {
  const status = $("addStatus");
  const payload = {
    mac: $("addMac")?.value.trim(),
    ip: $("addIp")?.value.trim(),
    alias: $("addAlias")?.value.trim(),
    type: $("addType")?.value.trim(),
    vendor: $("addVendor")?.value.trim(),
    os_family: $("addOs")?.value.trim(),
    notes: $("addNotes")?.value.trim(),
  };
  if (!payload.mac || !payload.ip) { if (status) status.textContent = "MAC et IP requis."; return; }
  if (status) status.textContent = "Enregistrement…";
  try {
    const res = await fetch("/api/device/add", { method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(payload) });
    const data = await res.json();
    if (!res.ok || !data.ok) throw new Error(data.error || "échec");
    if (status) status.textContent = "✅ Appareil ajouté.";
    closeAdd();
    loadState();
  } catch (e) { if (status) status.textContent = "❌ " + (e.message || "erreur"); }
});

// --- Édition dans le modal détail ---
const _openDevice = openDevice;
openDevice = async function(mac) {
  await _openDevice(mac);
  const editBtn = $("editDeviceBtn");
  const editForm = $("editForm");
  if (editBtn && editForm) {
    editBtn.onclick = () => { editForm.hidden = !editForm.hidden; };
  }
  const saveBtn = $("editSave");
  if (saveBtn) {
    saveBtn.onclick = async () => {
      const status = $("editStatus");
      const payload = {
        mac: mac,
        alias: $("editAlias")?.value.trim() || null,
        type: $("editType")?.value.trim() || null,
        vendor: $("editVendor")?.value.trim() || null,
        os_family: $("editOs")?.value.trim() || null,
        hostname: $("editHost")?.value.trim() || null,
        notes: $("editNotes")?.value.trim() || null,
      };
      if (status) status.textContent = "Enregistrement…";
      try {
        const res = await fetch("/api/device/update", { method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(payload) });
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || "échec");
        if (status) status.textContent = "✅ Mis à jour.";
        loadState();
      } catch (e) { if (status) status.textContent = "❌ " + (e.message || "erreur"); }
    };
  }
};


function openStat(kind) {
  const last = (state.history || [])[0];
  let title = "Détail";
  let body = "";
  if (kind === "devices") {
    title = "Appareils connus";
    const devs = Object.entries(state.devices || {});
    body = devs.length
      ? devs.map(([mac, d]) => `<div class="kv"><span>${esc(d.ip || mac)}</span><b>${esc(d.alias || d.hostname || d.type || "—")}</b></div>`).join("")
      : `<div class="empty">Aucun appareil connu.</div>`;
  } else if (kind === "online") {
    title = "Appareils en ligne (dernier scan)";
    const ips = last?.online_ips || [];
    body = ips.length
      ? ips.map(ip => `<div class="kv"><span>${esc(ip)}</span><b>en ligne</b></div>`).join("")
      : `<div class="empty">Aucun appareil en ligne au dernier scan.</div>`;
  } else if (kind === "new") {
    title = "Nouveaux appareils (dernier scan)";
    const news = last?.new || [];
    body = news.length
      ? news.map(n => `<div class="kv"><span>${esc(n.ip)}</span><b>${esc(n.vendor || "?")} ${n.os ? "· " + esc(n.os) : ""}</b></div>`).join("")
      : `<div class="empty">Aucun nouvel appareil au dernier scan. ✅</div>`;
  } else if (kind === "scans") {
    title = "Historique des scans";
    const hist = state.history || [];
    body = hist.length
      ? hist.slice(0, 15).map(h => `<div class="kv"><span>${esc(h.ts)}</span><b>${h.online} en ligne · ${(h.new||[]).length} nouveau(x)</b></div>`).join("")
      : `<div class="empty">Aucun scan enregistré.</div>`;
  } else if (kind === "threat") {
    title = "Niveau de menace — SOC";
    const events = (state.history || []).slice(0, 10).flatMap(h => h.ids || []);
    body = events.length
      ? events.slice(0, 12).map(e => `<div class="kv"><span>${e.level === "CRIT" ? "🔴" : "🟠"} ${esc(e.level)}</span><b>${esc(e.msg)}</b></div>`).join("")
      : `<div class="empty">Aucun événement IDS — réseau calme. ✅</div>`;
  }
  $("modalTitle").textContent = title;
  $("modalBody").innerHTML = body || `<div class="empty">—</div>`;
  $("deviceModal").hidden = false;
}

document.querySelectorAll(".stat[data-stat]").forEach(el => {
  el.addEventListener("click", () => openStat(el.dataset.stat));
  el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openStat(el.dataset.stat); } });
});

function switchTab(name) {
  document.querySelectorAll('section[data-tab]').forEach(el => { el.hidden = el.dataset.tab !== name; });
  document.querySelectorAll('.tab').forEach(b => { b.classList.toggle('active', b.dataset.tab === name); });
  try { localStorage.setItem("netmon-tab", name); } catch {}
}
document.querySelectorAll('.tab').forEach(b => { b.addEventListener('click', () => switchTab(b.dataset.tab)); });
switchTab((() => { try { return localStorage.getItem("netmon-tab") || "overview"; } catch { return "overview"; } })());

async function loadDiagnostics() {
  const el = $("netHint");
  if (!el) return;
  try {
    const res = await fetch("/api/diagnostics", { cache: "no-store" });
    const d = await res.json();
    const hist = state.history || [];
    const last = hist[0];
    const online = last ? (last.online || 0) : 0;
    if (online > 0) { el.hidden = true; return; }
    const wifi = d.wifi || {};
    const targets = (d.targets || []).join(", ") || "—";
    const ips = (d.local_ips || []).join(", ") || "—";
    if (wifi && wifi.state && !wifi.connected) {
      el.innerHTML = `⚠️ <b>Aucun appareil détecté.</b> Le téléphone n'est pas connecté au Wi-Fi (état : <code>${esc(wifi.state)}</code>, IP : <code>${esc(ips)}</code>). Les appareils de la maison ne sont visibles que si le téléphone est sur le <b>même Wi-Fi</b>.`;
    } else {
      el.innerHTML = `⚠️ <b>Aucun appareil détecté sur ${esc(targets)}.</b> Vérifie que le téléphone est bien sur le même réseau que tes appareils. Wi-Fi : <code>${esc(wifi.ssid || "inconnu")}</code> · IP : <code>${esc(ips)}</code>.`;
    }
    el.hidden = false;
  } catch (e) { /* diagnostic facultatif */ }
}

async function loadState() {
  try {
    const [stateRes, healthRes] = await Promise.all([
      fetch("/api/state", { cache: "no-store" }),
      fetch("/api/health", { cache: "no-store" }),
    ]);
    const data = await stateRes.json();
    state = data || { devices: {}, history: [] };
    if (healthRes.ok) window._health = await healthRes.json();
    renderAll();
    loadDiagnostics();
  } catch (e) {
    console.error(e);
  }
}

$("search")?.addEventListener("input", renderDevices);
$("typeFilter")?.addEventListener("change", renderDevices);
$("refreshBtn")?.addEventListener("click", loadState);

$("scanBtn")?.addEventListener("click", async () => {
  $("scanBtn").disabled = true;
  $("scanBtn").textContent = "⏳ Scan…";
  toast("Scan lancé en arrière-plan…");
  try {
    await fetch("/api/scan", { method: "POST" });
    setTimeout(() => { loadState(); $("scanBtn").disabled = false; $("scanBtn").textContent = "📡 Scanner"; }, 4000);
  } catch {
    $("scanBtn").disabled = false;
    $("scanBtn").textContent = "📡 Scanner";
    toast("Échec du scan");
  }
});


function renderSOC() {
  const health = window._health || {};
  const threat = $("statThreat");
  const badge = $("threatBadge");
  const status = $("socStatus");
  const events = $("socEvents");
  // threat level based on recent ids events
  const hist = state.history || [];
  const recentEvents = hist.slice(0, 10).flatMap(h => (h.ids || []));
  const crit = recentEvents.filter(e => e.level === "CRIT").length;
  const warn = recentEvents.filter(e => e.level !== "CRIT").length;
  let level = "FAIBLE";
  let cls = "ok";
  if (crit > 0) { level = "CRITIQUE"; cls = "warn"; }
  else if (warn > 0) { level = "ATTENTION"; cls = "warn"; }
  else { level = "FAIBLE"; cls = "ok"; }
  if (threat) threat.textContent = level;
  if (badge) { badge.textContent = level; badge.className = "badge " + (cls === "ok" ? "new" : "os"); }
  // status rows
  if (status) {
    const last = hist[0];
    status.innerHTML = `
      <div class="soc-status-row"><span>Dernier scan</span><b>${esc(last ? last.ts : "—")}</b></div>
      <div class="soc-status-row"><span>Appareils en ligne</span><b>${last ? last.online : "—"}</b></div>
      <div class="soc-status-row"><span>Nouveaux (dernier scan)</span><b class="${last && (last.new||[]).length ? "neg" : "pos"}">${last ? (last.new||[]).length : "—"}</b></div>
      <div class="soc-status-row"><span>Événements IDS (10 scans)</span><b class="${recentEvents.length ? "neg" : "pos"}">${recentEvents.length}</b></div>
      <div class="soc-status-row"><span>Appareils connus</span><b>${Object.keys(state.devices||{}).length}</b></div>
      <div class="soc-status-row"><span>Scan auto</span><b class="pos">actif (5 min)</b></div>`;
  }
  // events + guidance
  if (events) {
    if (!recentEvents.length) {
      events.innerHTML = `<div class="empty">Aucun événement IDS — réseau calme. ✅</div>`;
    } else {
      events.innerHTML = recentEvents.slice(0, 12).map(e => {
        const msg = String(e.msg || "");
        let advice = "Surveiller l'évolution.";
        if (/nouveau/i.test(msg)) advice = "Vérifier l'appareil (IP, vendor, ports). Si inconnu → bloquer sur la box.";
        else if (/port/i.test(msg)) advice = "Fermer le port inutile ou isoler l'appareil.";
        else if (/gateway|passerelle/i.test(msg)) advice = "Vérifier la box (firmware, mot de passe admin, DNS).";
        else if (/absent|vanished/i.test(msg)) advice = "Vérifier si l'appareil est simplement éteint.";
        return `<div class="soc-event ${e.level === "CRIT" ? "crit" : "warn"}">
          <div class="soc-event-title">${e.level === "CRIT" ? "🔴" : "🟠"} ${esc(e.level)} — ${esc(msg)}</div>
          <div class="muted">${esc(e.ts || "")}</div>
          <div class="muted" style="margin-top:4px">→ ${esc(advice)}</div>
        </div>`;
      }).join("");
    }
  }

  // plan d'action
  const actions = $("socActions");
  if (actions) {
    const acts = [];
    if (crit > 0) acts.push({ cls: "crit", text: "🔴 CRITIQUE : isole immédiatement l'appareil suspect (débranche / bloque le MAC sur la box), change le mot de passe Wi-Fi et de la box." });
    if (warn > 0) acts.push({ cls: "warn", text: "🟠 ATTENTION : vérifie les nouveaux appareils et les ports ouverts. Renomme les appareils connus pour les reconnaître." });
    const last = (state.history || [])[0];
    if (last && (last.new || []).length) acts.push({ cls: "warn", text: "🟠 " + (last.new || []).length + " nouvel appareil détecté au dernier scan — confirme qu'il est légitime." });
    if (!acts.length) acts.push({ cls: "ok", text: "✅ Aucune menace détectée. Continue le monitoring automatique (scan toutes les 5 min)." });
    acts.push({ cls: "", text: "🔧 Bonnes pratiques : garde le firmware de la box à jour, utilise un mot de passe Wi-Fi fort (WPA3), désactive le WPS, vérifie régulièrement les appareils connus." });
    actions.innerHTML = acts.map(a => `<div class="soc-action ${a.cls}">${esc(a.text)}</div>`).join("");
  }
}

// modal
const modal = $("deviceModal");
const modalBackdrop = $("modalBackdrop");
const modalClose = $("modalClose");
function closeModal() { if (modal) modal.hidden = true; }
modalBackdrop?.addEventListener("click", closeModal);
modalClose?.addEventListener("click", closeModal);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });


const PORT_GUIDE = {
  21: { name: "FTP", risk: "high", desc: "Transfert non chiffré — à éviter" },
  22: { name: "SSH", risk: "med", desc: "Accès distant — OK si bien protégé" },
  23: { name: "Telnet", risk: "high", desc: "Non chiffré — à désactiver" },
  25: { name: "SMTP", risk: "med", desc: "Email sortant" },
  53: { name: "DNS", risk: "low", desc: "Résolution de noms" },
  80: { name: "HTTP", risk: "low", desc: "Web non chiffré" },
  110: { name: "POP3", risk: "med", desc: "Email" },
  135: { name: "RPC", risk: "high", desc: "Windows — cible fréquente" },
  139: { name: "NetBIOS", risk: "high", desc: "Partage Windows" },
  143: { name: "IMAP", risk: "med", desc: "Email" },
  443: { name: "HTTPS", risk: "low", desc: "Web chiffré" },
  445: { name: "SMB", risk: "high", desc: "Partage Windows — cible WannaCry" },
  993: { name: "IMAPS", risk: "low", desc: "Email chiffré" },
  995: { name: "POP3S", risk: "low", desc: "Email chiffré" },
  1433: { name: "MSSQL", risk: "high", desc: "Base de données exposée" },
  3306: { name: "MySQL", risk: "high", desc: "Base de données exposée" },
  3389: { name: "RDP", risk: "high", desc: "Bureau à distance — cible ransomware" },
  5432: { name: "PostgreSQL", risk: "high", desc: "Base de données exposée" },
  5900: { name: "VNC", risk: "high", desc: "Contrôle à distance" },
  6379: { name: "Redis", risk: "high", desc: "Cache exposé" },
  8080: { name: "HTTP alt", risk: "med", desc: "Interface d'admin" },
  8443: { name: "HTTPS alt", risk: "med", desc: "Interface d'admin chiffrée" },
  27017: { name: "MongoDB", risk: "high", desc: "Base de données exposée" },
};
function portInfo(str) {
  const m = String(str || "").match(/^(\\d+)/);
  const num = m ? parseInt(m[1], 10) : null;
  const g = num != null ? PORT_GUIDE[num] : null;
  const risk = g ? g.risk : "low";
  const name = g ? g.name : (String(str).split(/\\s+/)[1] || "");
  const desc = g ? g.desc : "";
  return { num, name, risk, desc };
}
function renderPorts(ports) {
  if (!ports || !ports.length) return `<div class="muted">Aucun port ouvert détecté.</div>`;
  return ports.map(p => {
    const info = portInfo(p);
    const riskCls = info.risk === "high" ? "high" : info.risk === "med" ? "med" : "low";
    const riskLabel = info.risk === "high" ? "⚠️ Élevé" : info.risk === "med" ? "🟡 Moyen" : "🟢 Faible";
    return `<div class="modal-port">
      <span class="port-num">${esc(p)}</span>
      <span class="port-svc">${esc(info.name)}${info.desc ? " — " + esc(info.desc) : ""}</span>
      <span class="port-risk ${riskCls}">${riskLabel}</span>
    </div>`;
  }).join("");
}

async function openDevice(mac) {
  try {
    const res = await fetch("/api/device?mac=" + encodeURIComponent(mac), { cache: "no-store" });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || "introuvable");
    const d = data.device || {};
    $("modalTitle").textContent = d.alias || d.hostname || d.ip || mac;
    const kv = (k, v) => `<div class="kv"><span>${esc(k)}</span><b>${esc(v ?? "—")}</b></div>`;
    const ports = (data.ports && data.ports.ports) ? data.ports.ports : (d.ports || []);
    $("modalBody").innerHTML = `
      ${kv("MAC", data.mac)}
      ${kv("IP", d.ip)}
      ${kv("Fabricant", d.vendor)}
      ${kv("Hostname", d.hostname)}
      ${kv("Type", d.type ? d.type + " (" + (d.confidence || "?") + "%)" : null)}
      ${kv("OS", d.os_family || d.os)}
      ${kv("TTL", d.ttl)}
      ${kv("Bannière HTTP", d.banner)}
      ${kv("Premier contact", d.first_seen)}
      ${kv("Dernier aperçu", d.last_seen)}
      ${kv("Vu", d.seen ? d.seen + " fois" : null)}
      ${ports && ports.length ? `<div style="margin-top:8px"><div class="muted" style="margin-bottom:4px">Ports ouverts (${ports.length}) :</div>${renderPorts(ports.slice(0,25))}</div>` : `<div class="muted" style="margin-top:8px">Aucun port ouvert détecté.</div>`}
      ${d.notes && d.notes.length ? `<ul class="notes">${d.notes.map(n => `<li>${esc(n)}</li>`).join("")}</ul>` : ""}
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button id="editDeviceBtn" class="btn" type="button">✏️ Éditer cet appareil</button>
        <button id="deleteDeviceBtn" class="btn danger" type="button">🗑️ Supprimer de la base</button>
      </div>
      <div id="editForm" hidden style="margin-top:10px">
        <div class="form-grid">
          <label>Alias <input id="editAlias" type="text" value="${esc(d.alias || "")}"></label>
          <label>Type <input id="editType" type="text" value="${esc(d.type || "")}"></label>
          <label>Fabricant <input id="editVendor" type="text" value="${esc(d.vendor || "")}"></label>
          <label>OS <input id="editOs" type="text" value="${esc(d.os_family || d.os || "")}"></label>
          <label>Hostname <input id="editHost" type="text" value="${esc(d.hostname || "")}"></label>
          <label>Notes <textarea id="editNotes" rows="2">${esc((d.notes || []).join("\\n"))}</textarea></label>
        </div>
        <div style="margin-top:8px;display:flex;gap:8px;align-items:center">
          <button id="editSave" class="btn primary" type="button">Enregistrer</button>
          <span id="editStatus" class="muted"></span>
        </div>
      </div>
    `;
    $("deleteDeviceBtn").onclick = async () => {
      if (!confirm("Supprimer " + (d.alias || d.ip || mac) + " de la base ?")) return;
      try {
        const r = await fetch("/api/device/delete", { method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({ mac: data.mac, ip: d.ip }) });
        const j = await r.json();
        if (!j.ok) throw new Error(j.error || "échec");
        toast("Appareil supprimé");
        modal.hidden = true;
        loadState();
      } catch (e) { toast("Suppression impossible : " + e.message); }
    };
    modal.hidden = false;
  } catch (e) {
    toast("Détail indisponible");
  }
}

// make device rows clickable
function bindDeviceClicks() {
  document.querySelectorAll("#devicesWrap tr[data-mac]").forEach(tr => {
    tr.classList.add("device-row");
    tr.onclick = () => openDevice(tr.dataset.mac);
  });
  document.querySelectorAll("#devicesWrap .device-card").forEach(card => {
    card.style.cursor = "pointer";
    card.onclick = () => openDevice(card.dataset.mac);
  });
}

// wrap renderDevices to bind clicks + render SOC
const _renderDevices = renderDevices;
renderDevices = function() {
  _renderDevices();
  bindDeviceClicks();
  renderSOC();
};

// add mac data attributes: patch renderDevices output by editing? Instead modify renderDevices strings:
// We'll monkeypatch by replacing the generated HTML? Easier: edit renderDevices template via string replace below.

loadState();
setInterval(loadState, 10000);
window.addEventListener("resize", renderChart);
</script>
</body>
</html>
"""

class WebHandler(BaseHTTPRequestHandler):
    def _token_ok(self):
        """Vérifie le token du dashboard si `web.token` est configuré."""
        try:
            token = (load_config().get("web", {}).get("token") or "").strip()
        except Exception:
            token = ""
        if not token:
            return True
        from urllib.parse import parse_qs, urlparse
        qs = parse_qs(urlparse(self.path).query)
        given = (qs.get("token") or [""])[0] or self.headers.get("X-Auth-Token", "")
        if not given:
            # cookie posé après une première visite avec ?token=...
            for part in (self.headers.get("Cookie", "") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "netmon_token":
                    given = value
                    break
        return bool(given) and hmac.compare_digest(given, token)

    def _unauthorized(self):
        body = json.dumps({"ok": False, "error": "token requis"}).encode("utf-8")
        self.send_response(401)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._token_ok():
            self._unauthorized()
            return
        path = self.path.split("?")[0]
        if path == "/manifest.webmanifest":
            icon = (
                "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' "
                "viewBox='0 0 64 64'%3E%3Crect x='3' y='3' width='58' height='58' "
                "rx='15' fill='%232563eb'/%3E%3Cg fill='none' stroke='%23ffffff' "
                "stroke-width='3' stroke-linecap='round'%3E%3Cpath d='M24 20a17 17 0 0 0 0 24'/%3E"
                "%3Cpath d='M40 20a17 17 0 0 1 0 24'/%3E%3Cpath d='M29 25a10 10 0 0 0 0 14'/%3E"
                "%3Cpath d='M35 25a10 10 0 0 1 0 14'/%3E%3C/g%3E%3Ccircle cx='32' cy='32' r='4' "
                "fill='%23ffffff'/%3E%3C/svg%3E"
            )
            manifest = {
                "name": "netmon — radar réseau",
                "short_name": "netmon",
                "description": "Bouclier SOC — surveillance réseau 24/7",
                "start_url": "/",
                "display": "standalone",
                "background_color": "#05070b",
                "theme_color": "#0b1017",
                "icons": [{"src": icon, "sizes": "any", "type": "image/svg+xml"}],
            }
            body = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/diagnostics":
            body = json.dumps(
                network_diagnostics(load_config()), ensure_ascii=False
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/state":
            aliases = load_aliases()
            devices = {
                mac: {**rec, "alias": aliases.get(mac, "")}
                for mac, rec in load_baseline().items()
            }
            state = {"devices": devices, "history": load_history()}
            body = json.dumps(state, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/health":
            hist = load_history(1)
            last = hist[-1] if hist else {}
            body = json.dumps({
                "ok": True,
                "devices": len(load_baseline()),
                "last_scan": last.get("ts"),
                "online": last.get("online"),
                "new_last": len(last.get("new", [])),
                "ids_events": len([e for h in load_history(10) for e in h.get("ids", [])]),
            }, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/version":
            body = json.dumps(
                {"ok": True, "version": VERSION, "name": "netmon"},
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path.startswith("/api/events"):
            events = []
            for h in load_history(10):
                events.extend(h.get("ids", []))
            body = json.dumps(
                {"ok": True, "events": events[-50:]}, ensure_ascii=False
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path.startswith("/api/device"):
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            mac = (qs.get("mac") or [""])[0].upper()
            devices = load_baseline()
            rec = devices.get(mac)
            if not rec:
                # try by ip
                for m, r in devices.items():
                    if r.get("ip") == mac:
                        mac, rec = m, r
                        break
            if not rec:
                self.send_response(404)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": "Appareil inconnu"}).encode("utf-8"))
                return
            ports = load_ports_base().get(mac, {})
            body = json.dumps({"ok": True, "mac": mac, "device": rec, "ports": ports}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path.startswith("/api/export"):
            kind = "json" if "kind=json" in self.path else "csv"
            EXPORT_DIR.mkdir(exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            if kind == "json":
                path = EXPORT_DIR / f"netmon_{stamp}.json"
                ctype = "application/json"
                export_devices_json(path)
            else:
                path = EXPORT_DIR / f"netmon_{stamp}.csv"
                ctype = "text/csv; charset=utf-8"
                export_devices_csv(path)
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header(
                "Content-Disposition", f'attachment; filename="{path.name}"'
            )
            self.end_headers()
            self.wfile.write(path.read_bytes())
        elif path == "/":
            body = PAGE.replace(
                "__DEVICES_COUNT__", str(len(load_baseline()))
            ).replace("__VERSION__", VERSION).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            # mémorise le token en cookie pour que les fetch/exports restent authentifiés
            if "token=" in self.path:
                from urllib.parse import parse_qs, urlparse
                tok = (parse_qs(urlparse(self.path).query).get("token") or [""])[0]
                if tok:
                    self.send_header(
                        "Set-Cookie",
                        f"netmon_token={tok}; Path=/; SameSite=Strict; HttpOnly",
                    )
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if not self._token_ok():
            self._unauthorized()
            return
        path = self.path.split("?")[0]
        if path == "/api/scan":
            try:
                config = load_config()
                baseline = load_baseline()
            except Exception as exc:
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": str(exc)}).encode("utf-8"))
                return
            def worker():
                try:
                    run_scan(config, baseline)
                except Exception as exc:
                    print(f"[!] scan error: {exc}", file=sys.stderr)
            threading.Thread(target=worker, daemon=True).start()
            self.send_response(202)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "message": "Scan lancé en arrière-plan."}).encode("utf-8"))
            return
        if path == "/api/device/update":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                mac = str(data.get("mac") or "").strip().upper()
                devices = load_baseline()
                if mac not in devices:
                    # try by ip
                    for m, r in devices.items():
                        if r.get("ip") == str(data.get("ip") or "").strip():
                            mac = m
                            break
                if mac not in devices:
                    raise ValueError("Appareil introuvable")
                rec = devices[mac]
                for key in ("alias", "type", "vendor", "os_family", "hostname", "notes"):
                    if key in data:
                        val = data.get(key)
                        if key == "notes" and isinstance(val, str):
                            val = [v.strip() for v in val.split("\n") if v.strip()]
                        rec[key] = val
                if "ip" in data and data.get("ip"):
                    rec["ip"] = str(data["ip"]).strip()
                save_baseline(devices)
                # alias file
                if data.get("alias"):
                    aliases = load_aliases()
                    aliases[mac] = str(data["alias"]).strip()
                    save_aliases(aliases)
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "mac": mac}).encode("utf-8"))
            except Exception as exc:
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": str(exc)}).encode("utf-8"))
            return
        if path == "/api/device/delete":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                mac = str(data.get("mac") or "").strip().upper()
                devices = load_baseline()
                if mac not in devices:
                    for m, r in devices.items():
                        if r.get("ip") == str(data.get("ip") or "").strip():
                            mac = m
                            break
                if mac not in devices:
                    raise ValueError("Appareil introuvable")
                devices.pop(mac, None)
                save_baseline(devices)
                ports = load_ports_base()
                ports.pop(mac, None)
                save_ports_base(ports)
                aliases = load_aliases()
                aliases.pop(mac, None)
                save_aliases(aliases)
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "mac": mac}).encode("utf-8"))
            except Exception as exc:
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": str(exc)}).encode("utf-8"))
            return
        if path == "/api/device/add":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                mac = str(data.get("mac") or "").strip().upper()
                ip = str(data.get("ip") or "").strip()
                if not mac or not ip:
                    raise ValueError("MAC et IP requis")
                devices = load_baseline()
                now_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                rec = {
                    "ip": ip,
                    "vendor": str(data.get("vendor") or "").strip(),
                    "hostname": str(data.get("hostname") or "").strip(),
                    "os_family": str(data.get("os_family") or "").strip(),
                    "type": str(data.get("type") or "À identifier").strip(),
                    "confidence": int(data.get("confidence") or 50),
                    "notes": [v.strip() for v in str(data.get("notes") or "").split("\n") if v.strip()],
                    "ports": [],
                    "first_seen": now_ts,
                    "last_seen": now_ts,
                    "seen": 1,
                }
                devices[mac] = rec
                save_baseline(devices)
                if data.get("alias"):
                    aliases = load_aliases()
                    aliases[mac] = str(data["alias"]).strip()
                    save_aliases(aliases)
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "mac": mac}).encode("utf-8"))
            except Exception as exc:
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": str(exc)}).encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):  # on silencie les logs HTTP
        pass


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    """Serveur HTTP qui n'inonde pas les logs quand un client se déconnecte."""

    daemon_threads = True

    def handle_error(self, request, client_address):
        import sys as _sys
        exc = _sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def start_web_server(config, foreground=False):
    web_cfg = config.get("web", {})
    port = web_cfg.get("port", 8080)
    bind = web_cfg.get("bind", "0.0.0.0")
    try:
        server = QuietThreadingHTTPServer((bind, port), WebHandler)
    except OSError as exc:
        print(f"[!] Dashboard indisponible sur {bind}:{port} — {exc}")
        print("    (un autre netmon tourne peut-être déjà ?)")
        if foreground:
            sys.exit(1)
        return None
    urls = [f"http://<ton-ip>:{port}"] + [
        f"http://{ip}:{port}" for ip in local_ips()
    ]
    print(f"[*] Dashboard web : {', '.join(urls)}")
    if foreground:
        print("[*] Ctrl+C pour arrêter.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[*] Arrêt du dashboard.")
    else:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server


# ---------------------------------------------------------------- cli


def cli_status():
    """Résumé rapide de l'état du réseau (console)."""
    devices = load_baseline()
    hist = load_history(1)
    last = hist[0] if hist else {}
    events = [e for h in load_history(10) for e in h.get("ids", [])]
    print(f"netmon {VERSION}")
    print(f"Appareils connus : {len(devices)}")
    print(f"Dernier scan     : {last.get('ts', 'aucun')} — "
          f"{last.get('online', 0)} en ligne")
    print(f"Alertes IDS (10 derniers scans) : {len(events)}")
    for e in events[:5]:
        icon = "🔴" if e.get("level") == "CRIT" else "🟠"
        print(f"  {icon} [{e.get('level')}] {e.get('msg')}")


def cli_events():
    """Affiche les dernières alertes IDS."""
    events = [e for h in load_history(10) for e in h.get("ids", [])]
    if not events:
        print("✅ Aucun événement IDS — réseau calme.")
        return
    for e in events[:20]:
        icon = "🔴" if e.get("level") == "CRIT" else "🟠"
        print(f"{icon} [{e.get('level')}] {e.get('msg')}")


def cli_export(kind):
    """Exporte la base des appareils (csv/json) et affiche le chemin."""
    EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    if kind == "json":
        path = export_devices_json(EXPORT_DIR / f"netmon_{stamp}.json")
    else:
        path = export_devices_csv(EXPORT_DIR / f"netmon_{stamp}.csv")
    print(f"✅ Export écrit : {path}")
    return path


def main():
    parser = argparse.ArgumentParser(description="netmon — monitoring réseau + Telegram")
    parser.add_argument("--version", action="version",
                        version=f"netmon {VERSION}")
    parser.add_argument("--scan", action="store_true", help="un simple scan")
    parser.add_argument("--baseline", action="store_true",
                        help="déclare l'état actuel comme référence")
    parser.add_argument("--daemon", action="store_true",
                        help="boucle de surveillance continue")
    parser.add_argument("--bot", action="store_true",
                        help="daemon + commandes Telegram (/scan, /status...)")
    parser.add_argument("--web", action="store_true",
                        help="dashboard web intégré")
    parser.add_argument("--status", action="store_true",
                        help="résumé de l'état (console)")
    parser.add_argument("--events", action="store_true",
                        help="dernières alertes IDS (console)")
    parser.add_argument("--export", choices=["csv", "json"],
                        help="exporte la base des appareils")
    parser.add_argument("--test-telegram", action="store_true",
                        help="envoie un message de test Telegram")
    args = parser.parse_args()

    if not any([args.scan, args.baseline, args.daemon, args.bot, args.web,
                args.status, args.events, args.export, args.test_telegram]):
        parser.print_help()
        return

    if args.status:
        cli_status()
        return
    if args.events:
        cli_events()
        return
    if args.export:
        cli_export(args.export)
        return

    config = load_config()

    if args.test_telegram:
        ok = send_telegram(config, "✅ <b>netmon</b> est bien connecté à Telegram !")
        if ok:
            print("✅ Message envoyé — va voir ton téléphone !")
        else:
            print("[!] Échec de l'envoi — regarde les logs au-dessus.")
        sys.exit(0 if ok else 1)

    if args.baseline:
        try:
            current = {}
            for net in networks_to_scan(config):
                current.update(scan_network(net))
        except RuntimeError as exc:
            sys.exit(f"[!] {exc}")
        save_baseline(current)
        print(f"[*] Baseline enregistrée : {len(current)} appareil(s) connus.")
        for mac, info in current.items():
            print(f"    - {mac} @ {info['ip']} ({info['vendor'] or '?'})")
        if not args.daemon and not args.web:
            return

    if args.scan:
        baseline = load_baseline()
        try:
            current = run_scan(config, baseline)
        except RuntimeError as exc:
            sys.exit(f"[!] {exc}")
        print(f"[*] Scan terminé : {len(current)} appareil(s) en ligne.")
        for mac, info in current.items():
            print(f"    - {mac} @ {info['ip']} ({info['vendor'] or '?'})")
        if not args.daemon and not args.web:
            return

    daemon = args.daemon
    web = args.web

    if web:
        start_web_server(config, foreground=not (daemon or args.bot))

    if args.bot:
        run_bot(config)      # s'arrête jamais : Ctrl+C
        return

    if daemon:
        run_daemon(config)   # s'arrête jamais : Ctrl+C


if __name__ == "__main__":
    main()
