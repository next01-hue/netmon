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
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import report_image
import shield as shield_mod

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"
BASELINE_FILE = BASE_DIR / "devices.json"
HISTORY_FILE = BASE_DIR / "history.jsonl"
ALIAS_FILE = BASE_DIR / "aliases.json"
PORTS_FILE = BASE_DIR / "ports.json"
GWSTATE_FILE = BASE_DIR / "gw.json"
DNSSTATE_FILE = BASE_DIR / "dns.json"
HONEYPOT_FILE = BASE_DIR / "honeypot.jsonl"
PASSIVE_FILE = BASE_DIR / "passive.jsonl"
THREATS_FILE = BASE_DIR / "threats.jsonl"
PCAPDROID_COMPONENT = "com.emanuelef.remote_capture/.activities.CaptureCtrl"
EXPORT_DIR = BASE_DIR / "export"

# État partagé entre le daemon de scan et le bot Telegram
SCAN_LOCK = threading.Lock()
LAST_STATE = {"ts": "", "online": 0}
TP_OFFSET = 0  # offset de lecture des updates Telegram
SCAN_CYCLE = 0  # compteur de cycles pour l'IDS
LAST_ALERTS = {}  # clé d'alerte → ts (epoch) pour le cooldown anti-doublon
LAST_DIGEST = {"day": ""}  # date du dernier digest envoyé (YYYY-MM-DD)
ALERT_COOLDOWN = 3600  # secondes entre deux répétitions de la même alerte
VERSION = "5.4"
MAX_HISTORY = 500  # lignes max conservées dans history.jsonl
MAX_THREATS = 1000  # lignes max conservées dans threats.jsonl

# Bouclier heuristique (shield.py) : instance unique, créée à la demande.
SHIELD = None
_SHIELD_LOCK = threading.Lock()
_ALERT_LOCK = threading.Lock()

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
    "soc": {"enabled": True, "digest_hour": 8, "image": True},
    "shield": {
        "enabled": True,
        "scan_ports": 25,
        "scan_targets": 10,
        "flow_window": 60,
        "max_flows_per_src": 300,
        "beacon_min_hits": 8,
        "beacon_min_gap": 15,
        "beacon_jitter": 0.30,
        "dns_label_max": 30,
        "dns_name_max": 60,
        "arp_gratuitous_max": 6,
        "ttl_tolerance": 10,
        "new_mac_burst": 4,
        "cooldown": 900,
        "alert": True,
    },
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


_ALIAS_CACHE = {"mtime": None, "data": {}}


def load_aliases():
    """Alias lisibles des appareils : {mac: "TV du salon", ...}.

    Mis en cache sur la date de modification : `alias_of()` est appelé dans
    des boucles (une par appareil), relire le fichier à chaque fois coûtait cher.
    """
    try:
        mtime = ALIAS_FILE.stat().st_mtime
    except OSError:
        _ALIAS_CACHE["mtime"] = None
        return {}
    if _ALIAS_CACHE["mtime"] == mtime:
        return _ALIAS_CACHE["data"]
    data = _load_json(ALIAS_FILE, {})
    _ALIAS_CACHE.update(mtime=mtime, data=data)
    return data


def save_aliases(aliases):
    atomic_write_text(
        ALIAS_FILE, json.dumps(aliases, indent=2, ensure_ascii=False)
    )
    _ALIAS_CACHE.update(mtime=None, data={})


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


# ---------------------------------------------------------------- bouclier


def get_shield(config=None):
    """Instance unique du bouclier heuristique (configurée à la création)."""
    global SHIELD
    if SHIELD is None:
        with _SHIELD_LOCK:
            if SHIELD is None:
                cfg = (config or {}).get("shield") or {}
                SHIELD = shield_mod.Shield(cfg)
    return SHIELD


def _bound_jsonl(path, line, max_lines):
    """Ajoute une ligne JSON et borne le fichier (rotation simple)."""
    with Path(path).open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    try:
        if Path(path).stat().st_size > 1_000_000:
            lines = Path(path).read_text(encoding="utf-8").splitlines()
            if len(lines) > max_lines:
                atomic_write_text(path, "\n".join(lines[-max_lines:]) + "\n")
    except Exception:
        pass


def append_threat(event):
    """Persiste un évènement du bouclier dans threats.jsonl."""
    _bound_jsonl(THREATS_FILE, json.dumps(event, ensure_ascii=False), MAX_THREATS)


def load_threats(limit=100):
    """Derniers évènements du bouclier (récent d'abord)."""
    if not THREATS_FILE.exists():
        return []
    try:
        lines = THREATS_FILE.read_text(encoding="utf-8").splitlines()[-limit:]
    except Exception:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    out.reverse()
    return out


def handle_threat(config, event, source="bouclier"):
    """Persiste, journalise et notifie un évènement produit par le bouclier."""
    event = dict(event)
    event.setdefault("ts", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    event.setdefault("source", source)
    append_threat(event)
    icon = "🔴" if event.get("level") == "CRIT" else (
        "🟠" if event.get("level") == "WARN" else "🔵")
    print(f"  🧠 {source} [{event.get('level')}] {event.get('msg')}")
    if not (config.get("shield") or {}).get("alert", True):
        return
    message = (
        f"🧠 <b>Bouclier netmon</b>\n"
        f"{icon} <b>{html.escape(str(event.get('level')))}</b> — "
        f"{html.escape(str(event.get('msg')))}"
    )
    send_telegram(config, message)
    if event.get("level") == "CRIT":
        android_notify("netmon — menace détectée", message)


# ---------------------------------------------------------------- scan


def interface_addresses():
    """[(interface, adresse_ip, cidr)] IPv4 détectés sur la machine."""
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
            ip, _sep, mask = addr.partition("/")
            try:
                net = ipaddress.ip_network(addr, strict=False)
            except ValueError:
                continue
            if net.is_loopback or net.is_link_local:
                continue
            if (iface, ip, str(net)) not in pairs:
                pairs.append((iface, ip, str(net)))
    except Exception:
        pass
    return pairs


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


def _dns_name(data, off):
    """Lit un nom DNS (avec compression) → (nom, offset_suivant)."""
    labels, jumped, next_off, hops = [], False, off, 0
    while off < len(data):
        length = data[off]
        if length == 0:
            off += 1
            if not jumped:
                next_off = off
            break
        if (length & 0xC0) == 0xC0 and off + 1 < len(data):
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                next_off = off + 2
            jumped = True
            off = ptr
            hops += 1
            if hops > 20:
                break
            continue
        off += 1
        if off + length > len(data):
            break
        labels.append(data[off:off + length].decode("utf-8", "ignore"))
        off += length
        if not jumped:
            next_off = off
    return ".".join(labels), next_off


def _parse_dns_response(data):
    """Extrait les enregistrements A (IP) et PTR/SRV (noms) d'une réponse mDNS."""
    records = []
    if len(data) < 12:
        return records
    try:
        qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
    except struct.error:
        return records
    off = 12
    for _ in range(qd):
        _name, off = _dns_name(data, off)
        off += 4
    for _section, count in (("answer", an), ("authority", ns), ("additional", ar)):
        for _ in range(count):
            name, off = _dns_name(data, off)
            if off + 10 > len(data):
                return records
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            if off + rdlen > len(data):
                return records
            if rtype == 1 and rdlen == 4:
                ip = ".".join(str(b) for b in data[off:off + 4])
                records.append({"type": "A", "name": name, "ip": ip})
            elif rtype in (12, 33):
                start = off + (6 if rtype == 33 else 0)
                target, _ = _dns_name(data, start)
                records.append({"type": "PTR" if rtype == 12 else "SRV",
                                "name": name, "target": target})
            off += rdlen
    return records


def _mdns_query(name):
    labels = b"".join(bytes([len(p)]) + p.encode("utf-8") for p in name.split(".") if p)
    return (b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            + labels + b"\x00\x00\x0c\x00\x01")


def mdns_discover(timeout=3.0):
    """Découverte mDNS/Bonjour → {ip: {sources, name, services}}."""
    services = [
        "_services._dns-sd._udp.local",
        "_http._tcp.local",
        "_googlecast._tcp.local",
        "_airplay._tcp.local",
        "_raop._tcp.local",
        "_ipp._tcp.local",
        "_printer._tcp.local",
        "_smb._tcp.local",
        "_ssh._tcp.local",
        "_workstation._tcp.local",
    ]
    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        except OSError:
            pass
        sock.bind(("", 0))
        sock.settimeout(0.4)
        for svc in services:
            try:
                sock.sendto(_mdns_query(svc), ("224.0.0.251", 5353))
            except OSError:
                pass
        end = time.time() + max(timeout, 0.5)
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            ip = addr[0]
            entry = found.setdefault(ip, {"sources": [], "name": "",
                                          "services": []})
            if "mdns" not in entry["sources"]:
                entry["sources"].append("mdns")
            for rec in _parse_dns_response(data):
                if rec["type"] == "A" and rec.get("name"):
                    entry["name"] = entry["name"] or rec["name"].replace(".local", "")
                    target_ip = rec.get("ip")
                    if target_ip and target_ip != ip:
                        alias = found.setdefault(target_ip, {"sources": [],
                                                             "name": "", "services": []})
                        if "mdns" not in alias["sources"]:
                            alias["sources"].append("mdns")
                        alias["name"] = alias["name"] or entry["name"]
                elif rec["type"] in ("PTR", "SRV") and rec.get("target"):
                    svc = rec["target"].replace(".local", "")
                    if svc and svc not in entry["services"]:
                        entry["services"].append(svc)
    except Exception:
        pass
    finally:
        sock.close()
    return found


def ssdp_discover(timeout=3.0):
    """Découverte SSDP/UPnP → {ip: {sources, server, services, location}}."""
    message = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode()
    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", 0))
        sock.settimeout(0.4)
        sock.sendto(message, ("239.255.255.250", 1900))
        end = time.time() + max(timeout, 0.5)
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            ip = addr[0]
            entry = found.setdefault(ip, {"sources": [], "server": "",
                                          "services": [], "location": ""})
            if "ssdp" not in entry["sources"]:
                entry["sources"].append("ssdp")
            text = data.decode("utf-8", "ignore")
            for line in text.splitlines():
                key, _, value = line.partition(":")
                key = key.strip().lower()
                if key == "server" and value.strip():
                    entry["server"] = value.strip()[:100]
                elif key == "st" and value.strip():
                    if value.strip() not in entry["services"]:
                        entry["services"].append(value.strip()[:100])
                elif key == "location" and value.strip():
                    entry["location"] = value.strip()[:160]
    except Exception:
        pass
    finally:
        sock.close()
    return found


def discover_hosts(network=None, timeout=3.0):
    """Fusionne mDNS + SSDP, filtré sur le réseau scanné → {ip: infos}."""
    merged = {}
    for source in (mdns_discover(timeout), ssdp_discover(timeout)):
        for ip, meta in source.items():
            entry = merged.setdefault(ip, {"sources": [], "name": "",
                                           "server": "", "services": [],
                                           "location": ""})
            for key in ("sources", "services"):
                for value in meta.get(key, []):
                    if value not in entry[key]:
                        entry[key].append(value)
            for key in ("name", "server", "location"):
                if meta.get(key):
                    entry[key] = meta[key]
    if network:
        try:
            net = ipaddress.ip_network(network, strict=False)
            merged = {ip: meta for ip, meta in merged.items()
                      if ipaddress.ip_address(ip) in net}
        except ValueError:
            pass
    return merged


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
        cmd = [nmap, *args, ip]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        combined = (result.stdout or "") + (result.stderr or "")
        if "failed to determine route" in combined.lower() or "quitting" in combined.lower():
            # Environnement Android/PRoot restreint : scan TCP non privilégié
            cmd = [nmap, "--unprivileged", *args, ip]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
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
    with _ALERT_LOCK:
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
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        # 400 = souvent un « can't parse entities » : un alias, un hostname ou
        # un nom d'appareil contient un caractère HTML. On renvoie le message
        # en texte brut pour ne JAMAIS perdre une alerte.
        if exc.code == 400:
            plain = urllib.parse.urlencode(
                {
                    "chat_id": chat_id,
                    "text": html.unescape(re.sub(r"<[^>]+>", "", message)),
                }
            ).encode()
            try:
                with urllib.request.urlopen(url, data=plain, timeout=15) as resp:
                    resp.read()
                print("[i] Telegram : HTML refusé, message renvoyé en texte brut.")
                return True
            except Exception as exc2:
                print(f"[!] Erreur Telegram (repli texte) : {exc2}")
        print(f"[!] Erreur Telegram : {exc} — {detail}")
        return False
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



def send_telegram_photo(config, path, caption=""):
    """Envoie une image PNG au chat Telegram (multipart/form-data, stdlib)."""
    t = config.get("telegram", {})
    if not t.get("bot_token") or not t.get("chat_id"):
        print("[i] Telegram non configuré — image non envoyée :", path)
        return False
    boundary = f"----netmon{uuid.uuid4().hex}"
    parts = []
    for key, value in (("chat_id", t["chat_id"]), ("caption", caption)):
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; "
            f"name=\"{key}\"\r\n\r\n{value}\r\n".encode()
        )
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"photo\"; "
        f"filename=\"{path.name}\"\r\nContent-Type: image/png\r\n\r\n".encode()
    )
    parts.append(path.read_bytes() + f"\r\n--{boundary}--\r\n".encode())
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{t['bot_token']}/sendPhoto",
        data=b"".join(parts),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            return bool(result.get("ok"))
    except Exception as exc:
        print(f"[!] Envoi image Telegram : {exc}")
        return False


def maybe_send_report(config, new_count=0, alerts=0, caption=""):
    """Génère la synthèse PNG et l'envoie sur Telegram (si activé)."""
    if not (config.get("soc") or {}).get("image", True):
        return None
    try:
        history = [h.get("online", 0) for h in reversed(load_history(30))]
        path = EXPORT_DIR / "report.png"
        EXPORT_DIR.mkdir(parents=True, exist_ok=True)
        report_image.render_report(path, {
            "ts": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "online": LAST_STATE.get("online", 0),
            "new": new_count,
            "alerts": alerts,
            "threats": len(load_threats(200)),
            "history": history,
            "shield": bool((config.get("shield") or {}).get("enabled", True)),
        })
        send_telegram_photo(config, path, caption or "🖼️ Synthèse netmon")
        return path
    except Exception as exc:
        print(f"[!] Synthèse image : {exc}")
        return None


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


def scan_origin(network):
    """Interface et IP locales d'où part le scan d'un sous-réseau."""
    for iface, ip, cidr in interface_addresses():
        if cidr == network:
            return {"interface": iface, "source_ip": ip}
    return {"interface": "", "source_ip": ""}


def run_scan(config, baseline, trigger="auto"):
    """Point d'entrée de scan : thread-safe (daemon et bot cohabitent).

    Parcourt toutes les interfaces actives détectées (WiFi, LTE/WWAN, Ethernet).
    `trigger` trace l'origine : daemon, auto, dashboard, telegram ou cli.
    """
    with SCAN_LOCK:
        results = []
        for network in networks_to_scan(config):
            results.append(_scan_once(config, baseline, network, trigger))
        return results[-1] if results else {}


def _scan_once(config, baseline, network, trigger="auto"):
    """Scan d'un réseau donné → {mac: {"ip":..., "vendor":...}}."""
    origin = scan_origin(network)
    print(f"[*] Scan de {network} (origine : {trigger} · {origin['interface'] or '?'} "
          f"{origin['source_ip'] or ''}) ...")
    current = scan_network(network)
    own = local_ipv4_addresses()
    current = {mac: info for mac, info in current.items()
               if info.get("ip") not in own}
    print(f"[*] {len(current)} appareil(s) en ligne.")

    # Découverte complémentaire mDNS/Bonjour + SSDP/UPnP : beaucoup d'appareils
    # (TV, Chromecast, imprimantes, NAS, enceintes) ne répondent pas au ping TCP.
    try:
        discovered = discover_hosts(network, timeout=3.0)
    except Exception as exc:
        discovered = {}
        print(f"[!] Découverte mDNS/SSDP : {exc}")
    if discovered:
        known_ips = {info.get("ip") for info in current.values()}
        added = 0
        for ip, meta in discovered.items():
            if ip in own or ip in known_ips:
                continue
            label = (meta.get("name") or meta.get("server")
                     or "découvert via " + "/".join(meta.get("sources", [])))
            current[f"IP:{ip}"] = {
                "ip": ip,
                "vendor": str(label)[:100],
                "discovery": "/".join(meta.get("sources", [])),
                "services": meta.get("services", [])[:8],
            }
            added += 1
        if added:
            print(f"[*] {added} appareil(s) supplémentaire(s) via mDNS/SSDP.")

    new_devices, vanished = compare(baseline, current, config.get("notify_vanished", False))

    messages = []
    ids_events = []
    history_entry = {
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "trigger": trigger,
        "target": network,
        "interface": origin["interface"],
        "source_ip": origin["source_ip"],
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

    # Bouclier : empreinte des appareils (MAC aléatoire, TTL, hostname...)
    try:
        ids_events.extend(get_shield(config).observe_devices(current, baseline))
    except Exception as exc:
        print(f"[!] Bouclier (appareils) : {exc}")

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
        append_threat({**ev, "ts": history_entry["ts"], "source": "scan"})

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
    if (new_devices or any(ev.get("level") == "CRIT" for ev in ids_events)) \
            and alert_fresh("report:image", cooldown=1800):
        maybe_send_report(
            config, len(new_devices), len(ids_events),
            caption=(f"🖼️ {len(current)} en ligne · {len(new_devices)} nouveau(x) "
                     f"· {len(ids_events)} alerte(s)"),
        )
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
        f"🧠 Bouclier : {len(load_threats(500))} menace(s) enregistrée(s)",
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
    maybe_send_report(config, caption="🖼️ Synthèse journalière netmon")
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
            run_scan(config, baseline, trigger="daemon")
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
            "/ip <ip|domaine> — analyse complète d'une IP\n"
            "/mac <mac> — analyse d'une adresse MAC (fabricant, type)\n"
            "/net — analyse du réseau local (interfaces, passerelle, DNS, Wi-Fi)\n"
            "/detections — scans adverses détectés (ports-leurres + PCAPdroid)\n"
            "/pcap start|stop|status — active l'analyse passive via PCAPdroid\n"
            "/scan — lancer un scan immédiatement\n"
            "/devices — appareils connus\n"
            "/name <ip> <nom> — renommer un appareil (ex : /name 192.168.1.42 TV salon)\n"
            "/unknown — nouveaux du dernier scan\n"
            "/recent — 5 derniers scans\n"
            "/events — dernières alertes IDS\n"
            "/threats — dernières menaces du bouclier 🧠\n"
            "/shield — état du bouclier heuristique 24/7\n"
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
    elif cmd in ("/detections", "/scans", "/leurres"):
        events = load_honeypot(15)
        passive = load_passive(10)
        blocks = []
        if events:
            lines = "\n".join(
                f"• <code>{html.escape(str(e.get('ip')))}</code> · port "
                f"{html.escape(str(e.get('port')))} · {html.escape(str(e.get('ts')))}"
                for e in events
            )
            blocks.append(f"🕵️ <b>Ports-leurres ({len(events)})</b>\n{lines}")
        if passive:
            lines = "\n".join(
                f"• <code>{html.escape(str(e.get('ip')))}</code> → "
                f"{html.escape(str(e.get('dst') or '?'))} · "
                f"{e.get('count', 0)} ports · {html.escape(str(e.get('ts')))}"
                for e in passive
            )
            blocks.append(f"📡 <b>Trafic PCAPdroid ({len(passive)})</b>\n{lines}")
        if blocks:
            send_telegram(config, "🕵️ <b>Scans détectés</b>\n\n" + "\n\n".join(blocks))
        else:
            send_telegram(config, "🛡️ Aucun scan adverse détecté pour le moment.")
    elif cmd in ("/pcap", "/pcapdroid"):
        parts = text.split(maxsplit=1)
        action = (parts[1].strip().lower() if len(parts) > 1 else "start")
        if action in ("status", "etat", "état"):
            c = pcap_collector_status()
            labels = {"flowing": "🟢 actif (flux reçu)",
                      "waiting": "🟠 en écoute, aucun paquet",
                      "stale": "🟠 flux interrompu",
                      "off": "🔴 collecteur arrêté"}
            send_telegram(config, (
                "📡 <b>État PCAPdroid</b>\n"
                f"{labels.get(c['state'], c['state'])}\n"
                f"Paquets reçus : {c['packets']} · en-têtes : {c['headers']}\n"
                + (f"Dernier paquet : il y a {c['age_sec']} s\n" if c.get('age_sec') is not None else "")
                + f"Port : {c['port'] or '—'}"
            ))
            return
        if action in ("off", "stop", "arreter", "arrêter"):
            action = "stop"
        else:
            action = "start"
        try:
            pcapdroid_control(action, config)
            send_telegram(config, "📡 PCAPdroid " + ("démarré (export UDP actif)." if action == "start" else "arrêté."))
        except Exception as exc:
            send_telegram(config, f"❌ PCAPdroid : {html.escape(str(exc))}")
    elif cmd in ("/ip", "/mac", "/net"):
        parts = text.split(maxsplit=1)
        arg = parts[1].strip() if len(parts) > 1 else ""
        try:
            if cmd == "/net":
                send_telegram(config, "🛰️ Analyse du réseau local...")
                send_telegram(config, format_network_analysis(analyze_network(config)))
            elif cmd == "/mac":
                if not arg:
                    send_telegram(config, "💡 Usage : /mac <adresse MAC>\nex : /mac A4:50:46:12:34:56")
                    return
                send_telegram(config, "🔎 Analyse de la MAC...")
                send_telegram(config, format_mac_analysis(analyze_mac(arg, online=True)))
            else:
                if not arg:
                    send_telegram(config, "💡 Usage : /ip <ip|domaine>\nex : /ip 192.168.1.1  ou  /ip example.com")
                    return
                send_telegram(config, "🔎 Analyse en cours (ports, web, TLS, whois)...")
                send_telegram(config, format_ip_analysis(analyze_ip(arg, deep=True, online=True)))
        except Exception as exc:
            send_telegram(config, f"❌ Analyse impossible : {html.escape(str(exc))}")
    elif cmd == "/scan":
        send_telegram(config, "⏳ Scan en cours...")
        run_scan(config, load_baseline(), trigger="telegram")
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
    elif cmd in ("/threats", "/menaces"):
        threats = load_threats(12)
        if not threats:
            send_telegram(config, "🛡️ Bouclier : aucune menace détectée pour l'instant.")
        else:
            lines = ["🧠 <b>Bouclier netmon — dernières menaces</b>"]
            for t in threats[:12]:
                icon = ("🔴" if t.get("level") == "CRIT"
                        else "🟠" if t.get("level") == "WARN" else "🔵")
                lines.append(f"{icon} <b>{html.escape(str(t.get('level')))}</b> "
                             f"{html.escape(str(t.get('msg')))}")
                lines.append(f"   <i>{html.escape(str(t.get('ts', '')))}</i>")
            send_telegram(config, "\n".join(lines))
    elif cmd == "/shield":
        s = get_shield(config)
        st = s.stats
        send_telegram(config, (
            "🛡️ <b>Bouclier heuristique netmon</b>\n"
            f"État : {'actif' if s.cfg.get('enabled', True) else 'inactif'}\n"
            f"Paquets analysés : {st.get('packets', 0)}\n"
            f"TCP / UDP / DNS / ARP / DHCP : {st.get('tcp', 0)} / {st.get('udp', 0)}"
            f" / {st.get('dns', 0)} / {st.get('arp', 0)} / {st.get('dhcp', 0)}\n"
            f"Évènements : {st.get('events', 0)}\n"
            f"Menaces enregistrées : {len(load_threats(200))}\n"
            "Détecteurs : scan, scan furtif, balise C2, tunneling DNS, "
            "ARP/DHCP pirate, MAC aléatoire, dérive TTL/hostname, recon mDNS/SSDP."
        ))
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
                      "/status /devices /info <ip> /events /threats /shield /scan /export /tip /analyse\n"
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
                run_scan(config, baseline, trigger="auto")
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


# ---------------------------------------------------------------- honeypot

_HONEYPOT_LAST = {}
_HONEYPOT_LOCK = threading.Lock()
_HONEYPOT_STARTED = False


def load_honeypot(limit=100):
    """Derniers coups sur les ports-leurres (plus récent en premier)."""
    if not HONEYPOT_FILE.exists():
        return []
    out = []
    try:
        lines = HONEYPOT_FILE.read_text(encoding="utf-8").splitlines()[-limit:]
    except Exception:
        return []
    for line in lines:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    out.reverse()
    return out


def append_honeypot(event):
    with _HONEYPOT_LOCK:
        try:
            with HONEYPOT_FILE.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        except Exception as exc:
            print(f"[!] Honeypot : écriture impossible ({exc})")
            return
    try:
        if HONEYPOT_FILE.stat().st_size > 300_000:
            lines = HONEYPOT_FILE.read_text(encoding="utf-8").splitlines()[-500:]
            atomic_write_text(HONEYPOT_FILE, "\n".join(lines) + "\n")
    except Exception:
        pass


def _honeypot_listener(port, config, own):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", port))
        sock.listen(8)
    except OSError as exc:
        print(f"[!] Leurre port {port} indisponible : {exc}")
        sock.close()
        return
    print(f"[*] Leurre réseau actif sur le port {port}")
    while True:
        try:
            conn, addr = sock.accept()
        except OSError:
            time.sleep(1)
            continue
        ip = addr[0]
        data = b""
        try:
            conn.settimeout(1.5)
            try:
                data = conn.recv(200)
            except Exception:
                pass
        finally:
            conn.close()
        if ip.startswith("127.") or ip in own or ip in local_ipv4_addresses():
            continue
        now = time.time()
        with _HONEYPOT_LOCK:
            if now - _HONEYPOT_LAST.get(ip, 0) < 300:
                continue
            _HONEYPOT_LAST[ip] = now
        event = {
            "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "ip": ip,
            "port": port,
            "preview": data[:60].decode("utf-8", "ignore"),
        }
        append_honeypot(event)
        print(f"[!] SCAN DÉTECTÉ depuis {ip} (port leurre {port})")
        if (config.get("honeypot") or {}).get("alert", True):
            send_telegram(config, (
                "🕵️ <b>Scan détecté sur le réseau</b>\n"
                f"📍 Source : <code>{html.escape(ip)}</code>\n"
                f"🔌 Port leurre : {port}\n"
                f"🕐 {event['ts']}\n\n"
                "Un appareil du Wi-Fi semble scanner les ports de ce téléphone."
            ))


def start_honeypot(config):
    """Lance les ports-leurres qui détectent les scans venus du réseau."""
    global _HONEYPOT_STARTED
    cfg = config.get("honeypot") or {}
    if not cfg.get("enabled", True) or _HONEYPOT_STARTED:
        return
    ports = cfg.get("ports") or [2323, 4444, 9999, 12345]
    own = local_ipv4_addresses()
    for raw in ports:
        try:
            port = int(raw)
        except (TypeError, ValueError):
            continue
        threading.Thread(
            target=_honeypot_listener, args=(port, config, own), daemon=True
        ).start()
    _HONEYPOT_STARTED = True


# ---------------------------------------------------------------- pcapdroid

_PASSIVE_STATE = {}
_PASSIVE_LAST = {}
_PASSIVE_LOCK = threading.Lock()
_PCAP_STARTED = False
_PCAP_STATS = {
    "listening": False, "port": 0, "packets": 0, "bytes": 0,
    "headers": 0, "last_seen": 0.0, "linktype": 0,
    "error": "", "started_at": 0.0,
}
_PCAP_STATS_LOCK = threading.Lock()
_INSTALLED_CACHE = {"ts": 0.0, "value": None}
PASSIVE_WINDOW = 20
PASSIVE_THRESHOLD = 15
PCAP_LINKTYPE_ETHERNET = 1
PCAP_LINKTYPE_RAW = 101


def pcapdroid_installed():
    """PCAPdroid est-il installé ? (mis en cache 60 s car `pm` est lent)."""
    now = time.time()
    cached = _INSTALLED_CACHE
    if cached["value"] is not None and now - cached["ts"] < 60:
        return cached["value"]
    value = False
    pm = shutil.which("pm") or "/system/bin/pm"
    try:
        res = subprocess.run([pm, "list", "packages", "com.emanuelef.remote_capture"],
                             capture_output=True, text=True, timeout=6)
        out = (res.stdout or "") + (res.stderr or "")
        if res.returncode != 0 or "Operation not permitted" in out:
            value = None  # pm bloqué (proot/Termux) → on ne sait pas
        elif "com.emanuelef.remote_capture" in out:
            value = True
        else:
            value = False
    except Exception:
        value = None  # inconnu (pm indisponible)
    # On ne met en cache que les réponses fiables.
    if value is not None:
        cached["ts"] = now
        cached["value"] = value
    return value


def pcap_collector_status():
    """État réel du collecteur : écoute, paquets reçus, fraîcheur du flux."""
    now = time.time()
    with _PCAP_STATS_LOCK:
        st = dict(_PCAP_STATS)
    age = int(now - st["last_seen"]) if st["last_seen"] else None
    if not st["listening"]:
        state = "off"
    elif st["last_seen"] and age is not None and age <= 30:
        state = "flowing"          # des paquets arrivent → vraiment actif
    elif st["last_seen"]:
        state = "stale"            # ça a coulé puis plus rien
    else:
        state = "waiting"          # écoute mais aucun paquet reçu
    st.update({
        "state": state,
        "age_sec": age,
        "installed": pcapdroid_installed(),
    })
    return st


def load_passive(limit=100):
    """Derniers scans détectés dans le trafic PCAPdroid (récent d'abord)."""
    if not PASSIVE_FILE.exists():
        return []
    try:
        lines = PASSIVE_FILE.read_text(encoding="utf-8").splitlines()[-limit:]
    except Exception:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    out.reverse()
    return out


def append_passive(event):
    try:
        with PASSIVE_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
    except Exception as exc:
        print(f"[!] PCAPdroid : écriture impossible ({exc})")


def _pcap_header(data):
    if len(data) != 24:
        return None
    if data[:4] == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif data[:4] == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return None
    try:
        _magic, _vmaj, _vmin, _tz, _sig, _snaplen, network = struct.unpack(
            endian + "IHHiIII", data
        )
    except struct.error:
        return None
    return {"endian": endian, "network": network}


def _pcap_records(data, endian):
    off = 0
    while off + 16 <= len(data):
        try:
            _ts_sec, _ts_usec, incl, _orig = struct.unpack(
                endian + "IIII", data[off:off + 16]
            )
        except struct.error:
            return
        off += 16
        if incl > len(data) - off:
            return
        yield data[off:off + incl]
        off += incl


def _parse_arp_packet(payload):
    """Décode une trame ARP → {proto, src, arp_mac, arp_target, arp_op}."""
    if len(payload) < 28:
        return None
    try:
        htype, ptype, _hlen, _plen, op = struct.unpack("!HHBBH", payload[:8])
    except struct.error:
        return None
    if htype != 1 or ptype != 0x0800:
        return None
    mac = ":".join(f"{b:02X}" for b in payload[8:14])
    return {
        "proto": "arp",
        "src": socket.inet_ntoa(payload[14:18]),
        "arp_mac": mac,
        "arp_target": socket.inet_ntoa(payload[24:28]),
        "arp_op": op,
    }


def _dns_query_name(payload):
    """Nom interrogé dans une requête DNS ('' si illisible)."""
    if len(payload) < 13:
        return ""
    off, labels = 12, []
    while off < len(payload):
        length = payload[off]
        if length == 0 or (length & 0xC0):
            break
        off += 1
        if off + length > len(payload):
            break
        labels.append(payload[off:off + length].decode("utf-8", "ignore"))
        off += length
        if len(labels) > 20:
            break
    return ".".join(labels)


def _dhcp_server_id(payload):
    """Option 54 (identifiant de serveur) d'un paquet DHCP ('' si absente)."""
    if len(payload) < 240 or payload[236:240] != b"\x63\x82\x53\x63":
        return ""
    off = 240
    while off < len(payload):
        code = payload[off]
        if code == 0:
            off += 1
            continue
        if code == 255 or off + 1 >= len(payload):
            break
        size = payload[off + 1]
        value = payload[off + 2:off + 2 + size]
        if code == 54 and size == 4:
            return socket.inet_ntoa(value)
        off += 2 + size
    return ""


def _parse_pcap_packet(pkt, linktype):
    """Décode un paquet → dict selon le protocole, sinon None.

    TCP   : {proto, src, dst, sport, dport, flags}
    UDP   : {proto: "udp", ...}
    DNS   : {proto: "dns", ..., qname}
    DHCP  : {proto: "dhcp", ..., server_id}
    ARP   : {proto: "arp", src, arp_mac, arp_target, arp_op}
    """
    if linktype == PCAP_LINKTYPE_ETHERNET:
        if len(pkt) < 14:
            return None
        ethertype = struct.unpack("!H", pkt[12:14])[0]
        off = 14
        while ethertype == 0x8100 and len(pkt) >= off + 4:
            ethertype = struct.unpack("!H", pkt[off + 2:off + 4])[0]
            off += 4
        if ethertype == 0x0806:
            return _parse_arp_packet(pkt[off:])
        if ethertype not in (0x0800, 0x86DD):
            return None
        ip = pkt[off:]
    else:
        ip = pkt
    if not ip:
        return None
    version = ip[0] >> 4
    if version == 4:
        if len(ip) < 24:
            return None
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl + 8:
            return None
        proto = ip[9]
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])
        l4 = ip[ihl:]
    elif version == 6:
        if len(ip) < 54:
            return None
        proto = ip[6]
        src = socket.inet_ntop(socket.AF_INET6, ip[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, ip[24:40])
        l4 = ip[40:]
    else:
        return None

    if proto == 6:
        if len(l4) < 14:
            return None
        sport, dport = struct.unpack("!HH", l4[:4])
        return {"proto": "tcp", "src": src, "dst": dst, "sport": sport,
                "dport": dport, "flags": l4[13]}

    if proto == 17:
        if len(l4) < 8:
            return None
        sport, dport = struct.unpack("!HH", l4[:4])
        payload = l4[8:]
        base = {"src": src, "dst": dst, "sport": sport, "dport": dport}
        if 53 in (sport, dport):
            name = _dns_query_name(payload)
            if name:
                return {"proto": "dns", **base, "qname": name}
        if 67 in (sport, dport) or 68 in (sport, dport):
            server = _dhcp_server_id(payload)
            if server:
                return {"proto": "dhcp", **base, "server_id": server}
        return {"proto": "udp", **base}

    return None


def _passive_observe(pkt, config, own):
    """Alimente le bouclier, puis détecte les scans (vue « Activité »)."""
    if not pkt:
        return

    # 1) bouclier heuristique : tous les protocoles décodés
    try:
        for event in get_shield(config).observe_packet(pkt, own):
            handle_threat(config, event, source="pcapdroid")
    except Exception as exc:
        print(f"[!] Bouclier (paquet) : {exc}")

    # 2) détection historique des scans de ports (dashboard passif)
    if pkt.get("proto") != "tcp":
        return
    flags = pkt.get("flags") or 0
    if not (flags & 0x02) or (flags & 0x10):  # SYN sans ACK uniquement
        return
    src = pkt["src"]
    if src.startswith("127.") or src in own:
        return
    now = time.time()
    with _PASSIVE_LOCK:
        st = _PASSIVE_STATE.setdefault(src, {"ports": {}, "targets": {}, "last": 0})
        for port, seen in list(st["ports"].items()):
            if now - seen > PASSIVE_WINDOW:
                del st["ports"][port]
        st["ports"].setdefault(pkt["dport"], now)
        st["targets"][pkt["dst"]] = st["targets"].get(pkt["dst"], 0) + 1
        st["last"] = now
        if len(st["ports"]) < PASSIVE_THRESHOLD:
            return
        ports = sorted(st["ports"])[:25]
        targets = list(st["targets"])
        st["ports"].clear()
        st["targets"].clear()
        if now - _PASSIVE_LAST.get(src, 0) < 300:
            return
        _PASSIVE_LAST[src] = now
    event = {
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": src,
        "dst": targets[0] if targets else "",
        "targets": targets[:5],
        "ports": ports,
        "count": len(ports),
    }
    append_passive(event)
    print(f"[!] SCAN PASSIF depuis {src} → {event['dst']} ({len(ports)} ports)")


def _pcap_collector_loop(config):
    cfg = config.get("pcapdroid") or {}
    port = int(cfg.get("port", 5123))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", port))
    except OSError as exc:
        print(f"[!] Collecteur PCAPdroid port {port} indisponible : {exc}")
        with _PCAP_STATS_LOCK:
            _PCAP_STATS.update({"listening": False, "port": port,
                                "error": str(exc)})
        sock.close()
        return
    print(f"[*] Collecteur PCAPdroid actif sur UDP {port}")
    with _PCAP_STATS_LOCK:
        _PCAP_STATS.update({"listening": True, "port": port, "error": "",
                            "started_at": time.time()})
    header = None
    own = local_ipv4_addresses()
    own_ts = time.time()
    while True:
        try:
            data, _addr = sock.recvfrom(65535)
        except OSError:
            time.sleep(1)
            continue
        with _PCAP_STATS_LOCK:
            _PCAP_STATS["bytes"] += len(data)
            _PCAP_STATS["last_seen"] = time.time()
        if time.time() - own_ts > 30:
            own = local_ipv4_addresses()
            own_ts = time.time()
        if len(data) == 24 and data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
            header = _pcap_header(data)
            if header:
                print(f"[*] PCAPdroid : en-tête PCAP reçu (linktype {header['network']})")
                with _PCAP_STATS_LOCK:
                    _PCAP_STATS["headers"] += 1
                    _PCAP_STATS["linktype"] = header["network"]
            continue
        if data[:4] == b"\x0a\x0d\x0d\x0a":  # pcapng
            with _PCAP_STATS_LOCK:
                _PCAP_STATS["error"] = "pcapng non pris en charge (choisis le mode PCAP)"
            continue
        if header is None:
            header = {"endian": "<", "network": PCAP_LINKTYPE_RAW}
        for pkt in _pcap_records(data, header["endian"]):
            with _PCAP_STATS_LOCK:
                _PCAP_STATS["packets"] += 1
            _passive_observe(_parse_pcap_packet(pkt, header["network"]), config, own)


def start_passive_capture(config):
    """Écoute les paquets envoyés par PCAPdroid (mode UDP exporter)."""
    global _PCAP_STARTED
    cfg = config.get("pcapdroid") or {}
    if not cfg.get("enabled", True) or _PCAP_STARTED:
        return
    threading.Thread(target=_pcap_collector_loop, args=(config,), daemon=True).start()
    _PCAP_STARTED = True


def pcapdroid_control(action, config):
    """Démarre/arrête la capture PCAPdroid via son API d'Intents (am start)."""
    cfg = config.get("pcapdroid") or {}
    am = shutil.which("am") or "/system/bin/am"
    if not shutil.which(am) and not Path(am).exists():
        raise RuntimeError("commande `am` introuvable (Termux:API ou Android requis)")
    cmd = [am, "start", "-e", "action", action]
    api_key = str(cfg.get("api_key") or "").strip()
    if api_key:
        cmd += ["-e", "api_key", api_key]
    if action == "start":
        cmd += [
            "-e", "pcap_dump_mode", "udp_exporter",
            "-e", "collector_host", "127.0.0.1",
            "-e", "collector_port", str(cfg.get("port", 5123)),
        ]
    cmd += ["-n", PCAPDROID_COMPONENT]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except Exception as exc:
        raise RuntimeError(f"am start a échoué : {exc}")
    out = ((res.stdout or "") + (res.stderr or "")).strip()
    low = out.lower()
    if res.returncode != 0 or "error" in low or "exception" in low:
        raise RuntimeError(out[:300] or f"am a renvoyé le code {res.returncode}")
    return out


# ---------------------------------------------------------------- analyse

COMMON_PORTS = (
    "21,22,23,53,80,81,110,139,143,443,445,548,554,631,993,995,1883,1900,"
    "3000,3306,3389,5000,5353,5555,7000,8000,8008,8009,8080,8081,8443,8888,"
    "9000,9100,32400,62078"
)


def normalize_mac(mac):
    """Normalise une MAC en AA:BB:CC:DD:EE:FF. Lève ValueError si invalide."""
    raw = re.sub(r"[^0-9A-Fa-f]", "", str(mac or ""))
    if len(raw) != 12:
        raise ValueError("adresse MAC invalide (12 chiffres hexadécimaux attendus)")
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2)).upper()


_OUI_DB = {"loaded": False, "map": {}}


def _load_oui_db():
    """Charge la base OUI de nmap (1,3 Mo) + quelques préfixes connus."""
    if _OUI_DB["loaded"]:
        return _OUI_DB["map"]
    mapping = {}
    candidates = [
        Path("/data/data/com.termux/files/usr/share/nmap/nmap-mac-prefixes"),
        Path("/usr/share/nmap/nmap-mac-prefixes"),
        Path("/usr/local/share/nmap/nmap-mac-prefixes"),
        BASE_DIR / "nmap-mac-prefixes",
    ]
    for path in candidates:
        try:
            if not path.exists():
                continue
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2 and re.fullmatch(r"[0-9A-Fa-f]{6}", parts[0]):
                    mapping[parts[0].upper()] = parts[1].strip()
            if mapping:
                break
        except Exception:
            continue
    for prefix, vendor in OUI_EXTRA.items():
        mapping.setdefault(prefix.replace(":", "").upper(), vendor)
    _OUI_DB.update(loaded=True, map=mapping)
    return mapping


def oui_lookup(mac, online=False):
    """Fabricant d'une MAC → (vendor, source). Base locale puis API optionnelle."""
    norm = normalize_mac(mac)
    prefix = norm.replace(":", "")[:6]
    db = _load_oui_db()
    vendor = db.get(prefix, "")
    source = "nmap-mac-prefixes" if vendor else ""
    if not vendor:
        vendor = OUI_EXTRA.get(norm[:8], "")
        source = "oui-local" if vendor else ""
    if not vendor and online:
        try:
            req = urllib.request.Request(
                f"https://api.macvendors.com/{urllib.parse.quote(norm)}",
                headers={"User-Agent": "netmon/5"},
            )
            with urllib.request.urlopen(req, timeout=6) as resp:
                text = resp.read().decode("utf-8", "ignore").strip()
            if text and len(text) < 120 and "not found" not in text.lower():
                vendor, source = text, "macvendors.com"
        except Exception:
            pass
    return vendor, source


def mac_flags(mac):
    """Analyse binaire d'une MAC : unicast/multicast, admin local, aléatoire."""
    norm = normalize_mac(mac)
    first = int(norm.split(":")[0], 16)
    multicast = bool(first & 0x01)
    locally_administered = bool(first & 0x02)
    return {
        "mac": norm,
        "oui": norm[:8],
        "nic": norm[9:],
        "multicast": multicast,
        "locally_administered": locally_administered,
        "broadcast": norm == "FF:FF:FF:FF:FF:FF",
        "randomized": locally_administered and norm != "FF:FF:FF:FF:FF:FF",
    }


def analyze_mac(mac, online=True):
    """Dossier complet d'une adresse MAC (fabricant, type, appareil connu)."""
    norm = normalize_mac(mac)
    flags = mac_flags(norm)
    vendor, source = oui_lookup(norm, online=online)
    devices = load_baseline()
    aliases = load_aliases()
    ports_base = load_ports_base()
    rec = devices.get(norm)
    result = {
        "ok": True,
        "mac": norm,
        "vendor": vendor,
        "vendor_source": source,
        "oui": flags["oui"],
        "nic": flags["nic"],
        "type": ("multicast" if flags["multicast"] else "unicast"),
        "locally_administered": flags["locally_administered"],
        "randomized": flags["randomized"] and not vendor,
        "broadcast": flags["broadcast"],
        "known": bool(rec),
        "alias": aliases.get(norm, ""),
        "ports": (ports_base.get(norm, {}) or {}).get("ports", []),
    }
    if rec:
        for key in ("ip", "hostname", "type", "confidence", "os", "os_family",
                    "first_seen", "last_seen", "seen", "banner"):
            if rec.get(key) not in (None, "", []):
                result[key] = rec[key]
    return result


def _ip_scope(obj):
    return {
        "version": obj.version,
        "private": obj.is_private,
        "global": obj.is_global,
        "loopback": obj.is_loopback,
        "link_local": obj.is_link_local,
        "multicast": obj.is_multicast,
        "reserved": obj.is_reserved,
        "unspecified": obj.is_unspecified,
    }


def _interface_for_ip(ip):
    """Interface/sous-réseau local qui contient cette IP (si elle est locale)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    for iface, cidr in interface_networks():
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if addr in net:
            return {
                "interface": iface,
                "cidr": cidr,
                "network": str(net.network_address),
                "netmask": str(net.netmask),
                "broadcast": str(net.broadcast_address),
                "hosts": max(net.num_addresses - 2, 0),
            }
    return {}


def tcp_latency(ip, ports=(80, 443, 22, 53, 8080)):
    """Latence TCP approximative (ms) sur le premier port qui répond."""
    best = None
    for port in ports:
        start = time.time()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.2)
        try:
            sock.connect((ip, port))
            elapsed = (time.time() - start) * 1000
            best = round(elapsed, 1) if best is None else min(best, round(elapsed, 1))
        except Exception:
            pass
        finally:
            sock.close()
    return best


def _http_probe_one(ip, port):
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{ip}:{port}/"
    context = ssl._create_unverified_context() if scheme == "https" else None
    req = urllib.request.Request(url, headers={"User-Agent": "netmon/5"})
    try:
        with urllib.request.urlopen(req, timeout=5, context=context) as resp:
            body = resp.read(65536).decode("utf-8", "ignore")
            headers = resp.headers
            status = getattr(resp, "status", 200)
            final_url = resp.geturl()
    except Exception as exc:
        status = getattr(exc, "code", None)
        headers = getattr(exc, "headers", None)
        try:
            body = exc.read(65536).decode("utf-8", "ignore")
        except Exception:
            body = ""
        final_url = url
        if status is None:
            return None
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
    return {
        "url": final_url,
        "status": status,
        "server": (headers.get("Server", "") if headers else ""),
        "powered_by": (headers.get("X-Powered-By", "") if headers else ""),
        "title": title,
    }


def http_probe(ip, ports):
    """Sonde les services web ouverts → liste de réponses HTTP(S)."""
    web_ports = [p for p in (80, 8080, 8008, 443, 8443) if p in ports]
    results = []
    for port in web_ports:
        info = _http_probe_one(ip, port)
        if info:
            info["port"] = port
            results.append(info)
    return results


def tls_certificate(ip, port=443):
    """Certificat TLS (sujet, émetteur, dates, SAN) si disponible."""
    try:
        context = ssl._create_unverified_context()
        with socket.create_connection((ip, port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=ip) as tls:
                der = tls.getpeercert(binary_form=True)
                cipher = tls.cipher()
    except Exception:
        return {}
    openssl = shutil.which("openssl")
    result = {"port": port}
    if cipher:
        result["cipher"] = cipher[0]
        result["tls_version"] = cipher[1]
    if der and openssl:
        try:
            proc = subprocess.run(
                [openssl, "x509", "-inform", "DER", "-noout", "-subject",
                 "-issuer", "-dates", "-ext", "subjectAltName"],
                input=der, capture_output=True, timeout=10,
            )
            text = proc.stdout.decode("utf-8", "ignore")
            for line in text.splitlines():
                low = line.lower()
                if low.startswith("subject="):
                    result["subject"] = line.split("=", 1)[1].strip()
                elif low.startswith("issuer="):
                    result["issuer"] = line.split("=", 1)[1].strip()
                elif low.startswith("notbefore="):
                    result["not_before"] = line.split("=", 1)[1].strip()
                elif low.startswith("notafter="):
                    result["not_after"] = line.split("=", 1)[1].strip()
                elif "dns:" in low or "ip address:" in low:
                    result.setdefault("san", []).append(line.strip()[:160])
        except Exception:
            pass
    return result


def public_ip_info(target=None):
    """Géolocalisation / ASN via ip-api.com (gratuit, sans clé)."""
    url = "http://ip-api.com/json/"
    if target:
        url += urllib.parse.quote(str(target))
    url += ("?fields=status,message,country,countryCode,regionName,city,zip,"
            "lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "netmon/5"})
        with urllib.request.urlopen(req, timeout=7) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
        if data.get("status") == "success":
            return data
    except Exception:
        pass
    return {}


def whois_info(ip):
    """Extrait les champs utiles d'un whois public (si l'outil est présent)."""
    try:
        if ipaddress.ip_address(ip).is_private:
            return {}
    except ValueError:
        return {}
    exe = shutil.which("whois")
    if not exe:
        return {}
    try:
        out = subprocess.run([exe, ip], capture_output=True, text=True,
                             timeout=12).stdout
    except Exception:
        return {}
    wanted = ("netname", "orgname", "org-name", "descr", "country", "inetnum",
              "netrange", "origin", "mnt-by")
    info = {}
    for line in out.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        if key in wanted and value.strip():
            info.setdefault(key, []).append(value.strip()[:160])
    return {k: v[:3] for k, v in info.items()}


def analyze_ip(target, deep=True, online=True):
    """Dossier complet d'une IP (ou nom d'hôte) : réseau, ports, web, TLS, whois."""
    raw = str(target or "").strip()
    if not raw:
        raise ValueError("cible vide")
    resolved = []
    try:
        ip = str(ipaddress.ip_address(raw))
    except ValueError:
        try:
            for info in socket.getaddrinfo(raw, None):
                addr = info[4][0]
                if addr not in resolved:
                    resolved.append(addr)
        except Exception:
            raise ValueError(f"IP ou nom d'hôte introuvable : {raw}")
        if not resolved:
            raise ValueError(f"IP ou nom d'hôte introuvable : {raw}")
        # Privilégie IPv4 : les scans nmap et la géolocalisation y sont plus fiables.
        resolved.sort(key=lambda a: 0 if ":" not in a else 1)
        ip = resolved[0]
    obj = ipaddress.ip_address(ip)
    result = {
        "ok": True,
        "input": raw,
        "ip": ip,
        "resolved": resolved,
        "reverse_dns": reverse_dns(ip),
        "scope": _ip_scope(obj),
        "interface": _interface_for_ip(ip),
        "gateway": (ip == gateway_ip()),
        "device": {},
        "ports": [],
        "http": [],
        "tls": {},
        "public": {},
        "whois": {},
        "latency_ms": tcp_latency(ip),
    }
    devices = load_baseline()
    aliases = load_aliases()
    for mac, rec in devices.items():
        if rec.get("ip") == ip:
            result["device"] = {"mac": mac, **rec,
                                "alias": aliases.get(mac, "")}
            break
    if deep:
        # Scan ciblé des ports les plus courants. `-Pn` évite l'échec de découverte
        # d'hôte propre à Android/PRoot ; `--version-light` garde un scan rapide.
        args = [
            "-Pn", "-sV", "--version-light", "-T4",
            "-p", COMMON_PORTS,
            "--host-timeout", "40s" if obj.is_global else "75s",
        ]
        entries, os_guess = port_scan(ip, args, 70 if obj.is_global else 120)
        result["ports"] = [
            {"port": p, "service": s, "version": v} for p, s, v in entries
        ]
        result["os_guess"] = os_guess
        open_ports = {int(p) for p, _s, _v in entries}
        result["http"] = http_probe(ip, open_ports)
        if 443 in open_ports or 8443 in open_ports:
            result["tls"] = tls_certificate(ip, 443 if 443 in open_ports else 8443)
    if obj.is_global:
        if online:
            result["public"] = public_ip_info(ip)
            result["whois"] = whois_info(ip)
    return result


def analyze_network(config=None):
    """Vue complète du réseau local : interfaces, passerelle, DNS, Wi-Fi, voisins."""
    config = config or load_config()
    interfaces = []
    local_by_cidr = {}
    for iface, ip, cidr in interface_addresses():
        local_by_cidr.setdefault(cidr, ip)
    for iface, cidr in interface_networks():
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            interfaces.append({
                "interface": iface,
                "cidr": cidr,
                "ip": local_by_cidr.get(cidr, str(next(net.hosts(), net.network_address))),
                "network": str(net.network_address),
                "netmask": str(net.netmask),
                "broadcast": str(net.broadcast_address),
                "hosts": max(net.num_addresses - 2, 0),
                "mobile": iface.startswith(MOBILE_IFACE_PREFIXES),
            })
        except ValueError:
            continue
    neighbors = []
    try:
        out = subprocess.run(["ip", "neigh", "show"], capture_output=True,
                             text=True, timeout=10).stdout
        for line in out.splitlines():
            m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)(?:\s+lladdr\s+([0-9a-fA-F:]{17}))?", line)
            if m:
                ip, iface, mac = m.groups()
                vendor = oui_lookup(mac, online=False)[0] if mac else ""
                neighbors.append({"ip": ip, "interface": iface,
                                  "mac": (mac or "").upper(), "vendor": vendor})
    except Exception:
        pass
    gw = gateway_ip()
    if not gw:
        # `ip route` indisponible (Android/PRoot) : convention .1 du LAN
        for iface, cidr in interface_networks():
            if iface.startswith(MOBILE_IFACE_PREFIXES):
                continue
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                gw = str(net.network_address + 1)
                break
            except ValueError:
                continue
    gw_info = _get_gateway_mac()
    nmap_version = ""
    nmap = shutil.which("nmap")
    if nmap:
        try:
            nmap_version = subprocess.run(
                [nmap, "--version"], capture_output=True, text=True, timeout=8
            ).stdout.splitlines()[0]
        except Exception:
            pass
    return {
        "ok": True,
        "hostname": socket.gethostname(),
        "interfaces": interfaces,
        "subnets": detect_subnets(),
        "targets": networks_to_scan(config),
        "gateway": {"ip": gw, "mac": gw_info[1] if gw_info else ""},
        "dns_servers": read_dns_servers(),
        "wifi": wifi_status(),
        "neighbors": neighbors,
        "public": public_ip_info(None),
        "known_devices": len(load_baseline()),
        "last_scan": (load_history(1) or [{}])[0].get("ts", ""),
        "nmap": nmap or "",
        "nmap_version": nmap_version,
        "oui_prefixes": len(_load_oui_db()),
    }


def format_ip_analysis(d):
    """Résumé Telegram lisible d'une analyse IP."""
    if not d.get("ok"):
        return f"❌ {html.escape(str(d.get('error')))}"
    scope = d.get("scope") or {}
    lines = [f"🔎 <b>{html.escape(d.get('ip', ''))}</b>"]
    if d.get("input") != d.get("ip"):
        lines.append(f"↳ depuis <code>{html.escape(str(d.get('input')))}</code>")
    if d.get("reverse_dns"):
        lines.append(f"🏷️ {html.escape(d['reverse_dns'])}")
    kind = ("privée" if scope.get("private") else
            "publique" if scope.get("global") else "spéciale")
    lines.append(f"🌐 IP {kind}" + (f" · latence {d['latency_ms']} ms"
                                    if d.get("latency_ms") is not None else ""))
    iface = d.get("interface") or {}
    if iface:
        lines.append(f"📡 {html.escape(str(iface.get('interface')))} · "
                     f"{html.escape(str(iface.get('cidr')))} · "
                     f"{iface.get('hosts', 0)} hôtes")
    if d.get("gateway"):
        lines.append("🚪 C'est la passerelle du réseau")
    dev = d.get("device") or {}
    if dev:
        lines.append(f"💾 Connu : {html.escape(str(dev.get('alias') or dev.get('hostname') or '—'))} "
                     f"({html.escape(str(dev.get('mac') or ''))})")
    ports = d.get("ports") or []
    if ports:
        lines.append(f"🔓 <b>{len(ports)} port(s) ouvert(s)</b>")
        for p in ports[:15]:
            ver = f" {p['version']}" if p.get("version") else ""
            lines.append(f"   • {p['port']}/tcp {html.escape(p['service'])}{html.escape(ver)}")
    for web in (d.get("http") or [])[:3]:
        lines.append(f"🌍 HTTP {web.get('port')} → {web.get('status')} "
                     f"{html.escape(web.get('server') or '')} "
                     f"{html.escape(web.get('title') or '')}".strip())
    tls = d.get("tls") or {}
    if tls.get("subject"):
        lines.append(f"🔐 {html.escape(tls['subject'][:100])}")
        lines.append(f"   émetteur : {html.escape(str(tls.get('issuer', ''))[:100])}")
        lines.append(f"   validité : {html.escape(str(tls.get('not_before', '')))} → "
                     f"{html.escape(str(tls.get('not_after', '')))}")
    pub = d.get("public") or {}
    if pub:
        lines.append(f"📍 {html.escape(str(pub.get('country', '')))} / "
                     f"{html.escape(str(pub.get('city', '')))}")
        lines.append(f"🏢 {html.escape(str(pub.get('isp', '')))} · "
                     f"{html.escape(str(pub.get('as', '')))}")
        flags = [k for k in ("proxy", "hosting", "mobile") if pub.get(k)]
        if flags:
            lines.append("⚠️ " + ", ".join(flags))
    who = d.get("whois") or {}
    if who.get("orgname") or who.get("netname"):
        lines.append("📋 " + html.escape(" · ".join(
            (who.get("netname") or [])[:1] + (who.get("orgname") or [])[:1])))
    return "\n".join(lines)


def format_mac_analysis(d):
    """Résumé Telegram lisible d'une analyse MAC."""
    if not d.get("ok"):
        return f"❌ {html.escape(str(d.get('error')))}"
    lines = [f"🏷️ <b>{html.escape(d['mac'])}</b>"]
    lines.append(f"🏭 Fabricant : {html.escape(d.get('vendor') or 'inconnu')}"
                 + (f" ({html.escape(d['vendor_source'])})" if d.get("vendor_source") else ""))
    lines.append(f"🔢 OUI {html.escape(d['oui'])} · NIC {html.escape(d['nic'])}")
    lines.append(f"📦 Type : {d.get('type')}" +
                 (" · administration locale" if d.get("locally_administered") else "") +
                 (" · <b>MAC aléatoire probable</b>" if d.get("randomized") else ""))
    if d.get("known"):
        lines.append(f"💾 Appareil connu : {html.escape(str(d.get('alias') or d.get('hostname') or ''))}")
        lines.append(f"   IP {html.escape(str(d.get('ip') or '—'))} · "
                     f"{html.escape(str(d.get('type') or '—'))}")
        if d.get("ports"):
            lines.append("🔓 Ports : " + html.escape(", ".join(d["ports"][:15])))
    else:
        lines.append("❔ Absente de la base des appareils connus")
    return "\n".join(lines)


def format_network_analysis(d):
    """Résumé Telegram lisible d'une analyse réseau."""
    lines = [f"🛰️ <b>Réseau de {html.escape(d.get('hostname') or 'cet appareil')}</b>"]
    for it in d.get("interfaces") or []:
        lines.append(f"📡 {html.escape(it['interface'])} · {html.escape(it['cidr'])}"
                     f" · {it['hosts']} hôtes"
                     + (" · mobile" if it.get("mobile") else ""))
    gw = d.get("gateway") or {}
    if gw.get("ip"):
        lines.append(f"🚪 Passerelle : {html.escape(gw['ip'])}"
                     + (f" ({html.escape(gw['mac'])})" if gw.get("mac") else ""))
    if d.get("dns_servers"):
        lines.append("🧭 DNS : " + html.escape(", ".join(d["dns_servers"])))
    wifi = d.get("wifi") or {}
    if wifi.get("ssid"):
        lines.append(f"📶 Wi-Fi : {html.escape(wifi['ssid'])} ({html.escape(str(wifi.get('state', '')))})")
    pub = d.get("public") or {}
    if pub:
        lines.append(f"🌍 IP publique : {html.escape(str(pub.get('query', '')))}")
        lines.append(f"   {html.escape(str(pub.get('isp', '')))} · {html.escape(str(pub.get('as', '')))}")
    lines.append(f"💾 Appareils connus : {d.get('known_devices', 0)}")
    if d.get("nmap_version"):
        lines.append(f"🧰 {html.escape(d['nmap_version'])}")
    return "\n".join(lines)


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

  /* ---------- analyse ---------- */
  .analy-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:14px; }
  .analy-card { border:1px solid var(--line); border-radius:14px; background:#fbfcfe; padding:14px; }
  .analy-card h3 { margin:0 0 10px; font-size:13px; font-weight:800; color:#0b1220; }
  .pcap-status { font-size:12.5px; line-height:1.5; padding:9px 11px; border-radius:10px; background:#f1f5fb; border:1px solid var(--line); }
  .analy-card .toolbar { margin-bottom:10px; }
  .analy-card .toolbar input { flex:1; min-width:140px; }
  .analy-result { font-size:12px; line-height:1.55; color:var(--text); word-break:break-word; }
  .analy-result .kv { display:flex; justify-content:space-between; gap:10px; padding:5px 0; border-bottom:1px dashed #e6ecf4; }
  .analy-result .kv:last-child { border-bottom:0; }
  .analy-result .kv span { color:var(--muted); }
  .analy-result .kv b { color:#0b1220; text-align:right; font-variant-numeric:tabular-nums; }
  .analy-result .section-title { margin:10px 0 4px; font-size:10px; font-weight:800; letter-spacing:.8px; text-transform:uppercase; color:#94a3b8; }
  .analy-result .chip { display:inline-block; margin:2px 3px 2px 0; padding:2px 7px; border-radius:999px; font-size:10.5px; font-weight:700; background:#eef2f7; color:#475569; border:1px solid #e2e8f0; }
  .analy-result .chip.ok { background:#d1fae5; color:#047857; border-color:#a7f3d0; }
  .analy-result .chip.warn { background:#fef3c7; color:#b45309; border-color:#fde68a; }
  .analy-result .error { color:#b91c1c; }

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
  .toolbar label.switch { display:inline-flex; align-items:center; gap:6px; font-size:12px; font-weight:600; color:#475569; cursor:pointer; user-select:none; padding:7px 10px; border:1px solid var(--line); border-radius:10px; background:#f8fafc; }
  .toolbar label.switch input { accent-color:var(--blue); margin:0; }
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
  .port-guide { display:flex; flex-direction:column; gap:5px; }
  .port-guide-row { display:grid; grid-template-columns:64px 120px 1.25fr 96px 1.45fr; gap:10px; align-items:start; padding:8px 11px; border:1px solid #eef2f7; border-radius:9px; background:#f8fafc; font-size:11.5px; line-height:1.45; }
  .port-guide-head { background:transparent; border:0; padding:0 11px 2px; color:#94a3b8; font-size:9px; text-transform:uppercase; letter-spacing:.8px; font-weight:800; }
  .port-group-title { margin:20px 0 6px; font-size:12.5px; font-weight:800; color:#0b1220; }
  .port-group-title:first-of-type { margin-top:8px; }
  .port-num { font-family:ui-monospace, monospace; font-weight:700; color:var(--blue-dark); }
  .port-name { color:#0b1220; font-weight:700; }
  .port-risk { font-size:9px; font-weight:800; padding:2px 7px; border-radius:999px; white-space:nowrap; text-align:center; }
  .port-risk.high { color:#fff; background:var(--red); }
  .port-risk.med { color:#78350f; background:#fde68a; }
  .port-risk.low { color:#065f46; background:#a7f3d0; }
  .port-desc { color:#334155; }
  .port-advice { color:#64748b; }
  .port-legend { display:flex; flex-wrap:wrap; gap:8px; margin:6px 0 10px; }
  .port-legend span { display:inline-flex; align-items:center; gap:6px; font-size:11px; color:#475569; }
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
    .port-guide-row { grid-template-columns:56px 1fr auto; }
    .port-guide-head { display:none; }
    .port-guide-row .port-desc, .port-guide-row .port-advice { grid-column:1/-1; }
    .port-guide-row .port-advice::before { content:"👉 "; }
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
    <button class="tab" data-tab="analysis" type="button">🔬 Analyse</button>
    <button class="tab" data-tab="shield" type="button">🛡️ Bouclier</button>
    <button class="tab" data-tab="ports" type="button">📖 Ports</button>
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
        <h2>📱 Appareils du réseau</h2>
      </div>
      <div class="toolbar">
        <input id="search" type="search" placeholder="Rechercher (IP, nom, MAC, vendor…)">
        <select id="typeFilter">
          <option value="">Tous les types</option>
        </select>
        <label class="switch"><input type="checkbox" id="onlineOnly" checked> En ligne seulement</label>
        <button id="addDeviceBtn" class="btn primary" type="button">+ Ajouter un appareil</button>
      </div>
    </div>
    <div id="devicesWrap"></div>
  </section>

  <section class="panel" data-tab="ports">
    <div class="panel-head">
      <div>
        <p class="eyebrow">GUIDE</p>
        <h2>📖 Ports réseau — à quoi ils servent et les risques</h2>
      </div>
      <span class="badge type">34 ports expliqués</span>
    </div>
    <p class="muted" style="margin-bottom:8px">Un port ouvert est une porte d'entrée sur un appareil. Ce n'est pas forcément une faille : tout dépend du service et de sa protection. Plus il y en a, plus la surface d'attaque est grande.</p>
    <div class="port-legend">
      <span><span class="port-risk low">🟢 Faible</span> usage normal</span>
      <span><span class="port-risk med">🟡 Moyen</span> à surveiller / protéger</span>
      <span><span class="port-risk high">⚠️ Élevé</span> à fermer si inutile</span>
    </div>

    <h3 class="port-group-title">🔓 Accès à distance</h3>
    <div class="port-guide">
      <div class="port-guide-row port-guide-head"><span>Port</span><span>Service</span><span>À quoi ça sert</span><span>Risque</span><span>Conseil</span></div>
      <div class="port-guide-row"><span class="port-num">22</span><span class="port-name">SSH</span><span class="port-desc">Prendre la main sur un PC ou un serveur en ligne de commande.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Mot de passe fort + clé SSH ; ne jamais l'exposer sur Internet.</span></div>
      <div class="port-guide-row"><span class="port-num">23</span><span class="port-name">Telnet</span><span class="port-desc">Comme SSH, mais sans aucun chiffrement.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">À désactiver : les identifiants circulent en clair.</span></div>
      <div class="port-guide-row"><span class="port-num">3389</span><span class="port-name">RDP</span><span class="port-desc">Bureau Windows complet à distance (écran, clavier, souris).</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Cible n°1 des ransomwares ; ne pas exposer hors du LAN.</span></div>
      <div class="port-guide-row"><span class="port-num">5900</span><span class="port-name">VNC</span><span class="port-desc">Contrôle graphique d'un écran à distance.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Souvent sans mot de passe ; à éviter ou protéger par tunnel.</span></div>
      <div class="port-guide-row"><span class="port-num">135</span><span class="port-name">RPC</span><span class="port-desc">Communication interne entre services Windows.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Ne doit pas être visible depuis le réseau.</span></div>
    </div>

    <h3 class="port-group-title">🌐 Web & administration</h3>
    <div class="port-guide">
      <div class="port-guide-row port-guide-head"><span>Port</span><span>Service</span><span>À quoi ça sert</span><span>Risque</span><span>Conseil</span></div>
      <div class="port-guide-row"><span class="port-num">80</span><span class="port-name">HTTP</span><span class="port-desc">Sites web et pages d'administration non chiffrés.</span><span class="port-risk low">🟢 Faible</span><span class="port-advice">Normal pour une box ; éviter d'y saisir un mot de passe.</span></div>
      <div class="port-guide-row"><span class="port-num">443</span><span class="port-name">HTTPS</span><span class="port-desc">Sites web chiffrés (le cadenas du navigateur).</span><span class="port-risk low">🟢 Faible</span><span class="port-advice">Recommandé : trafic chiffré et authentifié.</span></div>
      <div class="port-guide-row"><span class="port-num">8080</span><span class="port-name">HTTP alt.</span><span class="port-desc">Interface d'admin, proxy ou application web secondaire.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Vérifie qu'elle n'est pas accessible sans mot de passe.</span></div>
      <div class="port-guide-row"><span class="port-num">8443</span><span class="port-name">HTTPS alt.</span><span class="port-desc">Interface d'administration chiffrée.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Normal sur une box/routeur ; mot de passe robuste.</span></div>
      <div class="port-guide-row"><span class="port-num">8008</span><span class="port-name">Google Cast</span><span class="port-desc">Diffusion vers Chromecast / TV.</span><span class="port-risk low">🟢 Faible</span><span class="port-advice">Normal pour un appareil de streaming.</span></div>
      <div class="port-guide-row"><span class="port-num">8009</span><span class="port-name">Cast / AJP</span><span class="port-desc">Canal de contrôle Chromecast ou connecteur AJP.</span><span class="port-risk low">🟢 Faible</span><span class="port-advice">Normal pour un Chromecast ; sinon à vérifier.</span></div>
    </div>

    <h3 class="port-group-title">📁 Partage de fichiers</h3>
    <div class="port-guide">
      <div class="port-guide-row port-guide-head"><span>Port</span><span>Service</span><span>À quoi ça sert</span><span>Risque</span><span>Conseil</span></div>
      <div class="port-guide-row"><span class="port-num">21</span><span class="port-name">FTP</span><span class="port-desc">Transfert de fichiers sans chiffrement.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Remplacer par SFTP ou SCP.</span></div>
      <div class="port-guide-row"><span class="port-num">445</span><span class="port-name">SMB</span><span class="port-desc">Partage de fichiers et d'imprimantes Windows.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Cible de WannaCry ; fermer si inutile.</span></div>
      <div class="port-guide-row"><span class="port-num">139</span><span class="port-name">NetBIOS</span><span class="port-desc">Ancien partage Windows, très bavard sur le réseau.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Désactiver si tu n'en as pas besoin.</span></div>
      <div class="port-guide-row"><span class="port-num">548</span><span class="port-name">AFP</span><span class="port-desc">Partage de fichiers Apple (Mac, NAS).</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Normal sur un réseau Apple ; limiter aux appareils connus.</span></div>
    </div>

    <h3 class="port-group-title">🗄️ Bases de données</h3>
    <div class="port-guide">
      <div class="port-guide-row port-guide-head"><span>Port</span><span>Service</span><span>À quoi ça sert</span><span>Risque</span><span>Conseil</span></div>
      <div class="port-guide-row"><span class="port-num">1433</span><span class="port-name">MSSQL</span><span class="port-desc">Base de données Microsoft SQL Server.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Accès local uniquement, jamais depuis le réseau.</span></div>
      <div class="port-guide-row"><span class="port-num">3306</span><span class="port-name">MySQL</span><span class="port-desc">Base de données MySQL / MariaDB.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Ne jamais exposer : données et identifiants en jeu.</span></div>
      <div class="port-guide-row"><span class="port-num">5432</span><span class="port-name">PostgreSQL</span><span class="port-desc">Base de données PostgreSQL.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Accès local uniquement.</span></div>
      <div class="port-guide-row"><span class="port-num">6379</span><span class="port-name">Redis</span><span class="port-desc">Cache et mémoire clé-valeur, souvent sans mot de passe.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Souvent exploité pour miner ou effacer des données.</span></div>
      <div class="port-guide-row"><span class="port-num">27017</span><span class="port-name">MongoDB</span><span class="port-desc">Base de données NoSQL.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Accès local uniquement ; vérifier l'authentification.</span></div>
    </div>

    <h3 class="port-group-title">✉️ Messagerie</h3>
    <div class="port-guide">
      <div class="port-guide-row port-guide-head"><span>Port</span><span>Service</span><span>À quoi ça sert</span><span>Risque</span><span>Conseil</span></div>
      <div class="port-guide-row"><span class="port-num">25</span><span class="port-name">SMTP</span><span class="port-desc">Envoi d'e-mails entre serveurs.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Normal chez un fournisseur ; suspect sur un simple PC.</span></div>
      <div class="port-guide-row"><span class="port-num">110</span><span class="port-name">POP3</span><span class="port-desc">Réception d'e-mails non chiffrée.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Préférer POP3S (995).</span></div>
      <div class="port-guide-row"><span class="port-num">143</span><span class="port-name">IMAP</span><span class="port-desc">Réception d'e-mails non chiffrée.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Préférer IMAPS (993).</span></div>
      <div class="port-guide-row"><span class="port-num">993</span><span class="port-name">IMAPS</span><span class="port-desc">Réception d'e-mails chiffrée.</span><span class="port-risk low">🟢 Faible</span><span class="port-advice">Recommandé.</span></div>
      <div class="port-guide-row"><span class="port-num">995</span><span class="port-name">POP3S</span><span class="port-desc">Réception d'e-mails chiffrée.</span><span class="port-risk low">🟢 Faible</span><span class="port-advice">Recommandé.</span></div>
    </div>

    <h3 class="port-group-title">🔎 Découverte, médias & objets connectés</h3>
    <div class="port-guide">
      <div class="port-guide-row port-guide-head"><span>Port</span><span>Service</span><span>À quoi ça sert</span><span>Risque</span><span>Conseil</span></div>
      <div class="port-guide-row"><span class="port-num">53</span><span class="port-name">DNS</span><span class="port-desc">Traduit les noms de sites en adresses IP.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Normal ; un DNS inconnu peut détourner ta navigation.</span></div>
      <div class="port-guide-row"><span class="port-num">1900</span><span class="port-name">SSDP / UPnP</span><span class="port-desc">Découverte automatique des appareils (TV, box, consoles).</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">UPnP peut ouvrir des ports tout seul ; à désactiver sur la box si inutile.</span></div>
      <div class="port-guide-row"><span class="port-num">5353</span><span class="port-name">mDNS / Bonjour</span><span class="port-desc">Découverte des appareils Apple, Chromecast, imprimantes.</span><span class="port-risk low">🟢 Faible</span><span class="port-advice">Normal sur le réseau local.</span></div>
      <div class="port-guide-row"><span class="port-num">631</span><span class="port-name">IPP</span><span class="port-desc">Impression via le réseau.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Normal sur une imprimante ; la protéger par mot de passe.</span></div>
      <div class="port-guide-row"><span class="port-num">9100</span><span class="port-name">JetDirect</span><span class="port-desc">Impression brute envoyée directement à l'imprimante.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Imprimante exposée = impressions non contrôlées.</span></div>
      <div class="port-guide-row"><span class="port-num">554</span><span class="port-name">RTSP</span><span class="port-desc">Flux vidéo d'une caméra de surveillance.</span><span class="port-risk high">⚠️ Élevé</span><span class="port-advice">Caméra visible = flux accessible ; mot de passe fort obligatoire.</span></div>
      <div class="port-guide-row"><span class="port-num">1883</span><span class="port-name">MQTT</span><span class="port-desc">Messagerie des objets connectés (domotique).</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Souvent sans authentification ; isoler les objets connectés.</span></div>
      <div class="port-guide-row"><span class="port-num">32400</span><span class="port-name">Plex</span><span class="port-desc">Serveur multimédia Plex.</span><span class="port-risk med">🟡 Moyen</span><span class="port-advice">Vérifier les accès à distance et les partages.</span></div>
      <div class="port-guide-row"><span class="port-num">62078</span><span class="port-name">iPhone / iPad</span><span class="port-desc">Synchronisation et services Apple.</span><span class="port-risk low">🟢 Faible</span><span class="port-advice">Normal pour un appareil Apple sur le LAN.</span></div>
    </div>

    <p class="muted" style="margin-top:14px">💡 Règle simple : un port ouvert sur le <b>Wi-Fi local</b> est moins grave que le même port <b>accessible depuis Internet</b>. En cas de doute, ferme le service ou change son mot de passe.</p>
  </section>

  <section class="panel" data-tab="shield">
    <div class="panel-head">
      <div>
        <p class="eyebrow">BOUCLIER 24/7</p>
        <h2>🛡️ Signaux faibles &amp; menaces</h2>
      </div>
      <div class="toolbar"><span id="shieldStats" class="badge type">—</span></div>
    </div>
    <p class="muted">Détection continue : scans furtifs, balises C2, tunneling DNS,
      ARP/DHCP pirates, usurpation de MAC, dérive d'empreinte, reconnaissance mDNS/SSDP.</p>
    <div id="threatsWrap"><p class="muted">Chargement…</p></div>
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

  <section class="panel" data-tab="analysis">
    <div class="panel-head">
      <div>
        <p class="eyebrow">INVESTIGATION</p>
        <h2>🔬 Analyse IP / MAC / réseau</h2>
      </div>
      <span class="badge type">nmap · whois · TLS</span>
    </div>
    <div class="analy-grid">
      <div class="analy-card">
        <h3>🌐 Analyser une IP ou un domaine</h3>
        <div class="toolbar">
          <input id="analyIp" placeholder="192.168.1.1 ou example.com" autocomplete="off">
          <button class="btn primary" id="analyIpBtn" type="button">Analyser</button>
        </div>
        <div class="analy-result" id="analyIpResult"><span class="muted">Ports, services, web, TLS, whois…</span></div>
      </div>
      <div class="analy-card">
        <h3>🏷️ Analyser une adresse MAC</h3>
        <div class="toolbar">
          <input id="analyMac" placeholder="AA:BB:CC:DD:EE:FF" autocomplete="off">
          <button class="btn primary" id="analyMacBtn" type="button">Analyser</button>
        </div>
        <div class="analy-result" id="analyMacResult"><span class="muted">Fabricant (OUI), type, MAC aléatoire…</span></div>
      </div>
      <div class="analy-card">
        <h3>🛰️ Vue du réseau local</h3>
        <div class="toolbar">
          <button class="btn primary" id="analyNetBtn" type="button">Analyser le réseau</button>
        </div>
        <div class="analy-result" id="analyNetResult"><span class="muted">Interfaces, passerelle, DNS, Wi-Fi, IP publique…</span></div>
      </div>
    </div>
  </section>

  <section class="panel" data-tab="analysis">
    <div class="panel-head">
      <div>
        <p class="eyebrow">TRAÇABILITÉ</p>
        <h2>🧭 Origine des scans &amp; scans détectés</h2>
      </div>
      <button class="btn" id="hpRefresh" type="button">↻ Rafraîchir</button>
    </div>
    <div class="analy-grid">
      <div class="analy-card">
        <h3>🧭 Mes scans — qui, quand, d'où</h3>
        <div id="scanOrigin" class="analy-result"><span class="muted">Chargement…</span></div>
      </div>
      <div class="analy-card">
        <h3>🕵️ Scans détectés sur le réseau (ports-leurres)</h3>
        <div id="honeypotList" class="analy-result"><span class="muted">Chargement…</span></div>
      </div>
    </div>
    <div class="analy-grid" style="margin-top:14px">
      <div class="analy-card">
        <h3>📡 Scans détectés dans le trafic (PCAPdroid)</h3>
        <div class="analy-actions" style="margin-bottom:8px">
          <button class="btn" id="pcapStart" type="button">▶ Démarrer PCAPdroid</button>
          <button class="btn" id="pcapStop" type="button">■ Arrêter</button>
        </div>
        <div id="pcapStatus" class="pcap-status" style="margin-bottom:10px"><span class="muted">Vérification…</span></div>
        <div id="passiveList" class="analy-result"><span class="muted">Chargement…</span></div>
      </div>
      <div class="analy-card">
        <h3>ℹ️ Comment activer l'analyse passive</h3>
        <p class="muted" style="line-height:1.6">
          Installe <b>PCAPdroid</b> (F-Droid / Play Store), puis clique sur
          « Démarrer ». netmon configure PCAPdroid en <b>export UDP</b> vers ce
          téléphone (port 5123) et analyse les paquets en temps réel pour repérer
          les <b>balayages de ports</b> — même ceux qui ne touchent pas les leurres.
        </p>
        <p class="muted" style="line-height:1.6">
          Prérequis : PCAPdroid installé, capture autorisée (VPN local). Sans PCAPdroid,
          seule la détection par ports-leurres fonctionne.
        </p>
      </div>
    </div>
    <p class="muted" style="margin-top:10px">💡 Les ports-leurres (<code>2323</code>, <code>4444</code>, <code>9999</code>, <code>12345</code>) ne servent à rien : si un appareil les contacte, c'est qu'il scanne le réseau. Son IP est enregistrée et une alerte Telegram est envoyée.</p>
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
  const last = (state.history || [])[0];
  const onlineIps = new Set(last?.online_ips || []);
  const onlineOnly = $("onlineOnly")?.checked;
  let entries = Object.entries(state.devices || {}).filter(([mac, d]) => {
    if (onlineOnly && last && !onlineIps.has(d.ip)) return false;
    return matches(d, q, type);
  });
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

  if (!entries.length) {
    wrap.innerHTML = `<div class="empty">${onlineOnly && last ? "Aucun appareil en ligne au dernier scan." : "Aucun appareil correspondant."}</div>`;
    return;
  }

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

const TRIGGER_LABEL = {
  daemon: "Automatique (daemon)",
  auto: "Automatique",
  dashboard: "Bouton Dashboard",
  telegram: "Commande Telegram",
  cli: "Ligne de commande",
};

function renderScanOrigin() {
  const el = $("scanOrigin");
  if (!el) return;
  const hist = (state.history || []).slice(0, 12);
  if (!hist.length) {
    el.innerHTML = `<div class="muted">Aucun scan enregistré.</div>`;
    return;
  }
  el.innerHTML = hist.map(h => {
    const label = TRIGGER_LABEL[h.trigger] || h.trigger || "—";
    const where = [h.interface, h.source_ip].filter(Boolean).join(" · ") || "—";
    return `<div class="kv">
      <span>${esc(h.ts)}</span>
      <b>${esc(label)}<br><small class="muted">${esc(where)} → ${esc(h.target || "—")} · ${h.online ?? 0} en ligne</small></b>
    </div>`;
  }).join("");
}

async function loadHoneypot() {
  const el = $("honeypotList");
  if (!el) return;
  try {
    const res = await fetch("/api/honeypot", { cache: "no-store" });
    const data = await res.json();
    const events = data.events || [];
    if (!events.length) {
      el.innerHTML = `<div class="muted">Aucun scan adverse détecté pour le moment. 🛡️</div>`;
      return;
    }
    el.innerHTML = events.map(e => `<div class="kv">
      <span>${esc(e.ts)}</span>
      <b><code>${esc(e.ip)}</code> · port ${esc(e.port)}</b>
    </div>`).join("");
  } catch (e) {
    el.innerHTML = `<div class="muted">Détection indisponible.</div>`;
  }
}

async function loadPassive() {
  const el = $("passiveList");
  const st = $("pcapStatus");
  if (!el) return;
  try {
    const res = await fetch("/api/passive", { cache: "no-store" });
    const data = await res.json();
    const events = data.events || [];
    const c = data.collector || {};
    if (st) {
      const dot = (color) => `<span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:${color};margin-right:6px"></span>`;
      const installedNote = c.installed === true
        ? ` <span class="muted">(PCAPdroid détecté ✅)</span>`
        : c.installed === false
          ? ` <span style="color:#b91c1c">⚠️ PCAPdroid ne semble pas installé.</span>`
          : "";
      let html;
      if (c.state === "flowing") {
        html = dot("#22c55e") + `<b>Actif — le flux arrive.</b> ${c.packets} paquets reçus, dernier il y a ${c.age_sec}s` +
          ` <small class="muted">(en-têtes : ${c.headers}, linktype ${c.linktype})</small>`;
      } else if (c.state === "waiting") {
        html = dot("#f59e0b") + `<b>Collecteur en écoute — aucun paquet reçu pour l'instant.</b><br>` +
          `Clique « Démarrer », puis <b>accepte le popup VPN de PCAPdroid</b>. ` +
          `Si ce bandeau reste orange plus de 15 s, la capture ne s'exporte pas.${installedNote}`;
      } else if (c.state === "stale") {
        html = dot("#f59e0b") + `<b>Plus de flux depuis ${c.age_sec}s.</b> PCAPdroid a peut-être été arrêté (batterie, popup refusé).`;
      } else if (c.state === "off") {
        html = dot("#ef4444") + `<b>Collecteur arrêté.</b> ${c.error ? esc(c.error) : "Lance netmon avec --web/--bot."}`;
      } else {
        html = dot("#94a3b8") + `État inconnu.`;
      }
      st.innerHTML = html;
    }
    if (!events.length) {
      el.innerHTML = `<div class="muted">Aucun scan passif détecté pour le moment. 🛡️</div>`;
      return;
    }
    el.innerHTML = events.map(e => `<div class="kv">
      <span>${esc(e.ts)}</span>
      <b><code>${esc(e.ip)}</code> → <code>${esc(e.dst || "—")}</code><br>
      <small class="muted">${esc((e.ports || []).slice(0, 10).join(", "))}${(e.ports || []).length > 10 ? "…" : ""} · ${esc(e.count ?? 0)} ports</small></b>
    </div>`).join("");
  } catch (e) {
    if (st) st.innerHTML = `<span class="muted">Statut indisponible (daemon injoignable).</span>`;
    el.innerHTML = `<div class="muted">Détection passive indisponible.</div>`;
  }
}

async function pcapControl(action) {
  try {
    const res = await fetch(`/api/pcapdroid/${action}`, { method: "POST" });
    const data = await res.json();
    if (!data.ok) alert("PCAPdroid : " + (data.error || "échec"));
  } catch (e) {
    alert("PCAPdroid injoignable : " + e.message);
  }
  // Rafraîchit le statut après l'action (le flux met quelques secondes à venir).
  setTimeout(loadPassive, 1500);
  setTimeout(loadPassive, 5000);
}

$("hpRefresh")?.addEventListener("click", () => { renderScanOrigin(); loadHoneypot(); loadPassive(); });
$("pcapStart")?.addEventListener("click", () => pcapControl("start"));
$("pcapStop")?.addEventListener("click", () => pcapControl("stop"));

async function loadThreats() {
  const wrap = $("threatsWrap");
  if (!wrap) return;
  try {
    const res = await fetch("/api/threats", { cache: "no-store" });
    const data = await res.json();
    const st = data.shield || {};
    const badge = $("shieldStats");
    if (badge) badge.textContent = (st.packets || 0) + " paquets · " + (st.events || 0) + " alertes";
    const list = data.threats || [];
    if (!list.length) {
      wrap.innerHTML = '<p class="muted">Aucune menace détectée. 🎉</p>';
      return;
    }
    wrap.innerHTML = list.map(t => {
      const lvl = (t.level || "INFO").toUpperCase();
      const color = lvl === "CRIT" ? "#f87171" : (lvl === "WARN" ? "#fbbf24" : "#38bdf8");
      const msg = String(t.msg || "").replace(/[<>&]/g, c => ({"<":"&lt;",">":"&gt;","&":"&amp;"}[c]));
      return '<div style="display:flex;gap:12px;align-items:baseline;padding:9px 0;border-bottom:1px solid #22303f">'
        + '<span style="color:' + color + ';font-weight:700;min-width:52px">' + lvl + '</span>'
        + '<span style="flex:1">' + msg + '</span>'
        + '<span class="muted" style="white-space:nowrap">' + (t.ts || "") + '</span></div>';
    }).join("");
  } catch (e) { console.error(e); }
}

function renderAll() {
  renderStats();
  renderDevices();
  renderSOC();
  renderHistory();
  renderChart();
  renderScanOrigin();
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

function anaKv(label, value) {
  return `<div class="kv"><span>${esc(label)}</span><b>${value}</b></div>`;
}
function anaTitle(text) {
  return `<div class="section-title">${esc(text)}</div>`;
}
function anaChips(items, cls) {
  return (items || []).map(x => `<span class="chip ${cls || ""}">${esc(String(x))}</span>`).join("");
}
function anaError(d) {
  return `<div class="error">❌ ${esc(String((d && d.error) || "Analyse impossible"))}</div>`;
}

function ipView(d) {
  if (!d || d.ok === false) return anaError(d);
  let h = anaKv("IP", esc(d.ip));
  if (d.reverse_dns) h += anaKv("Nom inverse", esc(d.reverse_dns));
  const sc = d.scope || {};
  h += anaKv("Portée", sc.private ? "privée (LAN)" : sc.global ? "publique" : "spéciale");
  if (d.latency_ms != null) h += anaKv("Latence", d.latency_ms + " ms");
  if (d.gateway) h += anaKv("Rôle", "passerelle du réseau 🚪");
  const it = d.interface || {};
  if (it.interface) h += anaKv("Interface", esc(it.interface) + " · " + esc(it.cidr) + " · " + it.hosts + " hôtes");
  const dev = d.device || {};
  if (dev.mac) h += anaKv("Appareil connu", esc(dev.alias || dev.hostname || "—") + " · " + esc(dev.mac));
  const ports = d.ports || [];
  if (ports.length) {
    h += anaTitle("Ports ouverts (" + ports.length + ")");
    h += ports.map(p => `<div class="kv"><span>${esc(p.port)}/tcp</span><b>${esc(p.service || "?")}${p.version ? " · " + esc(p.version) : ""}</b></div>`).join("");
  } else {
    h += `<div class="muted" style="margin-top:6px">Aucun port ouvert détecté.</div>`;
  }
  (d.http || []).forEach(w => {
    h += anaTitle("Web " + w.port);
    h += anaKv("Statut", esc(String(w.status)));
    if (w.server) h += anaKv("Serveur", esc(w.server));
    if (w.title) h += anaKv("Titre", esc(w.title));
  });
  const t = d.tls || {};
  if (t.subject) {
    h += anaTitle("Certificat TLS " + (t.port || 443));
    h += anaKv("Sujet", esc(t.subject));
    h += anaKv("Émetteur", esc(t.issuer || "—"));
    h += anaKv("Validité", esc((t.not_before || "?") + " → " + (t.not_after || "?")));
    if (t.tls_version) h += anaKv("Protocole", esc(t.tls_version));
  }
  const p = d.public || {};
  if (p.query) {
    h += anaTitle("Géolocalisation / opérateur");
    h += anaKv("Pays / ville", esc((p.country || "") + (p.city ? " · " + p.city : "")));
    h += anaKv("FAI", esc(p.isp || "—"));
    if (p.as) h += anaKv("AS", esc(p.as));
    const flags = ["proxy", "hosting", "mobile"].filter(k => p[k]);
    if (flags.length) h += `<div style="margin-top:4px">${anaChips(flags, "warn")}</div>`;
  }
  const w = d.whois || {};
  if ((w.netname || w.orgname || []).length) {
    h += anaTitle("Whois");
    h += anaKv("Réseau", esc((w.netname || [])[0] || "—"));
    h += anaKv("Organisation", esc((w.orgname || [])[0] || "—"));
  }
  return h;
}

function macView(d) {
  if (!d || d.ok === false) return anaError(d);
  let h = anaKv("MAC", esc(d.mac));
  h += anaKv("Fabricant", esc(d.vendor || "inconnu") + (d.vendor_source ? `<br><small class="muted">${esc(d.vendor_source)}</small>` : ""));
  h += anaKv("OUI / NIC", esc(d.oui) + " · " + esc(d.nic));
  h += anaKv("Type", esc(d.type) + (d.locally_administered ? " · admin locale" : ""));
  if (d.randomized) h += `<div style="margin-top:6px">${anaChips(["MAC aléatoire probable"], "warn")}</div>`;
  if (d.known) {
    h += anaTitle("Appareil connu");
    h += anaKv("Nom", esc(d.alias || d.hostname || "—"));
    h += anaKv("IP", esc(d.ip || "—"));
    if (d.type) h += anaKv("Classification", esc(d.type));
    if (d.ports && d.ports.length) h += anaKv("Ports", anaChips(d.ports.slice(0, 15)));
  } else {
    h += `<div class="muted" style="margin-top:8px">❔ Absente de la base des appareils connus.</div>`;
  }
  return h;
}

function netView(d) {
  if (!d || d.ok === false) return anaError(d);
  let h = "";
  (d.interfaces || []).forEach(it => {
    h += anaTitle("Interface " + it.interface + (it.mobile ? " (mobile)" : ""));
    h += anaKv("IP locale", esc(it.ip));
    h += anaKv("Sous-réseau", esc(it.cidr));
    h += anaKv("Masque", esc(it.netmask));
    h += anaKv("Hôtes", String(it.hosts));
  });
  const gw = d.gateway || {};
  if (gw.ip) h += anaKv("Passerelle", esc(gw.ip) + (gw.mac ? " · " + esc(gw.mac) : ""));
  if (d.dns_servers && d.dns_servers.length) h += anaKv("DNS", esc(d.dns_servers.join(", ")));
  const w = d.wifi || {};
  if (w.ssid) h += anaKv("Wi-Fi", esc(w.ssid) + " · " + esc(w.state || ""));
  const p = d.public || {};
  if (p.query) {
    h += anaTitle("Accès Internet");
    h += anaKv("IP publique", esc(p.query));
    h += anaKv("FAI", esc(p.isp || "—"));
    if (p.as) h += anaKv("AS", esc(p.as));
  }
  h += anaKv("Appareils connus", String(d.known_devices || 0));
  if (d.nmap_version) h += anaKv("nmap", esc(d.nmap_version));
  h += anaKv("Préfixes OUI", String(d.oui_prefixes || 0));
  return h;
}

async function runAnalysis(kind, url, outId) {
  const out = $(outId);
  if (!out) return;
  out.innerHTML = `<span class="muted">⏳ Analyse en cours…</span>`;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 120000);
    let res;
    try {
      res = await fetch(url, { cache: "no-store", signal: ctrl.signal });
    } finally {
      clearTimeout(timer);
    }
    const raw = await res.text();
    let data;
    try { data = JSON.parse(raw); }
    catch { throw new Error("réponse invalide (HTTP " + res.status + ")"); }
    if (!res.ok || data.ok === false) {
      out.innerHTML = anaError({ error: data.error || ("HTTP " + res.status) });
      return;
    }
    out.innerHTML = kind === "ip" ? ipView(data) : kind === "mac" ? macView(data) : netView(data);
  } catch (e) {
    const msg = e && e.name === "AbortError"
      ? "délai dépassé — le réseau ne répond pas"
      : String(e);
    out.innerHTML = `<div class="error">❌ ${esc(msg)}<br><small class="muted">Vérifie que le daemon est actif, puis réessaie.</small></div>`;
  }
}

$("analyIpBtn")?.addEventListener("click", () => {
  const v = ($("analyIp")?.value || "").trim();
  if (!v) return;
  runAnalysis("ip", "/api/analyze/ip?target=" + encodeURIComponent(v), "analyIpResult");
});
$("analyIp")?.addEventListener("keydown", (e) => { if (e.key === "Enter") $("analyIpBtn")?.click(); });
$("analyMacBtn")?.addEventListener("click", () => {
  const v = ($("analyMac")?.value || "").trim();
  if (!v) return;
  runAnalysis("mac", "/api/analyze/mac?mac=" + encodeURIComponent(v), "analyMacResult");
});
$("analyMac")?.addEventListener("keydown", (e) => { if (e.key === "Enter") $("analyMacBtn")?.click(); });
$("analyNetBtn")?.addEventListener("click", () => runAnalysis("net", "/api/analyze/network", "analyNetResult"));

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
    loadHoneypot();
    loadPassive();
    loadThreats();
  } catch (e) {
    console.error(e);
  }
}

$("search")?.addEventListener("input", renderDevices);
$("typeFilter")?.addEventListener("change", renderDevices);
$("onlineOnly")?.addEventListener("change", renderDevices);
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
                "background_color": "#ffffff",
                "theme_color": "#2563eb",
                "icons": [{"src": icon, "sizes": "any", "type": "image/svg+xml"}],
            }
            body = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path in ("/api/analyze/ip", "/api/analyze/mac", "/api/analyze/network"):
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            try:
                if path == "/api/analyze/network":
                    data = analyze_network(load_config())
                elif path == "/api/analyze/mac":
                    mac = (qs.get("mac") or qs.get("target") or [""])[0]
                    data = analyze_mac(mac, online=True)
                else:
                    target = (qs.get("target") or qs.get("ip") or [""])[0]
                    deep = (qs.get("deep") or ["1"])[0].lower() not in ("0", "false", "no")
                    data = analyze_ip(target, deep=deep, online=True)
                status = 200
            except Exception as exc:
                data = {"ok": False, "error": str(exc)}
                status = 400
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/honeypot":
            body = json.dumps(
                {"ok": True, "events": load_honeypot(100)},
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/passive":
            body = json.dumps(
                {"ok": True, "events": load_passive(100),
                 "collector": pcap_collector_status()},
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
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
                "threats": len(load_threats(200)),
                "shield": (get_shield().stats.get("events", 0)
                           if get_shield() else 0),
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
        elif path.startswith("/api/threats"):
            try:
                shield = get_shield(load_config())
                payload = {**shield.stats, "enabled": shield.cfg.get("enabled", True)}
            except Exception:
                payload = {"enabled": False}
            body = json.dumps(
                {"ok": True, "threats": load_threats(200), "shield": payload},
                ensure_ascii=False,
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
                    run_scan(config, baseline, trigger="dashboard")
                except Exception as exc:
                    print(f"[!] scan error: {exc}", file=sys.stderr)
            threading.Thread(target=worker, daemon=True).start()
            self.send_response(202)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "message": "Scan lancé en arrière-plan."}).encode("utf-8"))
            return
        if path in ("/api/pcapdroid/start", "/api/pcapdroid/stop"):
            action = "start" if path.endswith("start") else "stop"
            try:
                config = load_config()
                out = pcapdroid_control(action, config)
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps(
                    {"ok": True, "action": action, "detail": out},
                    ensure_ascii=False,
                ).encode("utf-8"))
            except Exception as exc:
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(json.dumps(
                    {"ok": False, "error": str(exc)}, ensure_ascii=False
                ).encode("utf-8"))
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


def cli_threats():
    """Affiche les dernières menaces détectées par le bouclier."""
    threats = load_threats(20)
    if not threats:
        print("✅ Bouclier : aucune menace enregistrée — réseau calme.")
        return
    for t in threats:
        icon = ("🔴" if t.get("level") == "CRIT"
                else "🟠" if t.get("level") == "WARN" else "🔵")
        print(f"{icon} [{t.get('level')}] {t.get('ts', '')} — {t.get('msg')}")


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
    parser.add_argument("--threats", action="store_true",
                        help="dernières menaces du bouclier (console)")
    parser.add_argument("--export", choices=["csv", "json"],
                        help="exporte la base des appareils")
    parser.add_argument("--test-telegram", action="store_true",
                        help="envoie un message de test Telegram")
    args = parser.parse_args()

    if not any([args.scan, args.baseline, args.daemon, args.bot, args.web,
                args.status, args.events, args.threats, args.export,
                args.test_telegram]):
        parser.print_help()
        return

    if args.status:
        cli_status()
        return
    if args.events:
        cli_events()
        return
    if args.threats:
        cli_threats()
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
            current = run_scan(config, baseline, trigger="cli")
        except RuntimeError as exc:
            sys.exit(f"[!] {exc}")
        print(f"[*] Scan terminé : {len(current)} appareil(s) en ligne.")
        for mac, info in current.items():
            print(f"    - {mac} @ {info['ip']} ({info['vendor'] or '?'})")
        if not args.daemon and not args.web:
            return

    daemon = args.daemon
    web = args.web

    if daemon or args.bot or web:
        try:
            start_honeypot(config)
        except Exception as exc:
            print(f"[!] Honeypot : {exc}")
        try:
            start_passive_capture(config)
        except Exception as exc:
            print(f"[!] PCAPdroid : {exc}")

    if web:
        start_web_server(config, foreground=not (daemon or args.bot))

    if args.bot:
        run_bot(config)      # s'arrête jamais : Ctrl+C
        return

    if daemon:
        run_daemon(config)   # s'arrête jamais : Ctrl+C


if __name__ == "__main__":
    main()
