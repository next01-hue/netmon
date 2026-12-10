# netmon 🛡️📡

**Monitoring réseau personnel avec alertes Telegram et dashboard web — conçu pour Termux (Android).**

netmon scanne ton réseau local, mémorise les appareils connus (baseline) et te prévient
dès qu'un **nouvel appareil** apparaît ou qu'une **anomalie** réseau est détectée.
Il fonctionne aussi bien en Wi-Fi qu'en LTE, et expose un dashboard web animé.

- ✅ Python pur (stdlib) — **aucun `pip install` nécessaire**
- ✅ Alertes Telegram + notifications Android
- ✅ Baseline persistante dans `devices.json` (écriture atomique anti-corruption)
- ✅ Mode daemon : scan automatique toutes les X secondes
- ✅ (v4) Dossier enrichi par appareil + graphique de présence + export CSV/JSON
- ✅ (v5) **Bouclier SOC** : IP/MAC changées, port fermé, DNS détourné, passerelle changée, digest quotidien
- ✅ (v5.2) Dashboard à onglets : **Vue d'ensemble / Appareils / Activité**, mémorisation de l'onglet
- ✅ (v5.3) Logo radar SVG, favicon, PWA, token d'accès optionnel, suppression d'appareil, API `/api/version` et `/api/events`
- ✅ (v5.4) **Bouclier heuristique 24/7** : scan de ports, flags TCP exotiques, beaconing/C2, tunneling DNS, ARP-spoof, rogue DHCP, MAC aléatoires… (`shield.py`)
- ✅ (v5.4) **Image de synthèse** du scan dans les notifications Telegram (PNG pur stdlib, sans Pillow)
- ✅ (v5.4) Superviseur `run.sh` avec **health-watchdog** (relance si le daemon se fige)

---

## ⚠️ Éthique & légal

Ce projet est prévu pour surveiller **ton propre réseau** (chez toi).
Scanner un réseau sans autorisation explicite est illégal dans la plupart des pays.
Utilise-le comme outil de défense (blue team), pas d'intrusion.

---

## 📲 Installation sous Termux

```bash
pkg update -y
pkg install -y git nmap python
git clone <ton-repo> netmon && cd netmon
bash install.sh
```

## 🔑 Configuration Telegram (5 minutes)

1. Sur Telegram, cherche **@BotFather** → `/newbot` → choisis un nom → tu reçois un
   **token** (`123456:ABC-DEF...`).
2. Envoie un message quelconque à ton nouveau bot (il ne peut pas t'écrire en premier).
3. Ouvre `https://api.telegram.org/bot<TOKEN>/getUpdates` dans ton navigateur
   → dans le JSON, récupère `"chat":{"id": 123456789}` (ton **chat_id**).
4. Édite `config.json` :

```json
{
  "network": "192.168.1.0/24",
  "interval_sec": 300,
  "notify_vanished": false,
  "telegram": {
    "bot_token": "123456:ABC-DEF...",
    "chat_id": "123456789"
  }
}
```

> 💡 Ton réseau : tape `ip route` dans Termux, la ligne `default via ...` indique
> ta passerelle ; le masque est souvent `/24` (192.168.1.0/24 ou 192.168.0.0/24).
> Laisse `networks` vide pour une **détection automatique** (Wi-Fi, LTE, Ethernet).

### Options utiles (`config.json`)

- `interval_sec` : délai entre deux scans (300 = 5 min).
- `networks` : liste explicite de réseaux à scanner (vide = auto).
- `enrich` : hostname (reverse DNS), OS via TTL, bannière HTTP.
- `ids` : détections IDS (ports suspects, `rescan_every`, `gateway_watch`, `dns_watch`).
- `honeypot` : ports-leurres anti-scan. `enabled` (défaut `true`), `ports`
  (`[2323, 4444, 9999, 12345]`), `alert` (alerte Telegram, défaut `true`).
- `pcapdroid` : analyse passive via PCAPdroid (sans root). `enabled`, `port`
  (UDP local, défaut `5123`), `api_key`, `alert`.
- `port_scan.args` : options nmap. `--top-ports 100` = les 100 ports les plus courants,
  avec détection de service/version (`-sV`). Pour un scan complet : `["-sV", "-p", "1-65535"]`.
- `web.token` : si renseigné, le dashboard et l'API exigent `?token=...`
  (ou l'en-tête `X-Auth-Token`).
- `shield` : bouclier heuristique 24/7 (voir la section dédiée). `enabled`,
  `alert` (Telegram), seuils (`scan_ports`, `beacon_min_hits`, `dns_label_max`,
  `arp_gratuitous_max`, `cooldown`…). Tout est optionnel : les valeurs par défaut
  sont sûres.
- `soc.image` : génère une **image PNG de synthèse** jointe au digest quotidien
  (et aux rapports Telegram) — aucun paquet externe requis.

Un modèle complet est fourni dans `config.example.json`.

## 🚀 Utilisation (CLI)

```bash
python3 netmon.py --version         # version
python3 netmon.py --status          # résumé console (appareils, dernier scan, alertes)
python3 netmon.py --events          # dernières alertes IDS
python3 netmon.py --threats         # dernières menaces du bouclier heuristique
python3 netmon.py --export csv      # exporte la base en CSV (json possible)
python3 netmon.py --test-telegram   # vérifier la connexion Telegram
python3 netmon.py --baseline        # enregistrer tes appareils actuels comme norme
python3 netmon.py --scan            # scan unique + diff par rapport à la baseline
python3 netmon.py --daemon          # surveillance continue
python3 netmon.py --bot             # daemon + télécommande Telegram
python3 netmon.py --bot --web       # daemon + Telegram + dashboard web
```

Sans aucun argument, l'aide s'affiche.

### Lancer le daemon en arrière-plan (Termux)

**Option recommandée — superviseur avec redémarrage automatique :**

```bash
cd ~/netmon
setsid nohup ./run.sh >/dev/null 2>&1 & disown
```

`run.sh` relance netmon automatiquement s'il s'arrête, active `termux-wake-lock`
(empêche Android de geler le processus) et fait tourner `netmon.log` (max ~2 Mo).
Il embarque aussi un **health-watchdog** : toutes les 60 s il interroge
`/api/health` ; après 3 échecs consécutifs (thread gelé par Android, deadlock…)
il tue le processus et le relance. Réglages : `NETMON_HEALTH_EVERY` (secondes)
et `NETMON_WEB_PORT`.

Sans superviseur :

```bash
cd ~/netmon
nohup python3 -u netmon.py --bot --web >> netmon.log 2>&1 & disown
```

> 💡 `-u` force l'écriture immédiate des logs : en cas de crash, tu vois la vraie
> dernière ligne au lieu d'un fichier vide.

Dashboard : **http://127.0.0.1:8080** (ou `http://<IP-du-téléphone>:8080` sur le même Wi-Fi).

En cas de souci :

```bash
tail -50 ~/netmon/netmon.log   # que s'est-il passé ?
pgrep -af netmon.py            # le daemon tourne-t-il ?
curl -s http://127.0.0.1:8080/api/health
```

## 🤖 Contrôle à distance par Telegram (`--bot`)

| Commande | Effet |
|---|---|
| `/help` | liste des commandes |
| `/status` | heure du dernier scan + nombre d'appareils en ligne |
| `/diag` | diagnostic réseau : Wi-Fi, IP locale, cibles réellement scannées |
| `/ip <ip\|domaine>` | analyse complète d'une IP (ports, services, web, TLS, whois) 🔬 |
| `/mac <mac>` | analyse d'une adresse MAC (fabricant OUI, type, MAC aléatoire) 🔬 |
| `/net` | analyse du réseau local (interfaces, passerelle, DNS, Wi-Fi, IP publique) 🔬 |
| `/detections` | scans adverses détectés par les ports-leurres **et** le trafic PCAPdroid, avec l'IP source 🕵️ |
| `/pcap start\|stop\|status` | active/désactive l'analyse passive PCAPdroid, ou affiche l'état réel (paquets reçus) 📡 |
| `/scan` | déclenche un scan immédiat (+ alertes habituelles) |
| `/devices` | liste des appareils connus (baseline) + leurs alias |
| `/name <ip> <nom>` | renomme un appareil (ex : `/name 192.168.1.42 TV salon`) |
| `/unknown` | appareils détectés lors du dernier scan |
| `/recent` | les 5 derniers scans |
| `/events` | dernières alertes IDS |
| `/threats` | dernières menaces du bouclier heuristique 🧠 |
| `/shield` | état du bouclier (paquets observés, détecteurs, menaces) 🛡️ |
| `/info <ip>` | dossier détaillé d'un appareil 🕵️ |
| `/export [json]` | base envoyée en document : CSV (défaut) ou JSON |
| `/digest` | digest quotidien SOC : résumé scans + alertes critiques |
| `/analyse` | analyse SOC enrichie (menace, derniers événements, plan d'action) |

🛡️ **Sécurité intégrée** : seul le chat configuré (`chat_id` du `config.json`) obtient
une réponse — les autres sont ignorés.

## 🛡️ Détections IDS intégrées

Au-delà des **nouveaux appareils**, netmon surveille les comportements anormaux :

| Détection | Niveau | Ce que ça révèle |
|---|---|---|
| Appareil inconnu | 🚨 | intrus (voisin, attaque physique…) |
| Nouveau **port ouvert** sur un appareil connu | 🟠 WARN | logiciel ou service suspect installé |
| **Port suspect** (telnet 23, SMB 445, RDP 3389, ADB 5555…) | 🔴 CRIT | service dangereux exposé |
| **MAC de la passerelle changée** | 🔴 CRIT | ARP-spoofing possible (MITM) |
| **IP de la passerelle changée** | 🔴 CRIT | routeur remplacé / prise de contrôle |
| **DNS modifié** | 🔴 CRIT | rogue DNS / téléphone compromis |
| **IP d'un appareil connu changée** | 🟠 WARN | DHCP suspect / changement de sous-réseau |
| **MAC d'un appareil connu changée** | 🟠 WARN | randomisation / usurpation |
| **Port fermé** sur un appareil connu | 🟠 WARN | service arrêté / dégradation |

- Les alertes sont aussi dans `history.jsonl` (champ `ids`) et via `/events`.
- La baseline des ports vit dans `ports.json` (diff à chaque pulse).
- Les alertes **CRIT** sont rejouées systématiquement (pas de cooldown) ; les autres
  sont limitées par un cooldown d'une heure.

**Limiter les faux positifs** : après un changement légitime (mise à jour de la box,
service que tu installes toi-même), tu **vérifies** l'événement puis tu effaces la
baseline concernée (`rm ports.json` → le prochain scan la recrée). C'est le cycle IDS
classique « alerte → investigation → triage ».

## 🧠 Bouclier heuristique 24/7 (`shield.py`)

Le bouclier est un **moteur de détection autonome** branché sur les scans nmap et
sur le flux PCAPdroid. Il cherche les intrusions **discrètes** qu'un simple diff
d'appareils ne voit pas. Chaque détection est horodatée, écrite dans
`threats.jsonl` (borné à 1000 lignes), visible dans l'onglet **🛡️ Bouclier** du
dashboard, via `/threats` et via `python3 netmon.py --threats`.

| Détecteur | Ce qu'il repère | Niveau |
|---|---|---|
| `port_scan` | balayage vertical **et horizontal** (une IP → N ports, ou N IP du LAN → même port) | WARN/CRIT |
| `exotic_flags` | paquets TCP NULL / FIN / XMAS sans poignée de main — signature de scan furtif | CRIT |
| `flow_spike` | explosion du nombre de flux sortants d'un hôte (exfiltration, ver) | WARN |
| `dns_tunnel` | noms DNS anormalement longs ou à forte entropie (données encodées) | CRIT |
| `beaconing` | connexions régulières vers la même destination (C2, malware « téléphone maison ») | WARN |
| `arp_spoof` / `gratuitous_arp` | usurpation de passerelle ou rafale d'ARP non sollicités (MITM) | CRIT |
| `rogue_dhcp` | serveur DHCP inconnu sur le LAN (détournement de passerelle/DNS) | CRIT |
| `mac_burst` | trop de MAC inédites en peu de temps (randomisation, balayage furtif) | WARN |
| `ttl_drift` / `hostname_change` | changement d'OS ou de nom d'hôte d'un appareil connu | WARN |
| `mdns_recon` / `ssdp_recon` | énumération mDNS/SSDP (reconnaissance d'appareils) | INFO/WARN |
| `new_endpoint` | nouvel endpoint externe inattendu (première sortie vers Internet) | INFO |

Principes de conception :

- **Anti-bruit** : chaque type a un `cooldown` (15 min par défaut) et un seuil
  configurable ; les évènements redondants sont fusionnés.
- **Deux sources** : les scans nmap alimentent les détecteurs « appareils »
  (MAC/TTL/hostname) ; PCAPdroid alimente les détecteurs « paquets » (ports, DNS,
  ARP, DHCP, flags).
- **Aucune dépendance** : heuristiques pures Python, pas de règles à télécharger,
  pas de root. C'est volontairement « Suricata-like » mais adapté au mobile.
- **Diagnostic** : `python3 shield.py --demo` rejoue un scénario d'attaque complet.

> ⚠️ Un IDS heuristique **complète** la supervision, il ne la remplace pas : il peut
> produire des faux positifs (un objet connecté bavard, une appli qui « beacon »).
> Vérifie toujours l'appareil concerné avant de conclure.

## 🧭 Origine des scans & ports-leurres

- **Chaque scan de netmon est tracé** : heure, déclencheur (`daemon`, `dashboard`,
  `telegram`, `cli`), interface utilisée (`wlan0`, `rmnet_data0`…), IP de départ et
  sous-réseau ciblé. C'est visible dans l'onglet **Analyse** et via `/recent`.
- **Ports-leurres (honeypot)** : netmon ouvre des ports factices inutilisés
  (`2323`, `4444`, `9999`, `12345`). Aucun service légitime ne doit les contacter.
  Si un appareil du Wi-Fi les touche, c'est qu'il **scanne le réseau** : netmon
  enregistre son **IP source**, l'affiche dans l'onglet **Analyse** et envoie une
  alerte Telegram (`/detections` pour la liste).
- **Limite honnête** : sans root, Android ne laisse pas capturer tout le trafic
  (pas de `tcpdump`, ARP restreint). On détecte donc les scans qui touchent les
  ports-leurres, avec l'**IP** mais pas toujours la MAC.

## 📡 Analyse passive via PCAPdroid (sans root)

PCAPdroid simule un VPN local pour capturer le trafic sans root. netmon peut s'y
brancher pour **voir tous les paquets** et détecter n'importe quel balayage de
ports, même ceux qui ne touchent pas les leurres :

1. Installe **PCAPdroid** (F-Droid / Play Store).
2. Dans l'onglet **Analyse** du dashboard, clique sur **▶ Démarrer PCAPdroid**
   (ou envoie `/pcap start` sur Telegram). netmon pilote PCAPdroid via son API
   d'Intents (`am start … CaptureCtrl`) en mode **export UDP** vers `127.0.0.1:5123`.
3. netmon écoute ce flux UDP, décode les paquets (Ethernet/RAW, IPv4/IPv6, TCP)
   et repère les scans : **beaucoup de SYN vers des ports distincts en peu de temps**.
4. Chaque scan détecté enregistre l'**IP source**, la cible et l'échantillon de
   ports, apparaît dans **Analyse → « 📡 Scans détectés (PCAPdroid) »**, et
   déclenche une alerte Telegram.

5. **Comment savoir si c'est vraiment actif ?** Sous les boutons, un bandeau donne
   l'état réel du collecteur :
   - 🟢 **« Actif — le flux arrive »** : des paquets sont bien reçus (nombre + âge),
     c'est la preuve que PCAPdroid exporte réellement vers netmon.
   - 🟠 **« Collecteur en écoute — aucun paquet encore reçu »** : l'export ne marche
     pas encore (popup VPN refusé, PCAPdroid pas lancé, mauvais port).
   - 🟠 **« Plus de flux depuis N s »** : la capture s'est arrêtée.
   - 🔴 **« Collecteur arrêté »** : netmon n'écoute pas (lance-le avec `--web`/`--bot`).

   Le bandeau se rafraîchit tout seul toutes les 10 s. `/api/passive` exposera aussi
   `collector.state` (`flowing`, `waiting`, `stale`, `off`) et `collector.installed`.

- `pcapdroid.port` : port UDP local du collecteur (défaut `5123`).
- `pcapdroid.api_key` : clé API PCAPdroid si tu en as défini une.
- `pcapdroid.alert` : alerte Telegram (défaut `true`).
- `/detections` liste à la fois les coups sur les leurres **et** les scans passifs.

C'est la façon la plus proche de « la même chose que PCAPdroid directement dans
netmon » : PCAPdroid capture, netmon analyse, corrèle et alerte. La MAC reste
parfois indisponible (IP seulement) selon le type de trafic.

## 🕵️ Dossiers enrichis

Chaque appareil obtient un vrai dossier d'identité dans `devices.json` :

| Info | Comment ça s'obtient |
|---|---|
| **Hostname** | reverse DNS de l'IP |
| **OS (TTL)** | 1 ping ICMP : TTL 128 → Windows, 64 → Linux/Android/macOS, 255 → équipement réseau |
| **Bannière HTTP** | entêtes `Server` / auth des ports 80/8080 |
| **Type** | heuristique fabricant + ports + hostname : Box, TV, Chromecast, iPhone, imprimante, NAS, caméra, Raspberry Pi… avec un **% de confiance** |
| **Présence** | `first_seen`, `last_seen`, compteur de scans |

## 📊 Dashboard web

Cinq onglets simples :

| Onglet | Contenu |
|---|---|
| 📡 **Vue d'ensemble** | stats clés, équipe SOC, niveau de menace, événements, plan d'action |
| 🕵️ **Appareils** | liste complète (recherche, filtre, ajout), détail, édition, **suppression** — filtre **« En ligne seulement »** actif par défaut pour n'afficher que les appareils actuellement connectés |
| 📈 **Activité** | graphique de présence, historique des scans, exports CSV/JSON |
| 🔬 **Analyse** | analyse d'une IP/domaine, d'une MAC, ou vue complète du réseau |
| 📖 **Ports** | guide clair de 34 ports : service, utilité, niveau de risque et conseil |

### 🔬 Outils d'analyse

- **IP / domaine** : résolution DNS inverse, portée (privée/publique), latence,
  scan des ports les plus courants avec versions de services, en-têtes et titre HTTP,
  certificat TLS (sujet, émetteur, validité), géolocalisation + ASN, whois.
- **MAC** : fabricant via la base OUI de nmap (**38 000+ préfixes**, hors ligne),
  unicast/multicast, administration locale, détection de MAC aléatoire,
  correspondance avec les appareils connus.
- **Réseau** : interfaces et sous-réseaux, passerelle, serveurs DNS, état Wi-Fi,
  IP publique et opérateur, nombre de préfixes OUI chargés.
- Utilisable depuis le dashboard (onglet **Analyse**), l'API, ou Telegram
  (`/ip`, `/mac`, `/net`). Les scans restent dans le réseau local sauf demande explicite.

- L'onglet actif est **mémorisé** après rechargement.
- Le dashboard se rafraîchit automatiquement et reste lisible sur mobile.
- `POST /api/scan` déclenche un scan depuis l'interface.

### API HTTP

| Route | Méthode | Rôle |
|---|---|---|
| `/` | GET | dashboard |
| `/api/state` | GET | appareils + historique |
| `/api/diagnostics` | GET | interfaces, Wi-Fi, cibles du scan, présence de nmap |
| `/api/analyze/ip?target=...` | GET | analyse IP/domaine : ports, services, HTTP, TLS, géoloc, whois |
| `/api/analyze/mac?mac=...` | GET | analyse MAC : fabricant OUI, unicast/multicast, MAC aléatoire |
| `/api/analyze/network` | GET | interfaces, passerelle, DNS, Wi-Fi, IP publique, voisins |
| `/api/honeypot` | GET | scans adverses détectés par les ports-leurres |
| `/api/passive` | GET | scans détectés dans le trafic PCAPdroid |
| `/api/pcapdroid/start`\|`stop` | POST | démarre/arrête la capture PCAPdroid (export UDP) |
| `/api/health` | GET | état du daemon |
| `/api/version` | GET | nom + version |
| `/api/events` | GET | 50 dernières alertes IDS |
| `/api/device?mac=...` | GET | dossier d'un appareil |
| `/api/scan` | POST | scan immédiat |
| `/api/device/add` | POST | ajouter un appareil |
| `/api/device/update` | POST | modifier un appareil |
| `/api/device/delete` | POST | supprimer un appareil |
| `/api/export` | GET | export CSV (`?kind=json` pour JSON) |
| `/manifest.webmanifest` | GET | manifeste PWA |

Si `web.token` est configuré, ajoute `?token=<token>` à chaque URL.

## 🩺 « Aucun appareil en ligne » — que vérifier ?

1. **Le téléphone doit être sur le même Wi‑Fi que les appareils.** En 4G/LTE, il est
   sur le réseau de l'opérateur (ex. `192.0.0.0/27`) et **ne peut pas voir** les
   appareils de la maison (`192.168.1.x`).
2. Ouvre `/api/diagnostics` ou envoie `/diag` au bot : tu y vois le Wi‑Fi, l'IP locale
   et les plages réellement scannées.
3. Vérifie que `nmap` est installé (`pkg install nmap`) et que le téléphone n'est pas
   en mode économie d'énergie extrême.
4. Dans le dashboard, un bandeau d'avertissement s'affiche automatiquement quand
   aucun appareil n'est détecté, avec l'état Wi‑Fi et la cible du scan.

> ℹ️ netmon privilégie désormais les réseaux **réellement détectés** sur le téléphone.
> Si tu changes de Wi‑Fi (autre box, autre plage), il suit automatiquement, sans
> modifier `config.json`.

## 🧪 Tests

```bash
python3 -m unittest test_netmon test_shield test_integration
```

Les tests sont **100 % offline** et sans dépendance (79 tests) : TTL/OS,
classification, OUI, export, détections IDS, bouclier (scan, DNS, beaconing, ARP…),
décodage ARP/DNS/DHCP, journal des menaces, rendu PNG et fusion de configuration.

## ⏰ Lancer au démarrage (Termux:Boot)

1. Installe l'app **Termux:Boot** (F-Droid) et ouvre-la une fois.
2. Puis :

```bash
pkg install termux-services
mkdir -p ~/.termux/boot
cat > ~/.termux/boot/netmon.sh <<'EOF'
#!/data/data/com.termux/files/usr/bin/sh
termux-wake-lock
cd ~/netmon && python3 netmon.py --bot --web >> netmon.log 2>&1 &
EOF
chmod +x ~/.termux/boot/netmon.sh
```

## 🧠 Pistes d'évolution

- [x] Scan de ports sur les nouveaux appareils (`nmap -sV`)
- [x] Dossiers enrichis : hostname, TTL OS, bannière HTTP, classification
- [x] Export CSV / JSON + graphique de présence
- [x] Bouclier SOC : anomalies, digest, escalade CRIT, multi-réseaux
- [x] Dashboard à onglets, logo, PWA, token d'accès
- [x] Capture d'écran / image du scan dans les notifications (`report_image.py`)
- [x] Détection d'intrusion par analyse de paquets (Suricata-like, `shield.py`)
- [x] Bouclier heuristique discret : beaconing, DNS tunnel, flags TCP, ARP/DHCP

---
Projet éducatif — apprendre la cybersécurité défensive sur mobile. 🐍
