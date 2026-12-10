#!/data/data/com.termux/files/usr/bin/bash
# run.sh — superviseur netmon : relance le daemon s'il meurt ou s'il se fige.
#
# Double surveillance :
#   1. le processus s'arrête        → relance immédiate ;
#   2. le processus vit mais ne répond plus (/api/health muet 3 fois de suite)
#      → kill puis relance (cas « Android a gelé le thread »).
#
# Utilisation :
#   ./run.sh                                            (au premier plan)
#   setsid nohup ./run.sh >/dev/null 2>&1 & disown      (en arrière-plan)
#
# Variables : NETMON_WEB_PORT (défaut 8080), NETMON_HEALTH_EVERY (défaut 60 s)

cd "$(dirname "$0")" || exit 1

# Un seul superviseur à la fois (le verrou n'est pas hérité par l'enfant).
exec 9>".run.lock"
if ! flock -n 9; then
    echo "[superviseur] déjà actif — abandon" >> "netmon.log"
    exit 0
fi

LOG="netmon.log"
WEB_PORT="${NETMON_WEB_PORT:-8080}"
HEALTH_EVERY="${NETMON_HEALTH_EVERY:-60}"
MAX_BYTES=$((2 * 1024 * 1024))   # 2 Mo

# Empêche Android de geler/killer le processus (si Termux:API est installé)
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock 2>/dev/null || true

rotate_log() {
    if [ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt "$MAX_BYTES" ]; then
        tail -c 500000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
    fi
}

health_ok() {
    python3 - "$WEB_PORT" <<'PY' >/dev/null 2>&1
import sys, urllib.request
url = "http://127.0.0.1:%s/api/health" % sys.argv[1]
with urllib.request.urlopen(url, timeout=5) as resp:
    resp.read()
PY
}

echo "[superviseur] démarrage $(date '+%Y-%m-%d %H:%M:%S')" >> "$LOG"

while true; do
    rotate_log
    python3 -u netmon.py --bot --web >> "$LOG" 2>&1 9>&- &
    pid=$!
    echo "[superviseur] netmon démarré (pid $pid)" >> "$LOG"

    fails=0
    while kill -0 "$pid" 2>/dev/null; do
        sleep "$HEALTH_EVERY" 9>&-
        kill -0 "$pid" 2>/dev/null || break
        if health_ok; then
            fails=0
        else
            fails=$((fails + 1))
            echo "[superviseur] /api/health injoignable ($fails/3) à $(date '+%H:%M:%S')" >> "$LOG"
            if [ "$fails" -ge 3 ]; then
                echo "[superviseur] processus figé — kill puis relance" >> "$LOG"
                kill "$pid" 2>/dev/null
                sleep 3
                kill -9 "$pid" 2>/dev/null
                break
            fi
        fi
    done

    wait "$pid" 2>/dev/null
    code=$?
    echo "[superviseur] netmon arrêté (code $code) — redémarrage dans 5 s ($(date '+%H:%M:%S'))" >> "$LOG"
    sleep 5
done
