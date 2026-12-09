#!/data/data/com.termux/files/usr/bin/bash
# run.sh — superviseur netmon : relance automatiquement le daemon s'il meurt.
# Utilisation :
#   ./run.sh              (au premier plan)
#   setsid nohup ./run.sh >/dev/null 2>&1 & disown   (en arrière-plan, détaché)

cd "$(dirname "$0")" || exit 1

LOG="netmon.log"
MAX_BYTES=$((2 * 1024 * 1024))   # 2 Mo

# Empêche Android de geler/killer le processus (si Termux:API est installé)
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock 2>/dev/null || true

rotate_log() {
    if [ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt "$MAX_BYTES" ]; then
        tail -c 500000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
    fi
}

echo "[superviseur] démarrage $(date '+%Y-%m-%d %H:%M:%S')" >> "$LOG"

while true; do
    rotate_log
    python3 -u netmon.py --bot --web >> "$LOG" 2>&1
    code=$?
    echo "[superviseur] netmon arrêté (code $code) — redémarrage dans 5 s ($(date '+%H:%M:%S'))" >> "$LOG"
    sleep 5
done
