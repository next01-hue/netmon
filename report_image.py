#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""report_image.py — génère une image PNG de synthèse netmon, sans dépendance.

Pourquoi un encodeur PNG maison ? Parce que netmon tourne sous Termux et n'a
pas le droit d'ajouter Pillow. On écrit donc le PNG à la main (zlib + CRC32,
tous deux dans la stdlib) et on dessine le texte avec une petite police 3x5.

Utilisation :
    python3 report_image.py --demo /tmp/netmon.png
"""
from __future__ import annotations

import argparse
import struct
import zlib

# ---------------------------------------------------------------- police 3x5
# Chaque glyphe = 5 lignes de 3 caractères ('1' = pixel allumé).
FONT = {
    " ": ("000", "000", "000", "000", "000"),
    "0": ("111", "101", "101", "101", "111"),
    "1": ("010", "110", "010", "010", "111"),
    "2": ("111", "001", "111", "100", "111"),
    "3": ("111", "001", "111", "001", "111"),
    "4": ("101", "101", "111", "001", "001"),
    "5": ("111", "100", "111", "001", "111"),
    "6": ("111", "100", "111", "101", "111"),
    "7": ("111", "001", "010", "010", "010"),
    "8": ("111", "101", "111", "101", "111"),
    "9": ("111", "101", "111", "001", "111"),
    "A": ("010", "101", "111", "101", "101"),
    "B": ("110", "101", "110", "101", "110"),
    "C": ("011", "100", "100", "100", "011"),
    "D": ("110", "101", "101", "101", "110"),
    "E": ("111", "100", "110", "100", "111"),
    "F": ("111", "100", "110", "100", "100"),
    "G": ("011", "100", "101", "101", "011"),
    "H": ("101", "101", "111", "101", "101"),
    "I": ("111", "010", "010", "010", "111"),
    "J": ("001", "001", "001", "101", "010"),
    "K": ("101", "101", "110", "101", "101"),
    "L": ("100", "100", "100", "100", "111"),
    "M": ("101", "111", "111", "101", "101"),
    "N": ("110", "101", "101", "101", "101"),
    "O": ("010", "101", "101", "101", "010"),
    "P": ("110", "101", "110", "100", "100"),
    "Q": ("010", "101", "101", "110", "011"),
    "R": ("110", "101", "110", "101", "101"),
    "S": ("011", "100", "010", "001", "110"),
    "T": ("111", "010", "010", "010", "010"),
    "U": ("101", "101", "101", "101", "111"),
    "V": ("101", "101", "101", "101", "010"),
    "W": ("101", "101", "111", "111", "101"),
    "X": ("101", "101", "010", "101", "101"),
    "Y": ("101", "101", "010", "010", "010"),
    "Z": ("111", "001", "010", "100", "111"),
    "-": ("000", "000", "111", "000", "000"),
    ".": ("000", "000", "000", "000", "010"),
    ":": ("000", "010", "000", "010", "000"),
    "/": ("001", "001", "010", "100", "100"),
    "%": ("101", "001", "010", "100", "101"),
    "(": ("001", "010", "010", "010", "001"),
    ")": ("100", "010", "010", "010", "100"),
    "+": ("000", "010", "111", "010", "000"),
    "#": ("101", "111", "101", "111", "101"),
    "!": ("010", "010", "010", "000", "010"),
    "?": ("110", "001", "010", "000", "010"),
}

BG = (12, 17, 23)
PANEL = (22, 30, 40)
TEXT = (226, 232, 240)
MUTED = (120, 138, 158)
ACCENT = (56, 189, 248)
OK = (52, 211, 153)
WARN = (251, 191, 36)
CRIT = (248, 113, 113)


def _chunk(tag: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


class Canvas:
    """Mini surface RGB avec texte 3x5 et export PNG."""

    def __init__(self, width=720, height=420, bg=BG):
        self.w = width
        self.h = height
        self.rows = [bytearray(bytes(bg) * width) for _ in range(height)]

    def _put(self, x, y, color):
        if 0 <= x < self.w and 0 <= y < self.h:
            row = self.rows[y]
            row[x * 3:x * 3 + 3] = bytes(color)

    def rect(self, x, y, w, h, color):
        for yy in range(max(0, y), min(self.h, y + h)):
            row = self.rows[yy]
            left, right = max(0, x), min(self.w, x + w)
            if right > left:
                row[left * 3:right * 3] = bytes(color) * (right - left)

    def frame(self, x, y, w, h, color):
        self.rect(x, y, w, 2, color)
        self.rect(x, y + h - 2, w, 2, color)
        self.rect(x, y, 2, h, color)
        self.rect(x + w - 2, y, 2, h, color)

    def text(self, x, y, text, color=TEXT, scale=2):
        cursor = x
        for ch in str(text).upper():
            glyph = FONT.get(ch, FONT["?"])
            for row_i, line in enumerate(glyph):
                for col_i, bit in enumerate(line):
                    if bit == "1":
                        self.rect(cursor + col_i * scale, y + row_i * scale,
                                  scale, scale, color)
            cursor += 4 * scale
        return cursor

    def text_width(self, text, scale=2):
        return len(str(text)) * 4 * scale - scale

    def save(self, path):
        raw = b"".join(b"\x00" + bytes(r) for r in self.rows)
        ihdr = struct.pack(">IIBBBBB", self.w, self.h, 8, 2, 0, 0, 0)
        png = (b"\x89PNG\r\n\x1a\n"
               + _chunk(b"IHDR", ihdr)
               + _chunk(b"IDAT", zlib.compress(raw, 9))
               + _chunk(b"IEND", b""))
        with open(path, "wb") as fh:
            fh.write(png)
        return path


def _bar_chart(canvas, x, y, w, h, values, color=ACCENT):
    if not values:
        return
    top = max(values) or 1
    slot = max(3, w // max(len(values), 1))
    for i, value in enumerate(values[-30:]):
        bar_h = int((h - 4) * value / top)
        bx = x + i * slot
        canvas.rect(bx, y + h - bar_h, max(2, slot - 2), bar_h, color)


def render_report(path, data):
    """Dessine la synthèse et écrit le PNG. `data` :

    {"ts": str, "online": int, "new": int, "alerts": int,
     "threats": int, "history": [int], "shield": bool}
    """
    c = Canvas()
    c.rect(0, 0, c.w, 56, PANEL)
    c.text(20, 18, "NETMON", ACCENT, 3)
    c.text(c.w - c.text_width("RESEAU SOUS SURVEILLANCE", 2) - 20, 24,
           "RESEAU SOUS SURVEILLANCE", MUTED, 2)

    stats = [
        ("EN LIGNE", data.get("online", 0), OK),
        ("NOUVEAUX", data.get("new", 0), WARN),
        ("ALERTES", data.get("alerts", 0), CRIT),
        ("MENACES", data.get("threats", 0), CRIT),
    ]
    box_w = (c.w - 40 - 3 * 12) // 4
    for i, (label, value, color) in enumerate(stats):
        bx = 20 + i * (box_w + 12)
        c.rect(bx, 76, box_w, 96, PANEL)
        c.rect(bx, 76, box_w, 4, color)
        c.text(bx + 12, 88, label, MUTED, 2)
        c.text(bx + 12, 112, str(value), color, 6)
        if i > 0:
            prev = stats[i - 1][1]
            if value and value != prev:
                arrow = "+" if value > prev else "-"
                c.text(bx + box_w - 28, 120, arrow + str(abs(value - prev)),
                       MUTED, 2)

    c.text(20, 196, "PRESENCE (DERNIERS SCANS)", MUTED, 2)
    c.rect(20, 214, c.w - 40, 140, PANEL)
    _bar_chart(c, 28, 220, c.w - 56, 128, data.get("history") or [])

    shield_on = data.get("shield", True)
    c.rect(20, 370, 10, 10, OK if shield_on else CRIT)
    c.text(38, 368, "BOUCLIER ACTIF" if shield_on else "BOUCLIER INACTIF",
           OK if shield_on else CRIT, 2)
    c.text(c.w - c.text_width(str(data.get("ts", "")), 2) - 20, 368,
           str(data.get("ts", "")), MUTED, 2)
    return c.save(path)


def _demo(path):
    import random
    data = {
        "ts": "2026-12-10 18:42:11",
        "online": 14,
        "new": 2,
        "alerts": 5,
        "threats": 3,
        "history": [random.randint(8, 16) for _ in range(24)],
        "shield": True,
    }
    print("écrit :", render_report(path, data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Image de synthèse netmon")
    parser.add_argument("--demo", metavar="PNG", default="/tmp/netmon-report.png")
    args = parser.parse_args()
    _demo(args.demo)
