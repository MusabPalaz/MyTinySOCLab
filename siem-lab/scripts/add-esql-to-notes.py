#!/usr/bin/env python3
"""
Kural notlarindaki her KQL blogunun yanina ES|QL karsiligini ekler.

NEDEN
KQL filtreler, ES|QL filtreler VE donusturur. Triyajda ikisi de gerekir:
KQL ile olaylari gorursun, ES|QL ile "kim kac kere" sorusunu cevaplarsin.
Analist ikisini yan yana gorunce hangisini ne zaman kullanacagini ogrenir.

Calistirma:
    python scripts/add-esql-to-notes.py --dry-run
    python scripts/add-esql-to-notes.py
"""
from __future__ import annotations

import argparse
import glob
import json
import re
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
INDEX = "logs-security-*"

# KQL olmayan bloklar -- komut satiri ornekleri, cikti ornekleri.
NOT_KQL = re.compile(r"(^\s*(rundll32|arpspoof|vssadmin|wbadmin)\b|\^\^\^|-> )", re.I)

# field: "value"  |  field: value  |  field: (a or b)  |  field: *wild*
# Ciplak deger alternatifi parantez ICERMEZ: aksi halde
#   (event.code: "4698" or process.command_line: *schtasks*)
# ifadesinde kapanis parantezi degerin icine yutulur.
TERM = re.compile(r'([\w.]+)\s*:\s*(\([^)]*\)|"[^"]*"|[^\s()]+)')
CMP = re.compile(r'([\w.]+)\s*(>=|<=|>|<)\s*(\d+)')


def convert_value(field: str, raw: str) -> str:
    raw = raw.strip()

    # field: (a or b or c)
    if raw.startswith("(") and raw.endswith(")"):
        inner = raw[1:-1]
        parts = [p.strip() for p in re.split(r"\s+or\s+", inner, flags=re.I) if p.strip()]
        subs = []
        plain = []
        for p in parts:
            p = p.strip('"')
            if "*" in p:
                subs.append(f'{field} LIKE "{p}"')
            else:
                plain.append(f'"{p}"')
        if plain:
            subs.append(f'{field} IN ({", ".join(plain)})' if len(plain) > 1
                        else f'{field} == {plain[0]}')
        return "(" + " OR ".join(subs) + ")" if len(subs) > 1 else subs[0]

    val = raw.strip('"')
    if val == "*":
        return f"{field} IS NOT NULL"
    if "*" in val:
        return f'{field} LIKE "{val}"'
    return f'{field} == "{val}"'


def kql_to_esql_where(kql: str) -> str:
    """KQL filtresini ES|QL WHERE ifadesine cevirir."""
    out = kql.strip()
    # Sayisal karsilastirmalari once koru (field >= 500 gibi).
    holds: list[str] = []
    def hold(m):
        holds.append(f"{m.group(1)} {m.group(2)} {m.group(3)}")
        return f"@@{len(holds)-1}@@"
    out = CMP.sub(hold, out)
    out = TERM.sub(lambda m: convert_value(m.group(1), m.group(2)), out)
    out = re.sub(r"(?<![\w.])and(?![\w.])", "AND", out)
    out = re.sub(r"(?<![\w.])or(?![\w.])", "OR", out)
    out = re.sub(r"(?<![\w.])not(?![\w.])", "NOT", out)
    for i, h in enumerate(holds):
        out = out.replace(f"@@{i}@@", h)
    return out


def keep_fields(rule: dict, kql: str) -> list[str]:
    fields = ["@timestamp", "event.action"]
    for f in (rule.get("investigation_fields") or {}).get("field_names", []):
        if f not in fields:
            fields.append(f)
    # Sorguda gecen alanlar da cikti icinde olsun.
    for m in TERM.finditer(kql):
        f = m.group(1)
        if f not in fields and "." in f:
            fields.append(f)
    return fields[:6]


def esql_block(rule: dict, kql: str) -> str:
    where = kql_to_esql_where(kql)
    fields = ", ".join(keep_fields(rule, kql))
    return (f"FROM {INDEX}\n"
            f"| WHERE {where}\n"
            f"| KEEP {fields}\n"
            f"| SORT @timestamp DESC\n"
            f"| LIMIT 100")


def process(note: str, rule: dict) -> tuple[str, int]:
    added = 0

    def repl(m: re.Match) -> str:
        nonlocal added
        body = m.group(1).strip()
        if NOT_KQL.search(body) or "\n" in body or ":" not in body:
            return m.group(0)                     # KQL degil, dokunma
        if "FROM logs-security" in body:
            return m.group(0)                     # zaten ES|QL
        added += 1
        return (f"```\n{body}\n```\n"
                f"Ayni filtrenin ES|QL karsiligi (Discover -> ES|QL):\n"
                f"```\n{esql_block(rule, body)}\n```")

    return re.sub(r"```\n(.*?)\n```", repl, note, flags=re.S), added


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    total = 0
    for path in sorted(glob.glob(str(LAB / "detection" / "*.json"))):
        rule = json.loads(Path(path).read_text(encoding="utf-8"))
        if "rule_id" not in rule or not rule.get("note"):
            continue
        new_note, added = process(rule["note"], rule)
        if not added:
            continue
        total += added
        print(f"  +{added:2d} blok  {Path(path).name}")
        if args.dry_run:
            continue
        rule["note"] = new_note
        Path(path).write_text(json.dumps(rule, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")
    print(f"\n  toplam {total} ES|QL blogu " + ("eklenecek" if args.dry_run else "eklendi"))


if __name__ == "__main__":
    main()
