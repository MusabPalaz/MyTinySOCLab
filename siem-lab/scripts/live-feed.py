#!/usr/bin/env python3
"""
Canli besleyici -- gunluk log setini GERCEK SAATE gore akitir.

MANTIK
AutoDaily bir tam gunluk log uretir (00:00 - 23:59). Bu script her calistiginda
"su anki saat-dakika" dilimine denk gelen olaylari alir, tarihi BUGUNE cevirir
ve Kafka'ya basar. Duvar saati 14:32 ise gun icindeki 14:32 olaylari gider.

Sonuc: SIEM sabit bir dosyayi degil, surekli akan bir kaynagi gorur. Kurallar
kendi pencerelerinde calisir, alarmlar gun boyunca dogal ritimde duser.

DURUM TAKIBI
Son islenen dakika state dosyasinda tutulur. Gorev gecikirse veya bir tur
kacarsa aradaki dakikalar bir sonraki turda telafi edilir -- olay kaybolmaz.
Gun donduğunde (23:59 -> 00:00) state sifirlanir.

Kullanim:
    python scripts/live-feed.py                 # simdiki dakikayi bas
    python scripts/live-feed.py --dry-run
    python scripts/live-feed.py --catch-up 60   # son 60 dakikayi topluca bas
    python scripts/live-feed.py --status
"""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
REPO = LAB.parent
TOOL = REPO / "siem-onboard"
MAPPING = TOOL / "examples" / "all_logs.mapping.yml"
STATE = LAB / "var" / "state" / ".live-feed-state.json"


def newest_case() -> Path:
    root = LAB / "daily-logs"
    cases = sorted([p for p in root.glob("Case_*") if (p / "all_logs.csv").exists()])
    if not cases:
        raise SystemExit(f"daily-logs altinda Case_* bulunamadi: {root}")
    return cases[-1]


def load_state() -> dict:
    if STATE.exists():
        try:
            return json.loads(STATE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_state(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, indent=1), encoding="utf-8")


def minute_of_day(dt: datetime) -> int:
    return dt.hour * 60 + dt.minute


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--catch-up", type=int, default=0,
                    help="son N dakikayi topluca bas (ilk kurulum icin)")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--case", default="", help="belirli bir Case_* dizini")
    ap.add_argument("--topic", default="security-events-ecs")
    ap.add_argument("--container", default="siem-kafka")
    ap.add_argument("--bootstrap", default="siem-kafka:29092")
    args = ap.parse_args()

    case = Path(args.case) if args.case else newest_case()
    csv_path = case / "all_logs.csv"
    state = load_state()

    now = datetime.now().astimezone()
    today = now.date().isoformat()
    now_min = minute_of_day(now)

    if args.status:
        print(f"\n  kaynak : {case.name}")
        print(f"  gun    : {state.get('day', '-')}")
        print(f"  son dk : {state.get('last_minute', '-')}  (simdi {now_min} = {now:%H:%M})")
        print(f"  basilan: {state.get('sent_total', 0)} olay\n")
        return

    # Gun degistiyse bastan basla.
    if state.get("day") != today or state.get("case") != case.name:
        state = {"day": today, "case": case.name, "last_minute": -1, "sent_total": 0}

    start_min = state["last_minute"] + 1
    if args.catch_up:
        start_min = max(0, now_min - args.catch_up)
    # Cok geri kalmissa (ornegin makine kapaliydi) bir gunu bastan basmayiz.
    if now_min - start_min > 180 and not args.catch_up:
        start_min = now_min - 5

    rows = list(csv.DictReader(csv_path.open(newline="", encoding="utf-8-sig")))
    fieldnames = list(rows[0].keys())

    picked = []
    for row in rows:
        try:
            orig = datetime.fromisoformat(row["TimestampISO"])
        except Exception:
            continue
        m = minute_of_day(orig)
        if start_min <= m <= now_min:
            # Tarihi bugune tasi, saat-dakika-saniyeyi koru.
            shifted = orig.replace(year=now.year, month=now.month, day=now.day)
            if shifted > now:                      # gelecege tarih atma
                shifted = now - timedelta(seconds=1)
            row = dict(row)
            row["TimestampISO"] = shifted.isoformat(timespec="milliseconds")
            picked.append(row)

    label = f"{start_min // 60:02d}:{start_min % 60:02d}-{now_min // 60:02d}:{now_min % 60:02d}"
    if not picked:
        print(f"[live-feed] {label}  bu dilimde olay yok")
        state["last_minute"] = now_min
        if not args.dry_run:
            save_state(state)
        return

    print(f"[live-feed] {label}  {len(picked)} olay  ({case.name})")

    tmp = LAB / "daily-logs" / f".feed-{now:%H%M%S}.csv"
    with tmp.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(picked)

    try:
        cmd = [sys.executable, "-m", "siem_onboard.cli", "load", str(tmp),
               "-m", str(MAPPING)]
        cmd += (["--dry-run"] if args.dry_run else
                ["--to", "kafka", "--topic", args.topic,
                 "--bootstrap", args.bootstrap, "--container", args.container])
        res = subprocess.run(cmd, cwd=TOOL, capture_output=True, text=True)
        tail = [l for l in res.stdout.splitlines() if "okunan" in l or "tamam" in l]
        for l in tail:
            print("           " + l.strip())
        if res.returncode != 0:
            print("           HATA:", (res.stderr or res.stdout)[-300:])
            raise SystemExit(1)
    finally:
        tmp.unlink(missing_ok=True)

    if not args.dry_run:
        state["last_minute"] = now_min
        state["sent_total"] = state.get("sent_total", 0) + len(picked)
        save_state(state)


if __name__ == "__main__":
    main()
