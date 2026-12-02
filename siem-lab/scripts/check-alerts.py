#!/usr/bin/env python3
"""
Alarm kontrolu -- son N dakikada hangi kural atesledi?

Security detection kurallarinin alarmlari .alerts-security.alerts-* indeksine
yazilir. Bu script oradan okur ve her alarmin hangi grubu, kac olayla actigini
gosterir. Kibana'yi acmadan "kural calisti mi" sorusunu cevaplar.

Kullanim:
    python scripts/check-alerts.py
    python scripts/check-alerts.py --minutes 30
    python scripts/check-alerts.py --watch 180     # 3 dakika boyunca izle
"""
from __future__ import annotations

import argparse
import base64
import json
import time
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
ALERTS = ".internal.alerts-security.alerts-default-*"


def password() -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("ELASTIC_PASSWORD="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(".env icinde ELASTIC_PASSWORD yok")


def search(body: dict, pw: str) -> dict:
    auth = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()
    req = urllib.request.Request(
        f"http://localhost:9200/{ALERTS}/_search",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": auth},
    )
    return json.load(urllib.request.urlopen(req))


def fetch(pw: str, minutes: int) -> list[tuple]:
    body = {
        "size": 0,
        "query": {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
        "aggs": {"r": {"terms": {"field": "kibana.alert.rule.name", "size": 40},
                       "aggs": {"t": {"top_hits": {"size": 1, "sort": [{"@timestamp": "desc"}],
                                                   "_source": ["@timestamp",
                                                               "kibana.alert.severity",
                                                               "kibana.alert.risk_score",
                                                               "kibana.alert.threshold_result"]}}}}},
    }
    res = search(body, pw)
    rows = []
    for b in res["aggregations"]["r"]["buckets"]:
        src = b["t"]["hits"]["hits"][0]["_source"]
        tr = src.get("kibana.alert.threshold_result", {}) or {}
        terms = " / ".join(str(t.get("value")) for t in tr.get("terms", []))
        rows.append((src.get("kibana.alert.severity", "?"),
                     b["key"], b["doc_count"], tr.get("count", "-"),
                     terms, src.get("@timestamp", "")[11:19]))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    rows.sort(key=lambda r: (order.get(r[0], 9), -r[2]))
    return rows


def render(rows: list[tuple], minutes: int) -> None:
    if not rows:
        print(f"\n  Son {minutes} dakikada alarm yok.\n")
        return
    print(f"\n  SON {minutes} DAKIKADA ATESLEYEN KURALLAR  ({len(rows)} kural)")
    print("  " + "-" * 92)
    print(f"  {'SEVERITY':9s} {'ALARM':>5} {'OLAY':>6}  {'SON':8s} {'GRUP':26s} KURAL")
    print("  " + "-" * 92)
    for sev, name, alerts, count, terms, ts in rows:
        print(f"  {sev:9s} {alerts:5d} {str(count):>6}  {ts:8s} {terms[:26]:26s} {name[:44]}")
    print()


def broken_rules(pw: str) -> list[tuple[str, str]]:
    """
    Kibana'da CALISMAYAN kurallari bulur.

    Bu kontrol sart: KQL ile Elasticsearch'un query_string sozdizimi ayni DEGIL.
    Ornegin *"iki kelime"* query_string'de gecerli, KQL'de parse hatasi verir.
    Kural sessizce calismaz -- listede "enabled" gorunur, alarm uretmez, kimse
    fark etmez. Alarm yoklugunu "saldiri yok" saymadan once burayi kontrol et.
    """
    auth = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()
    req = urllib.request.Request(
        "http://localhost:5601/api/detection_engine/rules/_find?per_page=100",
        headers={"kbn-xsrf": "true", "Authorization": auth},
    )
    data = json.load(urllib.request.urlopen(req))
    out = []
    for r in data.get("data", []):
        last = (r.get("execution_summary") or {}).get("last_execution") or {}
        if last.get("status") not in (None, "succeeded", "going to run", "running"):
            out.append((r["name"], (last.get("message") or last.get("status") or "")[:140]))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=int, default=15)
    ap.add_argument("--watch", type=int, default=0,
                    help="bu kadar saniye boyunca 20sn araliklarla izle")
    ap.add_argument("--no-health", action="store_true", help="kural saglik kontrolunu atla")
    args = ap.parse_args()
    pw = password()

    if not args.no_health:
        broken = broken_rules(pw)
        if broken:
            print(f"\n  !! {len(broken)} KURAL CALISMIYOR -- alarm uretemezler")
            for name, msg in broken:
                print(f"     {name[:56]}")
                print(f"       {msg}")
        else:
            print("\n  Tum kurallar saglikli.")

    if not args.watch:
        render(fetch(pw, args.minutes), args.minutes)
        return

    # Izleme modu: kural araligi 1-5 dakika oldugu icin alarmlar hemen degil
    # birkac tur sonra gelir. Yeni kural gorundukce basiyoruz.
    seen: set[str] = set()
    deadline = time.time() + args.watch
    print(f"\n  IZLENIYOR ({args.watch} sn)  -- yeni alarmlar geldikce yazilacak\n")
    while time.time() < deadline:
        for sev, name, alerts, count, terms, ts in fetch(pw, args.minutes):
            if name not in seen:
                seen.add(name)
                print(f"  {ts}  {sev:8s} olay={str(count):>5}  {terms[:24]:24s} {name}")
        if time.time() < deadline:
            time.sleep(20)
    print(f"\n  Toplam {len(seen)} kural atesledi.\n")


if __name__ == "__main__":
    main()
