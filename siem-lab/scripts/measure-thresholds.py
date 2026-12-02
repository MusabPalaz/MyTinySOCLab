#!/usr/bin/env python3
"""
Esik olcum araci -- detection/*.json kurallarini indekse karsi calistirir ve
her kuralin gercekte ne gordugunu raporlar.

NEDEN VAR
Esik tahminle secilirse kural ya hic atesler ya surekli oter. Bu script her
kural icin iki sayiyi verir:

  SINYAL   : bir pencerede tek bir grubun ulastigi EN YUKSEK deger
  GURULTU  : diger pencerelerdeki tipik deger

Ikisi arasinda bosluk varsa esik oraya konur. Bosluk yoksa o kural yazilmaz.

NASIL OLCER
Her kuralin kendi penceresi kullanilir (interval + lookback), kendi gruplama
alanlari ve varsa cardinality kosulu uygulanir. Yani "kural o pencerede
atesler miydi" sorusunun cevabi hesaplanir, yaklasik bir sayi degil.

KQL -> query_string DONUSUMU
Elasticsearch'un query_string parser'i KQL degildir; en onemli fark kucuk
harfli 'and/or/not' kelimelerinin operator degil ARAMA TERIMI sayilmasidir.
Bu sessizce yanlis sonuc uretir (her sey eslesir). Donusum bunu duzeltir.

Kullanim:
    python scripts/measure-thresholds.py
    python scripts/measure-thresholds.py --rule port-scan-horizontal
    python scripts/measure-thresholds.py --hours 48
"""
from __future__ import annotations

import argparse
import base64
import glob
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent


def elastic_password() -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("ELASTIC_PASSWORD="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(".env icinde ELASTIC_PASSWORD yok")


def es(body: dict, password: str, index: str = "logs-security-*") -> dict:
    auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
    req = urllib.request.Request(
        f"http://localhost:9200/{index}/_search",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": auth},
    )
    return json.load(urllib.request.urlopen(req))


def kql_to_query_string(kql: str) -> str:
    """
    KQL'i query_string'in anlayacagi hale getirir.

    Tek ama kritik donusum: operatorleri buyuk harfe cevirmek. query_string
    'and' kelimesini operator degil terim sayar; donusturmezsek sorgu sessizce
    "her seyi eslestir"e doner ve olcum tamamen yaniltici olur.

    Tirnak icindeki metne dokunulmaz -- oradaki 'and' gercekten metindir.
    """
    out, i, in_quote = [], 0, False
    token = ""
    while i < len(kql):
        ch = kql[i]
        if ch == '"':
            in_quote = not in_quote
            out.append(token); token = ""
            out.append(ch)
        elif in_quote:
            out.append(ch)
        else:
            token += ch
            if ch in " ()":
                out.append(token); token = ""
        i += 1
    out.append(token)
    text = "".join(out)
    text = re.sub(r"(?<![\w.])and(?![\w.])", "AND", text)
    text = re.sub(r"(?<![\w.])or(?![\w.])", "OR", text)
    text = re.sub(r"(?<![\w.])not(?![\w.])", "NOT", text)
    # KQL araligi:  source.bytes > 1000000
    # query_string :  source.bytes:>1000000
    # Donusturmezsek query_string bunu uc ayri terim sayar ve sorgu sessizce
    # sifir sonuc doner -- olcum "kural calismiyor" der, halbuki sorun olcumdedir.
    text = re.sub(r"([\w.]+)\s*(>=|<=|>|<)\s*(\d+)", r"\1:\2\3", text)
    return text


def window_seconds(rule: dict) -> int:
    """Security kuralinda pencere = interval + lookback. 'from' ikisini birlikte tasir."""
    m = re.match(r"now-(\d+)([smhd])", rule.get("from", "now-360s"))
    if not m:
        return 360
    n, unit = int(m.group(1)), m.group(2)
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def measure(rule: dict, password: str, hours: int, offsets: int = 4) -> dict:
    thr = rule.get("threshold") or {}
    fields = thr.get("field") or []
    value = thr.get("value", 1)
    card = (thr.get("cardinality") or [{}])[0] or {}
    card_field, card_value = card.get("field"), card.get("value")
    win = window_seconds(rule)

    query = {"bool": {"filter": [
        {"query_string": {"query": kql_to_query_string(rule["query"]),
                          "default_operator": "AND", "lenient": True}},
        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
    ]}}

    def histogram(offset_seconds: int) -> dict:
        hist = {"field": "@timestamp", "fixed_interval": f"{win}s", "min_doc_count": 1}
        if offset_seconds:
            hist["offset"] = f"{offset_seconds}s"
        if not fields:
            return {"h": {"date_histogram": hist}}
        inner = {"terms": {"field": fields[0], "size": 50}}
        if len(fields) > 1:
            inner = {"multi_terms": {"terms": [{"field": f} for f in fields], "size": 50}}
        sub = {"g": inner}
        if card_field:
            sub["g"]["aggs"] = {"c": {"cardinality": {"field": card_field}}}
        return {"h": {"date_histogram": hist, "aggs": sub}}

    # KAYAN PENCERE YAKLASIMI
    # date_histogram sabit sinirlarla boler: 05:54 ve 06:05'teki iki olay
    # 30 dakikalik kovalarda AYRI kovalara duser ve olcum "esik gecilmedi" der.
    # Kuralin kendisi ise KAYAN pencere kullanir, ikisini birlikte gorur.
    # Bu fark sessizce yanlis sonuc uretir -- olcum kurali haksiz yere basarisiz
    # gosterir. Histogrami pencerenin kesirleri kadar kaydirip her grubun
    # gordugu EN YUKSEK degeri aliyoruz; kayan pencereye yeterince yaklasiyor.
    total = 0
    best: dict = {}      # grup -> (sayi, kardinalite, pencere etiketi)
    for k in range(max(1, offsets)):
        try:
            res = es({"size": 0, "query": query, "aggs": histogram(k * win // max(1, offsets))},
                     password)
        except Exception as exc:
            return {"error": str(exc)[:120]}
        total = res["hits"]["total"]["value"]
        for bucket in res["aggregations"]["h"]["buckets"]:
            if not fields:
                items = [("(tum belgeler)", bucket["doc_count"], None)]
            else:
                items = [(g["key"] if not isinstance(g["key"], list)
                          else " / ".join(map(str, g["key"])),
                          g["doc_count"], g.get("c", {}).get("value"))
                         for g in bucket["g"]["buckets"]]
            for key, n, c in items:
                slot = f"{key}@{bucket['key_as_string'][:13]}"
                prev = best.get(slot)
                if prev is None or n > prev[1]:
                    best[slot] = (bucket["key_as_string"], n, c, key)

    peaks = [(ts, key, n, c) for (ts, n, c, key) in best.values()]
    peaks.sort(key=lambda p: -p[2])
    fires = [p for p in peaks
             if p[2] >= value and (card_value is None or (p[3] or 0) >= card_value)]
    return {"total": total, "window": win, "value": value,
            "card_field": card_field, "card_value": card_value,
            "peaks": peaks, "fires": fires, "groups": fields}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rule", help="tek kural (dosya adi, uzantisiz)")
    ap.add_argument("--hours", type=int, default=72, help="geriye kac saat bakilsin")
    ap.add_argument("--top", type=int, default=4, help="kural basina kac tepe gosterilsin")
    args = ap.parse_args()

    password = elastic_password()
    files = sorted(glob.glob(str(LAB / "detection" / "*.json")))
    if args.rule:
        files = [f for f in files if Path(f).stem == args.rule]
        if not files:
            raise SystemExit(f"kural bulunamadi: {args.rule}")

    print(f"\n  ESIK OLCUMU  (son {args.hours} saat)\n" + "  " + "-" * 74)

    for path in files:
        rule = json.loads(Path(path).read_text(encoding="utf-8"))
        if "rule_id" not in rule:
            continue                      # stack rule -- bu script security kurallari icin
        r = measure(rule, password, args.hours)
        name = rule["name"]

        if "error" in r:
            print(f"\n  [HATA] {name}\n         {r['error']}")
            continue

        cond = f">= {r['value']}"
        if r["card_value"]:
            cond += f" ve {r['card_field']} kardinalite >= {r['card_value']}"
        verdict = "ATESLER" if r["fires"] else ("ESIK ALTI" if r["total"] else "ESLESME YOK")

        print(f"\n  {name}")
        print(f"    esik      : {cond}   pencere {r['window']}s   grup {r['groups'] or ['(yok)']}")
        print(f"    eslesen   : {r['total']} olay   |   {verdict}"
              + (f"  ({len(r['fires'])} alarm)" if r["fires"] else ""))
        if r["peaks"]:
            print("    tepeler   :")
            for ts, key, n, c in r["peaks"][:args.top]:
                hit = "<== ATESLER" if (n >= r["value"] and
                                        (r["card_value"] is None or (c or 0) >= r["card_value"])) else ""
                cs = f" card={c}" if c is not None else ""
                print(f"      {ts[11:16]}  {str(key)[:34]:34s} {n:5d}{cs}  {hit}")
            if len(r["peaks"]) > args.top:
                rest = [p[2] for p in r["peaks"][args.top:]]
                print(f"      ... {len(rest)} pencere daha, en yuksegi {max(rest)}")

    print()


if __name__ == "__main__":
    main()
