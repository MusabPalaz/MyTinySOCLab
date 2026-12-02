#!/usr/bin/env python3
"""
Alarm aktarici -- Elastic Security alarmlarini Black Ticket'a gonderir.

NEDEN SCRIPT, NEDEN CONNECTOR DEGIL
Kibana'nin Webhook connector'u Gold lisans istiyor; bu kurulum Basic. Basic'te
sadece 'Index' ve 'Server log' action'lari var. Bu yuzden alarmlari Kibana
gondermiyor -- biz .alerts-security.alerts-* indeksinden okuyup Black Ticket'in
ingest API'sine POST ediyoruz. Ayni sonuc, lisans engeline takilmadan.

IDEMPOTENT
Black Ticket (source, externalId) ciftinde tekilligi kendisi sagliyor. externalId
olarak alarmin Elasticsearch _id'sini kullaniyoruz; ayni alarm iki kez
gonderilse de tek ticket acilir. Bu sayede checkpoint kaybolsa bile tekrar
gondermek zararsizdir.

CHECKPOINT
Son islenen alarm zamani state dosyasinda tutulur. Script gecikirse veya bir tur
kacarsa aradaki alarmlar bir sonraki turda gonderilir.

Kullanim:
    python scripts/alert-forwarder.py --dry-run
    python scripts/alert-forwarder.py
    python scripts/alert-forwarder.py --since 24h    # checkpoint'i yok say
    python scripts/alert-forwarder.py --status
"""
from __future__ import annotations

import argparse
import base64
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
STATE = LAB / "var" / "state" / ".alert-forwarder-state.json"
ALERTS_INDEX = ".internal.alerts-security.alerts-default-*"
SOURCE_NAME = "Elastic SIEM"

# -----------------------------------------------------------------------------
#  Gruplama alani -> Black Ticket observable tipi
# -----------------------------------------------------------------------------
#  Threshold alarmlarinda asil kanit ust seviyede degil,
#  kibana.alert.threshold_result.terms icinde durur: hangi alan hangi degerle
#  esigi asti. Observable'lari oradan cikariyoruz.
OBSERVABLE_TYPES = {
    "source.ip": "IP",
    "destination.ip": "IP",
    "host.ip": "IP",
    "host.name": "HOSTNAME",
    "user.name": "USERNAME",
    "url.domain": "DOMAIN",
    "dns.question.name": "DOMAIN",
    "url.original": "URL",
    "process.hash.sha256": "HASH_SHA256",
    "process.hash.md5": "HASH_MD5",
    "file.name": "FILENAME",
}

# -----------------------------------------------------------------------------
#  Kural -> Black Ticket kategori slug'i
# -----------------------------------------------------------------------------
#  Slug'lar hedef sistemin seed'inden geliyor. Bilinmeyen slug gonderilirse
#  kategori sessizce bos kalir, o yuzden burada acikca esliyoruz.
CATEGORY_BY_KIND = {
    "ransomware": "ransomware",
    "anti-forensics": "malware",
    "tool-detection": "malware",
    "lolbin": "malware",
    "tampering": "malware",
    "cryptojacking": "malware",
    "insider-risk": "insider-threat",
    "dlp": "data-exfiltration",
    "slow-burn": "data-exfiltration",
    "identity": "account-compromise",
    "active-directory": "account-compromise",
    "availability": "dos",
    "web": "vulnerability",
}
CATEGORY_BY_TACTIC = {
    "credential-access": "account-compromise",
    "exfiltration": "data-exfiltration",
    "defense-evasion": "malware",
    "persistence": "malware",
    "execution": "malware",
    "privilege-escalation": "malware",
    "command-and-control": "malware",
    "impact": "ransomware",
    "initial-access": "phishing",
    "discovery": "other",
}


def env(key: str) -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f".env icinde {key} yok")


def es_search(body: dict) -> dict:
    auth = "Basic " + base64.b64encode(f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()
    req = urllib.request.Request(
        f"http://localhost:9200/{ALERTS_INDEX}/_search",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": auth})
    return json.load(urllib.request.urlopen(req))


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


# -----------------------------------------------------------------------------
#  Alarm -> ticket yuku
# -----------------------------------------------------------------------------
def build_payload(hit: dict) -> dict:
    src = hit["_source"]
    rule = src.get("kibana.alert.rule.name", "Elastic alert")
    tags = src.get("kibana.alert.rule.tags", []) or []
    threshold = src.get("kibana.alert.threshold_result", {}) or {}
    terms = threshold.get("terms", []) or []

    # --- observable'lar: once gruplama terimleri, sonra ust seviye ECS alanlari
    observables, seen = [], set()

    def add(field: str, value) -> None:
        otype = OBSERVABLE_TYPES.get(field)
        if not otype or value in (None, "", "-"):
            return
        key = (otype, str(value))
        if key in seen:
            return
        seen.add(key)
        observables.append({"type": otype, "value": str(value),
                            "description": f"alarm alani: {field}"})

    for term in terms:
        add(term.get("field", ""), term.get("value"))
    for field in OBSERVABLE_TYPES:
        if field in src:
            add(field, src[field])

    # --- MITRE: alt teknik + ust teknik birlikte
    #     Hedef katalogda alt teknik yoksa ust teknik tutunur; ikisini de
    #     gonderdigimiz icin etiket tamamen kaybolmuyor.
    mitre, seen_m = [], set()
    for threat in src.get("kibana.alert.rule.threat", []) or []:
        for technique in threat.get("technique", []) or []:
            for tid in [technique.get("id")] + [
                    st.get("id") for st in technique.get("subtechnique", []) or []]:
                if tid and tid not in seen_m:
                    seen_m.add(tid)
                    mitre.append(tid)

    # --- kategori: once kind:, sonra tactic: etiketinden
    category = None
    for tag in tags:
        if tag.startswith("kind:"):
            category = CATEGORY_BY_KIND.get(tag[5:])
        if category:
            break
    if not category:
        for tag in tags:
            if tag.startswith("tactic:"):
                category = CATEGORY_BY_TACTIC.get(tag[7:])
            if category:
                break

    # --- aciklama: kuralin ozeti + esigi asan grup + Kibana baglantisi
    group = ", ".join(f"{t.get('field')}={t.get('value')}" for t in terms) or "-"
    alert_id = hit["_id"]
    parts = [
        src.get("kibana.alert.rule.description", ""),
        "",
        f"Esigi asan grup : {group}",
        f"Olay sayisi     : {threshold.get('count', '-')}",
        f"Risk skoru      : {src.get('kibana.alert.risk_score', '-')}",
        f"Alarm id        : {alert_id}",
        "",
        "Kibana'da ac:",
        f"http://localhost:5601/app/security/alerts?query=(language:kuery,query:'_id:{alert_id}')",
    ]

    return {
        "externalId": alert_id,
        "source": SOURCE_NAME,
        "title": rule[:300],
        "description": "\n".join(parts)[:20_000],
        "severity": str(src.get("kibana.alert.severity", "low")).upper(),
        **({"category": category} if category else {}),
        "occurredAt": src.get("@timestamp"),
        **({"observables": observables[:200]} if observables else {}),
        **({"mitre": mitre[:50]} if mitre else {}),
        "raw": {k: v for k, v in src.items() if k.startswith(("kibana.alert.rule", "@timestamp"))},
    }


def post_ticket(payload: dict, base_url: str, key: str) -> tuple[bool, str]:
    req = urllib.request.Request(
        f"{base_url}/ingest/alerts",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key},
        method="POST")
    try:
        res = json.load(urllib.request.urlopen(req))
        mark = "tekrar" if res.get("duplicate") else "yeni"
        dropped = res.get("droppedTechniques") or []
        extra = f"  (dusen MITRE: {', '.join(dropped)})" if dropped else ""
        return True, f"{mark:6s} {res.get('status', '?'):4s} {res.get('id', '')[:8]}{extra}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code} {e.read().decode()[:180]}"
    except Exception as e:                                   # baglanti hatasi
        return False, str(e)[:180]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--since", default="", help="checkpoint yerine bu araligi kullan (ornek: 24h)")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--limit", type=int, default=200)
    args = ap.parse_args()

    state = load_state()
    if args.status:
        print(f"\n  son alarm : {state.get('last_ts', '-')}")
        print(f"  gonderilen: {state.get('sent_total', 0)}")
        print(f"  son calisma: {state.get('last_run', '-')}\n")
        return

    since = args.since or state.get("last_ts")
    rng = {"gt": since} if since and not args.since else {"gte": f"now-{args.since or '1h'}"}

    result = es_search({
        "size": args.limit,
        "query": {"bool": {"filter": [
            {"range": {"@timestamp": rng}},
            # Kapanan (recovered) alarmlar icin ticket acmiyoruz; sadece acilis.
            {"bool": {"must_not": [{"term": {"kibana.alert.status": "recovered"}}]}},
        ]}},
        "sort": [{"@timestamp": "asc"}],
    })
    hits = result["hits"]["hits"]
    if not hits:
        print(f"[forwarder] yeni alarm yok  (baslangic: {since or args.since or '1h'})")
        return

    print(f"[forwarder] {len(hits)} alarm  ->  Black Ticket")
    base_url, key = env("BLACK_TICKET_URL"), env("BLACK_TICKET_API_KEY")
    sent = failed = 0

    for hit in hits:
        payload = build_payload(hit)
        label = f"  {payload['severity']:8s} {payload['title'][:46]:46s}"
        if args.dry_run:
            print(label + "  DRY RUN")
            print("      " + json.dumps(
                {k: payload[k] for k in ("externalId", "category", "mitre", "observables")
                 if k in payload}, ensure_ascii=False)[:200])
            continue
        ok, info = post_ticket(payload, base_url, key)
        print(f"{label}  {info}")
        if ok:
            sent += 1
            state["last_ts"] = hit["_source"]["@timestamp"]
        else:
            failed += 1
            break                       # sirayi bozmamak icin ilk hatada dur

    if args.dry_run:
        return

    state["sent_total"] = state.get("sent_total", 0) + sent
    state["last_run"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    save_state(state)
    print(f"\n[forwarder] gonderilen={sent}  hata={failed}")


if __name__ == "__main__":
    main()
