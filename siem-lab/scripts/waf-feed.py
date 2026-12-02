#!/usr/bin/env python3
"""
WAF besleyici -- ModSecurity denetim kayitlarini ECS'e cevirip Kafka'ya basar.

NEDEN ONEMLI
Labdaki tek GERCEK saldiri kaynagi bu. Digerlerinde saldirilar sentetik
uretilmisti; burada istek gercekten geliyor, OWASP CRS gercekten degerlendiriyor
ve gercekten engelliyor. 'rule.name' alani da uydurma degil -- CRS kural adi.

NE OKUNUYOR
ModSecurity denetim kaydini JSON olarak stdout'a yaziyor; biz 'docker logs'
ile okuyoruz. Platform ve Keycloak besleyicilerindeki desenin aynisi: ek bir
volume, ek bir agent yok.

  RelevantOnly ayari yuzunden sadece 4xx/5xx (404 haric) kaydedilir.
  Yani BU KAYNAK "gecen trafigi" gostermez, guvenlik olayini gosterir.
  Kac istek geldi sorusunun cevabi nginx erisim logunda; burada degil.

ANOMALI PUANI
CRS her eslesen kurala puan verir, esigi gecince engeller. Bir kaydin
"Inbound Anomaly Score Exceeded" mesaji varsa istek ENGELLENMISTIR; tek tek
kural eslesmeleri ise engellemeyi tek basina aciklamaz. Bu yuzden hem
engelleme kararini (is_interrupted) hem toplam puani ayri alanlara yaziyoruz.

Kullanim:
    python scripts/waf-feed.py --dry-run
    python scripts/waf-feed.py
    python scripts/waf-feed.py --since 30m
    python scripts/waf-feed.py --status
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
STATE = LAB / "var" / "state" / ".waf-feed-state.json"
TOPIC = "security-events-ecs"
KAFKA = "siem-kafka"
BOOTSTRAP = "siem-kafka:29092"
KONTEYNER = "siem-waf"

# CRS etiketlerinden okunabilir saldiri turu. Etiketler kural setinin kendi
# sozlugu; ECS'te karsiligi olmadigi icin ayri bir alanda tutuluyor.
#
# SIRA ONEMLI. Bir istek genelde BIRDEN COK etiket tasir: SQLi denemesi ayni
# anda 'attack-generic' de etiketlenir. Sozlukte once gelen kazanir, bu yuzden
# 'attack-generic' EN SONDA -- yoksa spesifik saldirilar "Generic Attack"
# gorunur ve analist neye baktigini anlamaz.
TUR = {
    "attack-sqli": "SQL Injection",
    "attack-xss": "Cross-Site Scripting",
    "attack-rce": "Remote Code Execution",
    "attack-lfi": "Local File Inclusion",
    "attack-rfi": "Remote File Inclusion",
    "attack-injection-php": "PHP Injection",
    "attack-injection-java": "Java Injection",
    "attack-fixation": "Session Fixation",
    "attack-disclosure": "Information Disclosure",
    "attack-protocol": "Protocol Violation",
    "attack-generic": "Generic Attack",     # en sonda: yakalayici (catch-all)
}
PUAN = re.compile(r"Total Score: (\d+)")


def zaman(ham: str) -> str | None:
    """'Wed Sep  9 10:57:40 2026' -> ISO-8601 UTC."""
    try:
        d = datetime.strptime(" ".join(ham.split()), "%a %b %d %H:%M:%S %Y")
        return d.replace(tzinfo=timezone.utc).isoformat(
            timespec="milliseconds").replace("+00:00", "Z")
    except ValueError:
        return None


def ecs(t: dict) -> dict | None:
    ts = zaman(t.get("time_stamp", ""))
    if not ts:
        return None
    istek = t.get("request") or {}
    yanit = t.get("response") or {}
    mesajlar = t.get("messages") or []
    basliklar = {k.lower(): v for k, v in (istek.get("headers") or {}).items()}

    blocked = bool(t.get("is_interrupted"))
    kurallar, etiketler, puan = [], set(), None
    for m in mesajlar:
        ay = m.get("details") or {}
        kid = ay.get("ruleId")
        if kid:
            kurallar.append({"id": kid, "message": m.get("message", "")[:200],
                             "severity": ay.get("severity")})
        etiketler.update(ay.get("tags") or [])
        eslesme = PUAN.search(m.get("message", ""))
        if eslesme:
            puan = int(eslesme.group(1))

    # Engelleme kararini VEREN kural anomali kuralidir; saldirinin ADINI ise
    # ilk somut kural verir. Alarm ekraninda anlamli olan ikincisi.
    somut = next((k for k in kurallar if not k["message"].startswith("Inbound Anomaly")), None)
    tur = next((ad for etiket, ad in TUR.items() if etiket in etiketler), None)

    uri = istek.get("uri", "")
    d = {
        "@timestamp": ts,
        "event": {
            # kind=alert: bu bir tespit, duz bir erisim kaydi degil.
            "kind": "alert",
            "category": "intrusion_detection",
            "type": "denied" if blocked else "info",
            "outcome": "failure" if blocked else "success",
            "action": "blocked" if blocked else "detected",
            "dataset": "security.waf",
            "module": "modsecurity",
            "provider": "OWASP CRS",
            "severity": min((k["severity"] for k in kurallar
                             if isinstance(k.get("severity"), int)), default=None),
        },
        "observer": {"vendor": "OWASP", "product": "MODSECURITY", "type": "waf"},
        "ecs": {"version": "8.11.0"},
        "url": {"original": uri, "path": uri.split("?")[0],
                **({"query": uri.split("?", 1)[1]} if "?" in uri else {})},
        "http": {
            "request": {"method": istek.get("method")},
            "response": {"status_code": yanit.get("http_code")},
        },
        # ALAN ADLARI INGILIZCE, snake_case -- ECS uslubu. Kod ve yorumlar
        # Turkce kalabilir, ama alan adi veriyle birlikte disari cikar:
        # kurallar, dashboard'lar ve bir sonraki analist onu okur.
        "waf": {
            "anomaly_score": puan,
            "rule_count": len(kurallar),
            "rules": kurallar[:10],
            "tags": sorted(etiketler)[:12],
            "attack_type": tur,
            "transaction_id": t.get("unique_id"),
        },
        "message": (f"{'Blocked' if blocked else 'TESPIT'} "
                    f"{istek.get('method')} {uri[:120]} "
                    f"-- {(somut or {}).get('message', 'anomali esigi')[:80]}"),
    }
    if t.get("client_ip"):
        d["source"] = {"ip": t["client_ip"], "port": t.get("client_port")}
    if t.get("host_ip"):
        d["destination"] = {"ip": t["host_ip"], "port": t.get("host_port")}
    if basliklar.get("user-agent"):
        d["user_agent"] = {"original": basliklar["user-agent"]}
    if basliklar.get("host"):
        d.setdefault("url", {})["domain"] = basliklar["host"].split(":")[0]
    if somut:
        # FortiGate IPS olaylariyla ayni alan: kurallar iki kaynakta da calisir.
        d["rule"] = {"id": str(somut["id"]), "name": somut["message"][:120],
                     "ruleset": "OWASP CRS"}
    return d


def durum() -> dict:
    if STATE.exists():
        try:
            return json.loads(STATE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def kaydet(s: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(s, indent=1), encoding="utf-8")


def kafkaya(belgeler: list[dict]) -> None:
    veri = "\n".join(json.dumps(b, ensure_ascii=False) for b in belgeler) + "\n"
    p = subprocess.run(
        ["docker", "exec", "-i", KAFKA, "/opt/kafka/bin/kafka-console-producer.sh",
         "--bootstrap-server", BOOTSTRAP, "--topic", TOPIC],
        input=veri.encode("utf-8"), capture_output=True)
    if p.returncode != 0:
        raise SystemExit("Kafka'ya yazilamadi: " + p.stderr.decode()[-300:])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--since", default="")
    ap.add_argument("--status", action="store_true")
    args = ap.parse_args()

    s = durum()
    if args.status:
        print(f"\n  son olay   : {s.get('last_ts', '-')}")
        print(f"  gonderilen : {s.get('sent_total', 0)}")
        print(f"  son calisma: {s.get('last_run', '-')}\n")
        return

    since = args.since or (s.get("last_ts") or "15m")
    esik = s.get("last_ts", "") if not args.since else ""

    r = subprocess.run(["docker", "logs", KONTEYNER, "--since", since],
                       capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"{KONTEYNER} logu okunamadi: {r.stderr.decode()[:200]}")

    belgeler, okunan = [], 0
    for satir in (r.stdout + r.stderr).decode("utf-8", "replace").splitlines():
        satir = satir.strip()
        if not satir.startswith("{") or '"transaction"' not in satir:
            continue
        okunan += 1
        try:
            t = json.loads(satir)["transaction"]
        except (json.JSONDecodeError, KeyError):
            continue
        b = ecs(t)
        if not b or (esik and b["@timestamp"] <= esik):
            continue
        belgeler.append(b)

    print(f"[waf] denetim kaydi={okunan}  gonderilecek={len(belgeler)}")
    if not belgeler:
        return
    belgeler.sort(key=lambda d: d["@timestamp"])

    if args.dry_run:
        for b in belgeler[:6]:
            print(f"   {b['@timestamp']}  {b['event']['action']:8s} "
                  f"puan={str(b['waf']['anomaly_score']):4s} "
                  f"{str(b['waf']['attack_type']):22s} {b['url']['original'][:50]}")
        print(f"   ... toplam {len(belgeler)} belge (DRY RUN)")
        return

    kafkaya(belgeler)
    s["last_ts"] = belgeler[-1]["@timestamp"]
    s["sent_total"] = s.get("sent_total", 0) + len(belgeler)
    s["last_run"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    kaydet(s)
    print(f"[waf] {len(belgeler)} belge Kafka'ya gonderildi")


if __name__ == "__main__":
    main()
