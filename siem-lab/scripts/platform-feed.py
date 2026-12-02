#!/usr/bin/env python3
"""
Platform besleyici -- SIEM'in KENDI konteyner loglarini ECS'e cevirip Kafka'ya basar.

NEDEN GEREKLI
Bir SIEM herkesi izler ama kendisini izlemez. Kibana'ya kim giris denedi,
Elasticsearch ne zaman hata verdi, Logstash boru hatti ne zaman koptu --
bunlarin hicbiri simdiye kadar SIEM'e girmiyordu.

ELASTIC'IN KENDI DENETIM LOGU NEDEN YOK
xpack.security.audit Platinum lisans istiyor; Basic'te dosya bile olusmuyor.
Konteyner stdout'u elimizdeki tek kaynak. Test edildi:

    Kibana arayuzunden basarisiz giris  -> stdout'a ERROR olarak DUSER
    ES API'sine dogrudan kimlik hatasi  -> HICBIR YERE dusmez (3 deneme, 0 satir)

Ikincisi bilinen bir kor noktadir. Bu script onu kapatmaz, sadece kapatilabilir
olani toplar.

NEDEN HEPSINI ALMIYORUZ
Kibana saatte ~1900 satir yaziyor ve bunun ~1870'i kendi kurallarimizin
"calisiyorum / bittim" kaydi. Gunde ~45 bin satir gurultu. Bu kayitlar
KAYBOLMUYOR: Kibana zaten .kibana-event-log-* indeksinde yapili halde tutuyor
(saatte 4669 kayit, event.provider=securitySolution.ruleExecution). Yani
stdout kopyasini dusurmek veri kaybi degil, tekrar temizligi.

  TUTULAN   WARN / ERROR / FATAL  (her logger)
  TUTULAN   guvenlik ve kimlik dogrulama loggerlari (INFO olsa bile)
  DUSEN     securitySolution.ruleExecution  -> .kibana-event-log-* icinde var
  DUSEN     org.keycloak.events             -> logs-keycloak-* icinde var

Kullanim:
    python scripts/platform-feed.py --dry-run
    python scripts/platform-feed.py
    python scripts/platform-feed.py --since 2h
    python scripts/platform-feed.py --status
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
STATE = LAB / "var" / "state" / ".platform-feed-state.json"
TOPIC = "security-events-ecs"
KAFKA = "siem-kafka"
BOOTSTRAP = "siem-kafka:29092"

KONTEYNERLER = ["siem-kibana", "siem-elasticsearch", "siem-logstash",
                "siem-kafka", "siem-keycloak"]

# Gurultu: baska bir indekste ZATEN yapili halde duran kayitlar.
ELENEN_LOGGER = ("securitySolution.ruleExecution", "org.keycloak.events")
TUTULAN_SEVIYE = {"WARN", "WARNING", "ERROR", "FATAL", "SEVERE"}
# Guvenlik loggerlari seviyesi ne olursa olsun tutulur -- asil aradigimiz bu.
GUVENLIK_IZI = ("security", "authentication", "authc", "authz")

# --- konteyner basina satir bicimi -------------------------------------------
# Kibana : [2026-09-07T18:18:59.609+00:00][ERROR][plugins.security.auth] mesaj
KIBANA = re.compile(r"^\[(?P<ts>[^\]]+)\]\[(?P<lvl>[A-Z]+)\s*\]\[(?P<log>[^\]]+)\]\s*(?P<msg>.*)$")
# Logstash: [2026-09-07T18:51:38,393][INFO ][org.apache...][pipeline] mesaj
LOGSTASH = re.compile(r"^\[(?P<ts>[\d\-T:,\.]+)\]\[(?P<lvl>[A-Z]+)\s*\]\[(?P<log>[^\]]+)\](?P<msg>.*)$")
# Kafka   : [2026-09-07 18:47:07,723] INFO [Component] mesaj
KAFKA_RE = re.compile(r"^\[(?P<ts>[\d\-\s:,]+)\]\s+(?P<lvl>[A-Z]+)\s+(?P<msg>.*)$")
# Keycloak: 2026-09-07 18:59:13,487 WARN  [org.keycloak.events] (thread) mesaj
KEYCLOAK = re.compile(r"^(?P<ts>[\d\-]+\s[\d:,]+)\s+(?P<lvl>[A-Z]+)\s+\[(?P<log>[^\]]+)\]\s*(?P<msg>.*)$")

# Kibana'nin basarisiz giris satirindan kullanici adini cikar
KULLANICI = re.compile(r"unable to authenticate user \[([^\]]+)\]")


def zaman(ham: str) -> str | None:
    """Farkli bicimlerdeki zamani ISO-8601 UTC'ye cevirir."""
    ham = ham.strip().replace(",", ".")
    for bicim in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S.%f",
                  "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            d = datetime.strptime(ham, bicim)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        except ValueError:
            continue
    return None


def ayristir(konteyner: str, satir: str) -> dict | None:
    """Bir log satirini {ts, lvl, logger, msg} sozlugune cevirir."""
    if konteyner == "siem-elasticsearch" and satir.startswith("{"):
        try:
            j = json.loads(satir)
        except json.JSONDecodeError:
            return None
        return {"ts": zaman(j.get("@timestamp", "")), "lvl": j.get("log.level", "INFO"),
                "logger": j.get("log.logger", j.get("event.dataset", "")), "msg": j.get("message", "")}

    for desen in (KIBANA, LOGSTASH, KEYCLOAK, KAFKA_RE):
        m = desen.match(satir)
        if m:
            g = m.groupdict()
            return {"ts": zaman(g["ts"]), "lvl": g["lvl"],
                    "logger": g.get("log", ""), "msg": g.get("msg", "").strip()}
    return None


def tutulsun_mu(p: dict) -> bool:
    logger = (p.get("logger") or "").lower()
    if any(e.lower() in logger for e in ELENEN_LOGGER):
        return False
    if p["lvl"].upper() in TUTULAN_SEVIYE:
        return True
    return any(k in logger for k in GUVENLIK_IZI)


def ecs(konteyner: str, p: dict, ham: str) -> dict:
    d = {
        "@timestamp": p["ts"],
        "event": {"kind": "event", "dataset": "security.platform",
                  "module": "platform", "provider": konteyner},
        "log": {"level": p["lvl"].lower(), "logger": p.get("logger") or ""},
        "service": {"name": konteyner, "type": "siem"},
        "container": {"name": konteyner},
        "observer": {"vendor": "siem-lab", "product": "PLATFORM", "type": "siem"},
        "ecs": {"version": "8.11.0"},
        "message": p["msg"][:8000],
    }
    if p["lvl"].upper() in ("ERROR", "FATAL", "SEVERE"):
        d["event"]["type"] = "error"

    # Kimlik dogrulama izi -- bu kaynagin varlik sebebi
    logger = (p.get("logger") or "").lower()
    if any(k in logger for k in GUVENLIK_IZI):
        d["event"]["category"] = "authentication"
        m = KULLANICI.search(p["msg"])
        if m:
            d["user"] = {"name": m.group(1)}
            d["event"]["outcome"] = "failure"
            d["event"]["type"] = "start"
            d["event"]["code"] = "KIBANA_LOGIN_FAILED"
        elif "failed" in p["msg"].lower():
            d["event"]["outcome"] = "failure"
        else:
            d["event"]["outcome"] = "unknown"
    d["event"].setdefault("original_line", ham[:1024])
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
        print(f"\n  son satir  : {s.get('last_ts', '-')}")
        print(f"  gonderilen : {s.get('sent_total', 0)}")
        print(f"  son calisma: {s.get('last_run', '-')}\n")
        return

    # docker logs --since: checkpoint varsa oradan, yoksa son 15 dakika.
    since = args.since or (s.get("last_ts") or "15m")
    esik = s.get("last_ts", "") if not args.since else ""

    belgeler, okunan, elenen = [], 0, 0
    for k in KONTEYNERLER:
        r = subprocess.run(["docker", "logs", k, "--since", since],
                           capture_output=True)
        if r.returncode != 0:
            print(f"  {k}: okunamadi ({r.stderr.decode()[:80]})")
            continue
        for ham in (r.stdout + r.stderr).decode("utf-8", "replace").splitlines():
            if not ham.strip():
                continue
            okunan += 1
            p = ayristir(k, ham)
            if not p or not p["ts"]:
                continue
            if not tutulsun_mu(p):
                elenen += 1
                continue
            # Ayni satiri iki kez gondermemek icin checkpoint'ten eski olani at
            if esik and p["ts"] <= esik:
                continue
            belgeler.append(ecs(k, p, ham))

    print(f"[platform] okunan={okunan}  elenen={elenen}  gonderilecek={len(belgeler)}")
    if not belgeler:
        return
    belgeler.sort(key=lambda d: d["@timestamp"])

    if args.dry_run:
        for b in belgeler[:6]:
            print(f"   {b['@timestamp']}  {b['service']['name']:20s} "
                  f"{b['log']['level']:6s} {b['message'][:70]}")
        print(f"   ... toplam {len(belgeler)} belge (DRY RUN)")
        return

    kafkaya(belgeler)
    s["last_ts"] = belgeler[-1]["@timestamp"]
    s["sent_total"] = s.get("sent_total", 0) + len(belgeler)
    s["last_run"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    kaydet(s)
    print(f"[platform] {len(belgeler)} belge Kafka'ya gonderildi")


if __name__ == "__main__":
    main()
