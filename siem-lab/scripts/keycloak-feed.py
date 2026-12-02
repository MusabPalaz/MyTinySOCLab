#!/usr/bin/env python3
"""
Keycloak besleyici -- kimlik saglayici olaylarini ECS'e cevirip Kafka'ya basar.

NEDEN CEKME (POLL)
Keycloak olaylari disari itmiyor; kendi veritabaninda tutup Admin API'den
sunuyor. Alarm aktaricisiyla ayni desen: checkpoint'ten itibaren oku, donustur,
gonder. Tekrar calismasi zararsiz -- ayni olay iki kez gonderilse bile
Elasticsearch'e ayni _id ile yazilir.

NEDEN ECS TOPIC'I
Olaylar zaten yapili JSON. Donusumu burada yapip 'security-events-ecs'
topic'ine basiyoruz; Logstash o topic'e DOKUNMUYOR (passthrough). CSV
eslemesinden gecirmenin anlami yok.

IKI TUR OLAY, IKI FARKLI ANLAM
  kullanici olaylari  LOGIN, LOGIN_ERROR, LOGOUT, ...  -> event.category: authentication
  yonetim olaylari    CREATE/UPDATE/DELETE ...         -> event.category: iam
Ikincisi SOC icin daha degerlidir: rol verme, istemci sirri degistirme,
kullanici silme. Bir saldirgan iceri girdikten sonra kalicilik icin tam da
bunlari yapar.

Kullanim:
    python scripts/keycloak-feed.py --dry-run
    python scripts/keycloak-feed.py
    python scripts/keycloak-feed.py --since 7d
    python scripts/keycloak-feed.py --status
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
KC = "http://localhost:8080"
STATE = LAB / "var" / "state" / ".keycloak-feed-state.json"
TOPIC = "security-events-ecs"
CONTAINER = "siem-kafka"
BOOTSTRAP = "siem-kafka:29092"

# Keycloak olay tipi -> ECS event.type. event.category hepsinde
# 'authentication'; ECS'te kapali sozluk oldugu icin uydurma deger konmuyor.
KULLANICI_TIPI = {
    "LOGIN": ("success", "start"),
    "LOGIN_ERROR": ("failure", "start"),
    "LOGOUT": ("success", "end"),
    "LOGOUT_ERROR": ("failure", "end"),
    "CLIENT_LOGIN": ("success", "start"),
    "CLIENT_LOGIN_ERROR": ("failure", "start"),
    "REFRESH_TOKEN": ("success", "info"),
    "REFRESH_TOKEN_ERROR": ("failure", "info"),
    "CODE_TO_TOKEN": ("success", "info"),
    "CODE_TO_TOKEN_ERROR": ("failure", "info"),
    "UPDATE_PASSWORD": ("success", "change"),
    "UPDATE_PASSWORD_ERROR": ("failure", "change"),
    "REMOVE_TOTP": ("success", "change"),
    "UPDATE_TOTP": ("success", "change"),
    "USER_DISABLED_BY_TEMPORARY_LOCKOUT": ("failure", "info"),
    "REGISTER": ("success", "creation"),
}
# Yonetim olaylari: operationType -> ECS event.type
YONETIM_TIPI = {"CREATE": "creation", "UPDATE": "change",
                "DELETE": "deletion", "ACTION": "info"}


def env() -> dict[str, str]:
    return {k: v.strip() for k, v in
            (l.split("=", 1) for l in (LAB / ".env").read_text(encoding="utf-8").splitlines()
             if "=" in l and not l.lstrip().startswith("#"))}


def token(e: dict) -> str:
    """Servis hesabiyla token. Yonetici parolasi KULLANILMIYOR."""
    data = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": e["KEYCLOAK_CLIENT_ID"],
        "client_secret": e["KEYCLOAK_CLIENT_SECRET"]}).encode()
    req = urllib.request.Request(
        f"{KC}/realms/{e['KEYCLOAK_REALM']}/protocol/openid-connect/token",
        data=data, headers={"Content-Type": "application/x-www-form-urlencoded"})
    return json.load(urllib.request.urlopen(req))["access_token"]


def cek(tok: str, realm: str, yol: str, gun: int) -> list[dict]:
    tarih = (datetime.now(timezone.utc) - timedelta(days=gun)).strftime("%Y-%m-%d")
    req = urllib.request.Request(
        f"{KC}/admin/realms/{realm}/{yol}?dateFrom={tarih}&max=1000",
        headers={"Authorization": f"Bearer {tok}"})
    try:
        return json.load(urllib.request.urlopen(req))
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{yol} okunamadi: HTTP {e.code} {e.read().decode()[:200]}")


def ecs_kullanici(o: dict, realm: str) -> dict:
    det = o.get("details") or {}
    outcome, etype = KULLANICI_TIPI.get(o["type"], ("unknown", "info"))
    d = {
        "@timestamp": datetime.fromtimestamp(o["time"] / 1000, timezone.utc)
                              .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "event": {
            "kind": "event",
            "category": "authentication",
            "type": etype,
            "outcome": outcome,
            # event.code portable kimlik: kural yazarken bunu kullan.
            # event.action serbest metindir, surumle degisebilir.
            "code": o["type"],
            "action": o["type"].lower(),
            "dataset": "security.keycloak",
            "module": "keycloak",
            "provider": realm,
        },
        "observer": {"vendor": "Keycloak", "product": "KEYCLOAK", "type": "idp"},
        "ecs": {"version": "8.11.0"},
    }
    if o.get("ipAddress"):
        d["source"] = {"ip": o["ipAddress"]}
    kadi = det.get("username")
    if kadi or o.get("userId"):
        d["user"] = {k: v for k, v in
                     (("name", kadi), ("id", o.get("userId"))) if v}
    if o.get("clientId"):
        d["service"] = {"name": o["clientId"]}
    if o.get("error"):
        d["error"] = {"code": o["error"], "message": o["error"]}
    if det:
        d["keycloak"] = {"details": det}
    d["message"] = (f"{o['type']} kullanici={kadi or '-'} "
                    f"istemci={o.get('clientId', '-')} hata={o.get('error', '-')}")
    return d


def ecs_yonetim(o: dict, realm: str) -> dict:
    auth = o.get("authDetails") or {}
    d = {
        "@timestamp": datetime.fromtimestamp(o["time"] / 1000, timezone.utc)
                              .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "event": {
            "kind": "event",
            # Kimlik/yetki degisiklikleri ECS'te 'iam' kategorisine girer.
            "category": "iam",
            "type": YONETIM_TIPI.get(o.get("operationType"), "info"),
            "outcome": "success",
            "code": f"{o.get('operationType')}_{o.get('resourceType')}",
            "action": f"{o.get('operationType', '')}_{o.get('resourceType', '')}".lower(),
            "dataset": "security.keycloak",
            "module": "keycloak",
            "provider": realm,
        },
        "observer": {"vendor": "Keycloak", "product": "KEYCLOAK", "type": "idp"},
        "ecs": {"version": "8.11.0"},
        "message": (f"{o.get('operationType')} {o.get('resourceType')} "
                    f"{o.get('resourcePath', '')}"),
    }
    if auth.get("ipAddress"):
        d["source"] = {"ip": auth["ipAddress"]}
    if auth.get("userId"):
        d["user"] = {"id": auth["userId"]}
    d["keycloak"] = {"resource_path": o.get("resourcePath"),
                     "resource_type": o.get("resourceType"),
                     "operation": o.get("operationType")}
    if o.get("representation"):
        # adminEventsDetailsEnabled acikken degisikligin govdesi gelir --
        # "neyi neye cevirdi" sorusunun cevabi burada.
        d["keycloak"]["representation"] = str(o["representation"])[:4000]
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
        ["docker", "exec", "-i", CONTAINER, "/opt/kafka/bin/kafka-console-producer.sh",
         "--bootstrap-server", BOOTSTRAP, "--topic", TOPIC],
        input=veri.encode("utf-8"), capture_output=True)
    if p.returncode != 0:
        raise SystemExit("Kafka'ya yazilamadi: " + p.stderr.decode()[-300:])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--since", default="", help="ornek: 7d")
    ap.add_argument("--status", action="store_true")
    args = ap.parse_args()

    s = durum()
    if args.status:
        print(f"\n  son olay   : {s.get('last_ms', '-')}")
        print(f"  gonderilen : {s.get('sent_total', 0)}")
        print(f"  son calisma: {s.get('last_run', '-')}\n")
        return

    e = env()
    if not e.get("KEYCLOAK_CLIENT_SECRET"):
        raise SystemExit("KEYCLOAK_CLIENT_SECRET bos -- once keycloak-setup.py calistir")
    realm = e["KEYCLOAK_REALM"]
    tok = token(e)

    gun = int(args.since.rstrip("d")) if args.since else 1
    esik = 0 if args.since else s.get("last_ms", 0)

    # Keycloak dateFrom'u GUN hassasiyetinde; ince filtreyi burada yapiyoruz.
    ham_k = [o for o in cek(tok, realm, "events", gun) if o["time"] > esik]
    ham_y = [o for o in cek(tok, realm, "admin-events", gun) if o["time"] > esik]

    belgeler = ([ecs_kullanici(o, realm) for o in ham_k]
                + [ecs_yonetim(o, realm) for o in ham_y])
    if not belgeler:
        print(f"[keycloak] yeni olay yok  (esik: {esik})")
        return
    belgeler.sort(key=lambda d: d["@timestamp"])

    print(f"[keycloak] {len(ham_k)} kullanici + {len(ham_y)} yonetim olayi")
    if args.dry_run:
        for b in belgeler[:5]:
            print("   " + json.dumps({k: b[k] for k in ("@timestamp", "event", "user", "source")
                                      if k in b}, ensure_ascii=False)[:190])
        print(f"   ... toplam {len(belgeler)} belge (DRY RUN, gonderilmedi)")
        return

    kafkaya(belgeler)
    s["last_ms"] = max([o["time"] for o in ham_k + ham_y])
    s["sent_total"] = s.get("sent_total", 0) + len(belgeler)
    s["last_run"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    kaydet(s)
    print(f"[keycloak] {len(belgeler)} belge Kafka'ya gonderildi")


if __name__ == "__main__":
    main()
