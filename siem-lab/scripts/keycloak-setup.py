#!/usr/bin/env python3
"""
Keycloak kurulumu -- realm, olay kaydi, OIDC istemcisi ve lab kullanicilari.

NE KURUYOR
  1. 'blackticket' realm'i
  2. OLAY KAYDINI ACAR  <- en kritik adim, asagiya bak
  3. black-ticket       : Black Ticket'in SSO ile baglanacagi OIDC istemcisi
  4. siem-log-reader    : olaylari cekmek icin servis hesabi (view-events)
  5. Birkac lab kullanicisi -- giris denemesi uretebilmek icin

OLAY KAYDI NEDEN AYRI BIR ADIM
Keycloak'ta olay kaydi VARSAYILAN OLARAK KAPALIDIR. Acilmazsa
/admin/realms/{realm}/events ucu bos dizi doner -- hata degil, bos. Yani
entegrasyon "calisiyor" gorunur ama SIEM'e hicbir sey akmaz. Bu labda daha
once gordugumuz sessiz bosluk turudur; o yuzden kurulumun parcasi yapildi.

  eventsEnabled            kullanici olaylari (LOGIN, LOGIN_ERROR, LOGOUT...)
  adminEventsEnabled       yonetim olaylari (rol verme, istemci degisikligi)
  adminEventsDetailsEnabled  degisikligin GOVDESINI de kaydeder -- "kim neyi
                           neye cevirdi" sorusunun cevabi burada

Kullanim:
    python scripts/keycloak-setup.py            # kur
    python scripts/keycloak-setup.py --show     # mevcut durumu goster
"""
from __future__ import annotations

import argparse
import json
import secrets
import string
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
KC = "http://localhost:8080"

# Lab kullanicilari. Gercek isim degil, senaryo uretmek icin.
#
# E-POSTA ALAN ADI TESADUFI DEGIL.
# Black Ticket'in "organisation domain" politikasi var: adresi kilitli alan
# adinin disinda kalan kullaniciyi dizin dogrulasa bile REDDEDIYOR --
#   "Your address is outside the organisation domain @blackticket.local."
# Bu yuzden alan adi .env'deki KEYCLOAK_EMAIL_DOMAIN'den gelir ve Black
# Ticket'taki ayarla AYNI olmalidir. Degistirirsen iki tarafi birden degistir.
LAB_KULLANICILARI = [
    ("mehmet.celik", "Mehmet", "Celik"),
    ("fatma.demir", "Fatma", "Demir"),
    ("exec.ceo", "Ahmet", "Yilmaz"),
    ("svc_backup", "Servis", "Yedekleme"),
]


def env_oku() -> dict[str, str]:
    return {k: v.strip() for k, v in
            (l.split("=", 1) for l in (LAB / ".env").read_text(encoding="utf-8").splitlines()
             if "=" in l and not l.lstrip().startswith("#"))}


def env_yaz(anahtar: str, deger: str) -> None:
    p = LAB / ".env"
    satirlar = p.read_text(encoding="utf-8").splitlines()
    for i, l in enumerate(satirlar):
        if l.startswith(anahtar + "="):
            satirlar[i] = f"{anahtar}={deger}"
            break
    else:
        satirlar.append(f"{anahtar}={deger}")
    p.write_text("\n".join(satirlar) + "\n", encoding="utf-8")


def token(env: dict) -> str:
    data = urllib.parse.urlencode({
        "grant_type": "password", "client_id": "admin-cli",
        "username": env["KEYCLOAK_ADMIN"], "password": env["KEYCLOAK_ADMIN_PASSWORD"]}).encode()
    req = urllib.request.Request(
        f"{KC}/realms/master/protocol/openid-connect/token", data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    return json.load(urllib.request.urlopen(req))["access_token"]


def api(tok: str, method: str, path: str, body=None) -> tuple[bool, object]:
    req = urllib.request.Request(
        KC + path, data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
        method=method)
    try:
        r = urllib.request.urlopen(req)
        raw = r.read().decode()
        return True, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code} {e.read().decode()[:200]}"
    except Exception as e:
        return False, str(e)[:200]


def kur() -> None:
    env = env_oku()
    realm = env["KEYCLOAK_REALM"]
    tok = token(env)

    # --- 1) realm -------------------------------------------------------------
    ok, _ = api(tok, "POST", "/admin/realms", {
        "realm": realm, "enabled": True, "displayName": "Black Ticket SSO",
        # Basarisiz giris sonrasi hesabi kilitle -- brute force olaylari
        # uretmek icin ve gercekci oldugu icin acik.
        "bruteForceProtected": True, "failureFactor": 5,
    })
    print(f"  realm {realm:24s} {'olusturuldu' if ok else 'zaten var'}")

    # --- 2) OLAY KAYDI --------------------------------------------------------
    ok, res = api(tok, "PUT", f"/admin/realms/{realm}/events/config", {
        "eventsEnabled": True,
        "eventsExpiration": 604800,          # 7 gun -- SIEM'e aktarilana kadar yeter
        "enabledEventTypes": [],             # bos = HEPSI
        "adminEventsEnabled": True,
        "adminEventsDetailsEnabled": True,
    })
    print(f"  olay kaydi                     {'ACIK' if ok else res}")

    # --- 3) Black Ticket OIDC istemcisi ---------------------------------------
    ok, _ = api(tok, "POST", f"/admin/realms/{realm}/clients", {
        "clientId": "black-ticket", "name": "Black Ticket",
        "enabled": True, "protocol": "openid-connect",
        "publicClient": False, "standardFlowEnabled": True,
        "redirectUris": ["http://localhost:5173/*", "http://localhost:3000/*"],
        "webOrigins": ["http://localhost:5173"],
    })
    print(f"  istemci black-ticket           {'olusturuldu' if ok else 'zaten var'}")

    # --- 4) olay okuyucu servis hesabi ----------------------------------------
    # Kendi kullanicisi olmayan, sadece olay okuyabilen bir kimlik. SIEM
    # yoneticinin parolasiyla baglanmamali: parola degisince akis durur ve
    # yonetici yetkisi olay okumaktan cok fazlasini icerir.
    ok, _ = api(tok, "POST", f"/admin/realms/{realm}/clients", {
        "clientId": env["KEYCLOAK_CLIENT_ID"], "name": "SIEM Log Reader",
        "enabled": True, "protocol": "openid-connect",
        "publicClient": False, "serviceAccountsEnabled": True,
        "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
    })
    print(f"  istemci {env['KEYCLOAK_CLIENT_ID']:22s} {'olusturuldu' if ok else 'zaten var'}")

    ok, clients = api(tok, "GET", f"/admin/realms/{realm}/clients?clientId={env['KEYCLOAK_CLIENT_ID']}")
    okuyucu = clients[0]
    ok, sirr = api(tok, "GET", f"/admin/realms/{realm}/clients/{okuyucu['id']}/client-secret")
    env_yaz("KEYCLOAK_CLIENT_SECRET", sirr["value"])
    print(f"  istemci sirri                  .env'e yazildi")

    # view-events rolu 'realm-management' istemcisinin altinda durur
    ok, sa = api(tok, "GET", f"/admin/realms/{realm}/clients/{okuyucu['id']}/service-account-user")
    ok, rm = api(tok, "GET", f"/admin/realms/{realm}/clients?clientId=realm-management")
    ok, roller = api(tok, "GET", f"/admin/realms/{realm}/users/{sa['id']}/role-mappings/clients/{rm[0]['id']}/available")
    istenen = [r for r in roller if r["name"] in ("view-events", "view-realm", "view-users")]
    if istenen:
        api(tok, "POST",
            f"/admin/realms/{realm}/users/{sa['id']}/role-mappings/clients/{rm[0]['id']}", istenen)
    print(f"  servis hesabi rolleri          {', '.join(r['name'] for r in istenen) or 'zaten atanmis'}")

    # --- 5) lab kullanicilari -------------------------------------------------
    parola = env.get("KEYCLOAK_TEST_PASSWORD") or (
        "Lab-" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16)))
    env_yaz("KEYCLOAK_TEST_PASSWORD", parola)
    alan = env.get("KEYCLOAK_EMAIL_DOMAIN", "blackticket.local")
    for kadi, ad, soyad in LAB_KULLANICILARI:
        eposta = f"{kadi.replace('_', '.')}@{alan}"
        ok, _ = api(tok, "POST", f"/admin/realms/{realm}/users", {
            "username": kadi, "firstName": ad, "lastName": soyad, "email": eposta,
            "enabled": True, "emailVerified": True,
            "credentials": [{"type": "password", "value": parola, "temporary": False}],
        })
        print(f"  kullanici {kadi:22s} {'olusturuldu' if ok else 'zaten var'}")

    print(f"\n  Yonetim arayuzu : {KC}/admin  ({env['KEYCLOAK_ADMIN']})")
    print(f"  Lab parolasi    : .env -> KEYCLOAK_TEST_PASSWORD")


def goster() -> None:
    env = env_oku()
    realm = env["KEYCLOAK_REALM"]
    tok = token(env)
    ok, cfg = api(tok, "GET", f"/admin/realms/{realm}/events/config")
    print(f"\n  olay kaydi        : {'ACIK' if cfg.get('eventsEnabled') else 'KAPALI'}")
    print(f"  yonetim olaylari  : {'ACIK' if cfg.get('adminEventsEnabled') else 'KAPALI'}")
    print(f"  saklama           : {cfg.get('eventsExpiration', 0) // 86400} gun")
    ok, ev = api(tok, "GET", f"/admin/realms/{realm}/events?max=5")
    print(f"  bekleyen olay     : {len(ev) if ok else ev}")
    ok, kul = api(tok, "GET", f"/admin/realms/{realm}/users?max=50")
    print(f"  kullanici         : {len(kul) if ok else kul}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args()
    goster() if args.show else kur()


if __name__ == "__main__":
    main()
