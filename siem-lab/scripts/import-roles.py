#!/usr/bin/env python3
"""
Rol yukleyici -- SOC rollerini Kibana'ya kurar ve gercekten calistigini test eder.

NEDEN KIBANA API'SI, ELASTICSEARCH DEGIL
Elastic'te yetki iki katmandir: Elasticsearch hangi indekse erisilecegini,
Kibana hangi uygulamanin kullanilacagini soyler. Elasticsearch'un kendi rol
API'si Kibana ozelliklerini bilmez -- sadece onu kullanirsan kullanici veriye
erisir ama ekran acilmaz. Kibana'nin rol API'si ikisini birden yazar.

NEDEN TEST GEREKIYOR
Yetki eksikligi Kibana'da hata olarak degil, BOS EKRAN olarak gorunur.
"Panel bos" ile "yetki yok" ayirt edilemedigi icin rolun ne yapabildigini
acikca denemek gerekir. Bu script her rol icin gecici bir API anahtari uretip
(parolaya gerek kalmadan) izinli ve yasak islemleri tek tek dener.

Kullanim:
    python scripts/import-roles.py            # rolleri kur
    python scripts/import-roles.py --test     # kur + yetkileri dogrula
    python scripts/import-roles.py --show     # kurulu rolleri listele
"""
from __future__ import annotations

import argparse
import base64
import json
import urllib.error
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
ROLES = LAB / "rbac" / "roles"
ES = "http://localhost:9200"
KIBANA = "http://localhost:5601"


def env(key: str) -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f".env icinde {key} yok")


def auth_header() -> str:
    return "Basic " + base64.b64encode(
        f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()


def call(base: str, method: str, path: str, body: dict | None = None,
         auth: str | None = None) -> tuple[bool, dict | str]:
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "kbn-xsrf": "true",
                 "Authorization": auth or auth_header()},
        method=method)
    try:
        raw = urllib.request.urlopen(req).read().decode()
        return True, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        return False, e.read().decode()[:300]
    except Exception as e:
        return False, str(e)[:200]


def roller() -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(ROLES.glob("*.json"))}


def kur() -> None:
    print(f"\n  ROL YUKLEYICI  ({len(roller())} rol)\n")
    for ad, r in roller().items():
        body = {
            "elasticsearch": r["elasticsearch"],
            # spaces: ["*"] -- bu labda tek space var. Gercek kurumda ekip
            # basina space acilip yetki oraya baglanabilir.
            "kibana": [{"base": [], "feature": r["kibana"], "spaces": ["*"]}],
            "metadata": {"managed_by": "siem-lab", "aciklama": r["aciklama"]},
        }
        ok, res = call(KIBANA, "PUT", f"/api/security/role/{ad}", body)
        print(f"    {ad:14s} {'OK' if ok else str(res)[:120]}")
        if ok:
            print(f"                   {r['aciklama']}")


def goster() -> None:
    ok, res = call(ES, "GET", "/_security/role")
    if not ok:
        print(res)
        return
    print(f"\n  {'rol':16s} {'cluster':38s} indeksler")
    print(f"  {'-'*16} {'-'*38} {'-'*40}")
    for ad in sorted(roller()):
        r = res.get(ad)
        if not r:
            print(f"  {ad:16s} KURULU DEGIL")
            continue
        idx = ", ".join(sorted({n for i in r["indices"] for n in i["names"]}))
        print(f"  {ad:16s} {', '.join(r['cluster'])[:38]:38s} {idx[:80]}")


# =============================================================================
#  TEST -- rol gercekten ne yapabiliyor
# =============================================================================
#  Her rol icin o rolun yetkileriyle SINIRLI gecici bir API anahtari uretiliyor.
#  Anahtar, sahibinin yetkilerinin kesisimiyle calisir; elastic superuser
#  oldugu icin kesisim = rolun kendisi olur. Boylece parola olusturmadan,
#  gercek kullanici yaratmadan rolun davranisi olculebiliyor.
# =============================================================================
def test() -> None:
    print("\n  YETKI TESTI\n")
    # DIKKAT -- indeks adlari JOKERSIZ yazilmali.
    # Yetkisiz bir JOKER desen sorgusu hata VERMEZ: Elasticsearch joker'i
    # kullanicinin yetkili oldugu indekslerle esler, kalan bos kume doner ve
    # istek HTTP 200 / count=0 ile biter. Olculdu:
    #     logs-squid-*        -> 200, count=0        (sessizce bos)
    #     logs-squid-default  -> 403 security_exception
    # Yani joker ile test edilirse "yetki yok" ile "veri yok" ayirt edilemez
    # ve kisitlama calisiyormus gibi gorunur.
    #
    # (aciklama, indeks, beklenen: True = erisebilmeli)
    SENARYO = {
        "soc_l1": [("Windows logu", "logs-winevent-default", True),
                   ("alarmlar", ".internal.alerts-security.alerts-default-000001", True),
                   ("proxy logu (gezinme gecmisi)", "logs-squid-default", False)],
        "soc_l2": [("Windows logu", "logs-winevent-default", True),
                   ("proxy logu (gerekceli erisim)", "logs-squid-default", True)],
        "soc_l3": [("proxy logu", "logs-squid-default", True),
                   ("alarmlar", ".internal.alerts-security.alerts-default-000001", True)],
        "siem_admin": [("tum loglar", "logs-fortigate-default", True)],
        "soc_manager": [("alarmlar", ".internal.alerts-security.alerts-default-000001", True),
                        ("ham log", "logs-winevent-default", False)],
        "kvkk_denetim": [("ham log (kisisel veri)", "logs-winevent-default", False),
                         ("proxy logu", "logs-squid-default", False)],
    }
    tum_gecti = True
    for ad, r in roller().items():
        ok, key = call(ES, "POST", "/_security/api_key", {
            "name": f"test-{ad}",
            "expiration": "10m",
            "role_descriptors": {ad: r["elasticsearch"]},
        })
        if not ok:
            print(f"    {ad:14s} anahtar uretilemedi: {str(key)[:110]}")
            tum_gecti = False
            continue
        kimlik = "ApiKey " + base64.b64encode(
            f"{key['id']}:{key['api_key']}".encode()).decode()

        senaryo = SENARYO.get(ad, [])
        if not senaryo:
            continue
        # Yetkinin KENDISINI sor: _has_privileges okuma denemesinden bagimsiz,
        # kesin cevap verir. Ardindan gercek okuma ile teyit ediyoruz --
        # ikisi ayrisirsa bir sey yanlis anlasilmis demektir.
        ok, hp = call(ES, "POST", "/_security/user/_has_privileges",
                      {"index": [{"names": [i for _, i, _ in senaryo],
                                  "privileges": ["read"]}]}, auth=kimlik)
        yetki = hp.get("index", {}) if ok else {}

        print(f"    {ad}")
        for aciklama, indeks, beklenen in senaryo:
            var = yetki.get(indeks, {}).get("read", False)
            okundu, _ = call(ES, "POST", f"/{indeks}/_count",
                             {"query": {"match_all": {}}}, auth=kimlik)
            dogru = (var == beklenen) and (okundu == beklenen)
            tum_gecti &= dogru
            isaret = "OK  " if dogru else "HATA"
            beklenti = "erisebilmeli" if beklenen else "ERISEMEMELI"
            print(f"      {isaret} {aciklama:32s} {beklenti:14s} "
                  f"-> yetki={'var' if var else 'yok'}, "
                  f"okuma={'basarili' if okundu else 'reddedildi'}")

        call(ES, "DELETE", "/_security/api_key", {"ids": [key["id"]]})

    print(f"\n  SONUC: {'butun yetkiler beklendigi gibi' if tum_gecti else 'UYUSMAYAN YETKI VAR'}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args()

    if args.show:
        goster()
        return
    kur()
    if args.test:
        test()
    print("\n  Kullanici olusturma (parolayi SEN belirle, script saklamaz):")
    print("    Kibana -> Stack Management -> Security -> Users -> Create user")
    print("    Rol olarak yukaridakilerden birini sec.\n")


if __name__ == "__main__":
    main()
