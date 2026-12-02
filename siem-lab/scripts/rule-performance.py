#!/usr/bin/env python3
"""
Kural performansi -- hangi kural gurultu uretiyor, hangisi hic atesle(ye)miyor.

NEDEN GEREKLI
Bir SOC'u iyilestiren sey yeni kural yazmak degil, var olani budamaktir. 22
kural yazip birakirsan alti ay sonra elinde 22 kural degil, analistin refleksle
kapattigi 5 gurultulu kural ve hic bakilmayan 17 tane olur.

NEYE BAKIYOR
  HACIM        Gunde kac alarm? Bir analist gunde ~10 alarmi hakkiyla inceler.
  YOGUNLASMA   Alarmlarin ne kadari TEK bir varliktan geliyor? Bir kuralin
               alarmlarinin %80'i ayni sunucudan geliyorsa o kural bir tehdit
               degil, bir istisna eksikligi gosteriyordur.
  OLU KURAL    Hic ateslememis kural iki sey olabilir: ya o saldiri hic
               olmadi (iyi), ya da kural bozuk (kotu). Ikisi disaridan ayni
               gorunur -- bu yuzden acikca listelenir.
  ESKI KURAL   Silinmis/yeniden adlandirilmis kurallardan kalan alarmlar.
               Kimse bakmaz ama istatistikleri bozar.

YANLIS POZITIF ORANI
Gercek FP orani analistin verdigi karardan gelir; o karar Black Ticket'ta
(CaseResolution.FALSE_POSITIVE) durur. Bu script onu OKUYAMIYOR: Black Ticket
API anahtarlarinin sadece 'ingest:write' ve 'scim:manage' scope'u var, okuma
scope'u yok; okuma uclari kullanici oturumu istiyor. Ayrinti icin --fp.

Kullanim:
    python scripts/rule-performance.py
    python scripts/rule-performance.py --days 7
    python scripts/rule-performance.py --fp        # ticket tarafi neden yok
"""
from __future__ import annotations

import argparse
import base64
import json
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
ES = "http://localhost:9200"
ALERTS = ".alerts-security.alerts-default*"

# Bir analistin gunde hakkiyla inceleyebilecegi alarm sayisi. Uzerine cikan
# kural, analiste is degil kuyruk uretiyordur.
GUNLUK_SINIR = 10
# Alarmlarin bu oraninin tek gruptan gelmesi, kuralin bir istisnaya ihtiyaci
# oldugunu gosterir -- tehdit degil, gurultu kaynagi.
YOGUNLASMA_SINIRI = 0.60
# Bu sayidan az alarmi olan kural hakkinda yogunlasma hukmu verilmez --
# istatistik degil, tesaduf olur.
ASGARI_ORNEK = 5


def env(key: str) -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f".env icinde {key} yok")


def esql(query: str) -> list[list]:
    auth = "Basic " + base64.b64encode(f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()
    req = urllib.request.Request(
        f"{ES}/_query", data=json.dumps({"query": query}).encode(),
        headers={"Content-Type": "application/json", "Authorization": auth})
    try:
        return json.load(urllib.request.urlopen(req))["values"]
    except urllib.error.HTTPError as e:
        raise SystemExit("ES|QL hatasi: " + e.read().decode()[:300])


def kayitli_kurallar() -> dict[str, dict]:
    """detection/*.json icindeki kural adlari -- 'eski kural' tespiti icin."""
    out = {}
    for p in (LAB / "detection").glob("*.json"):
        d = json.loads(p.read_text(encoding="utf-8"))
        ad = d.get("name") or d.get("params", {}).get("name")
        if ad:
            out[ad] = {"dosya": p.name, "esik": d.get("threshold"),
                       "severity": d.get("severity", "-")}
    return out


def topla(days: int) -> dict[str, dict]:
    """Kural x grup kirilimini cekip kural bazinda ozetler."""
    satirlar = esql(
        f"FROM {ALERTS} | WHERE @timestamp > NOW() - {days} days "
        f"| STATS alarm = COUNT(*), olay = SUM(kibana.alert.threshold_result.count), "
        f"son = MAX(@timestamp) "
        f"BY kural = kibana.alert.rule.name, "
        f"grup = kibana.alert.threshold_result.terms.value, "
        f"severity = kibana.alert.severity "
        f"| LIMIT 2000")

    kurallar: dict[str, dict] = defaultdict(
        lambda: {"alarm": 0, "olay": 0, "gruplar": defaultdict(int),
                 "son": "", "severity": "-"})
    for alarm, olay, son, kural, grup, sev in satirlar:
        k = kurallar[kural]
        k["alarm"] += alarm
        k["olay"] += olay or 0
        # grup None ise kural gruplamasiz calisiyordur (eski Stack kurali)
        k["gruplar"][grup if grup is not None else "(gruplamasiz)"] += alarm
        k["son"] = max(k["son"], son or "")
        k["severity"] = sev or "-"
    return kurallar


def rapor(days: int) -> None:
    kurallar = topla(days)
    kayitli = kayitli_kurallar()

    satir = []
    for ad, k in kurallar.items():
        gunluk = k["alarm"] / days
        en_yogun, en_yogun_alarm = max(k["gruplar"].items(), key=lambda x: x[1])
        pay = en_yogun_alarm / k["alarm"] if k["alarm"] else 0

        if ad not in kayitli:
            durum, oneri = "ESKI KURAL", "kural artik yok -- alarmlari temizle"
        elif gunluk > GUNLUK_SINIR:
            durum, oneri = "YUKSEK HACIM", f"gunde {gunluk:.1f} alarm -- esigi yukselt"
        elif k["alarm"] < ASGARI_ORNEK:
            # Dort alarmin ucu ayni gruptansa bu %75 eder ama hicbir sey
            # kanitlamaz. Az ornekte hukum vermek, gurultu olmayan kurali
            # gurultulu gostermenin en kolay yoludur.
            durum, oneri = "AZ VERI", ""
        elif pay >= YOGUNLASMA_SINIRI:
            durum = "YOGUNLASMA"
            oneri = f"alarmin %{pay*100:.0f}'i tek gruptan: {en_yogun}"
        else:
            durum, oneri = "SAGLIKLI", ""
        satir.append((k["alarm"], ad, k, gunluk, len(k["gruplar"]), pay, durum, oneri))

    satir.sort(reverse=True, key=lambda x: x[0])

    print(f"\n  KURAL PERFORMANSI  (son {days} gun)\n")
    print(f"  {'kural':46s} {'alarm':>5s} {'/gun':>5s} {'grup':>4s} "
          f"{'yogunlasma':>10s}  durum")
    print(f"  {'-'*46} {'-'*5} {'-'*5} {'-'*4} {'-'*10}  {'-'*12}")
    for alarm, ad, k, gunluk, grup, pay, durum, oneri in satir:
        print(f"  {ad[:46]:46s} {alarm:5d} {gunluk:5.1f} {grup:4d} "
              f"{pay*100:9.0f}%  {durum}")
        if oneri:
            print(f"  {'':46s} {'':5s} {'':5s} {'':4s} {'':10s}  -> {oneri}")

    # --- hic ateslememis kurallar ---------------------------------------------
    hic = [ad for ad in kayitli if ad not in kurallar]
    print(f"\n  HIC ATESLEMEYEN KURALLAR  ({len(hic)})\n")
    if not hic:
        print("    yok -- butun kurallar en az bir kez atesledi")
    for ad in sorted(hic):
        print(f"    {ad[:60]:60s} {kayitli[ad]['dosya']}")
    if hic:
        print("\n    Bu iki anlama gelebilir ve disaridan ayni gorunur:")
        print("      1. O saldiri hic olmadi           -> iyi")
        print("      2. Kural bozuk / esik ulasilamaz  -> kotu")
        print("    Ayirt etmek icin: scripts/measure-thresholds.py")

    # --- ozet ------------------------------------------------------------------
    sayim = defaultdict(int)
    for *_, durum, _ in satir:
        sayim[durum] += 1
    print(f"\n  OZET: " + "  ".join(f"{d}={n}" for d, n in sorted(sayim.items()))
          + f"  ateslemeyen={len(hic)}")

    eski_adlar = [ad for _, ad, *_ in satir if ad not in kayitli]
    if eski_adlar:
        eski_toplam = sum(a for a, ad, *_ in satir if ad not in kayitli)
        print(f"\n  Artik var olmayan {len(eski_adlar)} kuraldan kalan "
              f"{eski_toplam} alarm butun oranlari bozuyor ve ticket sistemine")
        print("  gonderilirse olmayan bir kural icin is emri acar. Temizlemek icin")
        print("  (GERI ALINAMAZ -- once --dry-run ile alert-forwarder'i kontrol et):\n")
        print("    POST .alerts-security.alerts-default*/_delete_by_query")
        print("    " + json.dumps({"query": {"terms": {
            "kibana.alert.rule.name": eski_adlar[:4] + (["..."] if len(eski_adlar) > 4 else [])
        }}}, ensure_ascii=False))

    if sayim.get("YOGUNLASMA"):
        print("""
  YOGUNLASMA bir ISARETTIR, kanit degildir. Uc olasilik var:
    - o varlik gercekten surekli saldiri aliyor        -> kural dogru calisiyor
    - o varlik mesru bir istisna (yedekleme sunucusu)  -> kurala istisna ekle
    - ayni senaryoyu tekrar tekrar oynattin            -> bu labda en olasi
  Karari veriye degil, baglama bakarak ver.""")

    print(f"\n  Yanlis pozitif ORANI icin: python scripts/rule-performance.py --fp")


def fp_durumu() -> None:
    """Yanlis pozitif orani neden hesaplanamiyor, ne gerekiyor."""
    print("""
  YANLIS POZITIF ORANI -- su an hesaplanamiyor

  Gercek FP orani analistin kararindan gelir. O karar Black Ticket'ta duruyor:

      Case.resolution  =  TRUE_POSITIVE | FALSE_POSITIVE | BENIGN |
                          DUPLICATE | INDETERMINATE
      Alert.status     =  NEW | TRIAGED | IMPORTED | IGNORED

  ENGEL
  Black Ticket API anahtarlarinin iki scope'u var: 'ingest:write' ve
  'scim:manage'. Okuma ucu (GET /alerts, GET /cases) kullanici OTURUMU
  istiyor, anahtar kabul etmiyor. Yani SIEM ticket sistemine yazabiliyor ama
  ondan okuyamiyor -- dongu tek yonlu.

  UC SECENEK

  1. Black Ticket'a okuma scope'u eklemek     (onerilen)
     packages/shared/src/api-keys.ts icine 'cases:read' eklenip
     cases.controller.ts uzerindeki GET uclarina ApiKeyGuard takilir.
     Tek yonlu entegrasyon cift yonlu olur; bu script FP oranini hesaplar.

  2. Ticket sisteminin veritabanini dogrudan okumak
     Calisir ama SIEM scriptini baska bir urunun sema detayina baglar.
     Sema degisince sessizce bozulur. Kisa vadede kolay, uzun vadede borc.

  3. Ters yon: Black Ticket karar verildiginde SIEM'e webhook atar
     En temizi, ama gelistirme isi ticket tarafinda.

  BU ARADA
  Ana rapordaki YOGUNLASMA sutunu FP'nin en iyi vekilidir ve analist karari
  gerektirmez: bir kuralin alarmlarinin buyuk kismi tek varliktan geliyorsa
  o alarmlar neredeyse her zaman yanlis pozitiftir. Tam olcum yerine gecmez
  ama tuning'e bugun baslamak icin yeter.
""")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--fp", action="store_true")
    args = ap.parse_args()
    if args.fp:
        fp_durumu()
        return
    rapor(args.days)


if __name__ == "__main__":
    main()
