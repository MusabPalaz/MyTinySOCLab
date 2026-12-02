#!/usr/bin/env python3
"""
Yedekleme -- snapshot deposu, katmanli saklama ve GERI YUKLEME TATBIKATI.

NEDEN
Bu labda 12 bin belge, 23 kural, 65 panel ve alti aylik saklama politikasi var
ama tek bir yedek yoktu. ES konteyneri veya diski giderse hepsi gider.
Kurallar ve dashboard'lar kod oldugu icin geri gelir; VERI gelmez.

TATBIKAT NEDEN AYRI BIR KOMUT
"Yedek aliyorum" cumlesi bir sey kanitlamaz. Kanitlayan sey geri yuklemeyi
DENEMIS olmaktir. --drill bir indeksi yedekten baska bir adla geri yukler,
belge sayilarini karsilastirir, sureyi olcer ve test indeksini siler.
Uretimde bu tatbikat takvime baglanir; yedegin bozuk oldugu, ihtiyac
duyuldugu gun ogrenilmez.

KATMANLI SAKLAMA -- "full / differential / incremental" ES'te ne demek
Elasticsearch'te full ve artimli diye IKI AYRI snapshot turu YOKTUR. Her
snapshot zaten artimlidir: depoda olmayan segmentleri yukler, olanlara
referans verir. Ilk snapshot "full" gorunur cunku depo bostu.

Klasik semanin ES'teki karsiligi SAKLAMA KATMANIDIR (GFS -- dede/baba/ogul):

  gunluk    incremental    her gece 01:30      7 gun   ince taneli kurtarma
  haftalik  differential   Pazar 02:30        35 gun   orta vadeli donus
  aylik     full           ayin 1'i 03:30    365 gun   arsiv / adli inceleme

Ucu de ayni depoya yazar, segmentler paylasilir. Aralarindaki tek fark
hangi kurtarma noktasinin ne kadar YASADIGI. Teyp rotasyonunun diskteki
karsiligi budur.

  Bir snapshot'i silmek yer acmayabilir: sadece BASKA hicbir snapshot'in
  referans vermedigi segmentler serbest kalir. 12 ay saklanan aylik yedek,
  o gunun segmentlerini 12 ay boyunca diskte tutar.

KVKK -- yedek, saklama politikasini sessizce delebilir
squid, dns ve other 30 gun sakleniyor. 35 veya 365 gun yasayan bir yedek
onlari tasisaydi, ILM'in 30. gunde sildigi gezinme gecmisi yedekte yasamaya
devam ederdi; silme yukumlulugu fiilen yerine gelmemis olurdu. Bu yuzden
haftalik ve aylik katmanlar bu uc kaynagi DISLAR. Gerekce her politika
dosyasinin "kapsam_notu" alaninda yazili.

POLITIKA BAZLI "DISABLE" DIYE BIR SEY YOK -- olcerek dogrulandi
SLM politikasina "enabled": false gondermek HTTP 200 doner ve alan SESSIZCE
YUTULUR; kayitta yer almaz. Kume genelindeki slm.lifecycle.enabled ise
hepsini birden durdurur. Bu yuzden burada kapali olmak demek ES'E KAYITLI
OLMAMAK demek: politika dosyada kod olarak durur, --enable ile kaydedilir.
Bayraga guvenmekten saglamdir -- kayitli olmayan bir politika tetiklenemez.

BASIC LISANSIN SINIRI -- DURUSTCE
Snapshot'lar salt okunur DEGILDIR: depoya erisebilen biri onlari silebilir.
Gercek kurcalanamazlik (WORM / object-lock) depolama katmaninda cozulur --
S3 Object Lock, salt okunur mount, ayri kimlikle erisilen bir depo. Bu lab
tek makinede oldugu icin bu katman YOK; snapshot veri KAYBINA karsi korur,
kotu niyetli SILMEYE karsi degil.

Kullanim:
    python scripts/backup.py --setup                  # depo + politikalar + ilk yedek
    python scripts/backup.py --policies               # dosyalari ES ile esitle
    python scripts/backup.py --enable  siem-haftalik  # katmani ac
    python scripts/backup.py --disable siem-haftalik  # katmani kapat
    python scripts/backup.py --snapshot [politika]    # simdi bir yedek al
    python scripts/backup.py --list                   # yedekleri listele
    python scripts/backup.py --drill                  # GERI YUKLEME TATBIKATI
    python scripts/backup.py --status                 # depo ve katman durumu
"""
from __future__ import annotations

import argparse
import base64
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
ES = "http://localhost:9200"
DEPO = "siem-yedek"
YOL = "/usr/share/elasticsearch/snapshots"
SLM = LAB / "elasticsearch" / "config" / "slm"


def env(key: str) -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f".env icinde {key} yok")


def call(method: str, path: str, body: dict | None = None) -> tuple[bool, object]:
    auth = "Basic " + base64.b64encode(f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()
    req = urllib.request.Request(
        ES + path, data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "Authorization": auth}, method=method)
    try:
        raw = urllib.request.urlopen(req).read().decode()
        return True, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        return False, e.read().decode()[:400]
    except Exception as e:
        return False, str(e)[:200]


def sayim(index: str) -> int:
    ok, res = call("POST", f"/{index}/_count")
    return res.get("count", -1) if ok else -1


def politika_dosyalari() -> list[dict]:
    """slm/*.json dosyalarini katman sirasiyla okur."""
    sira = {"incremental": 0, "differential": 1, "full": 2}
    liste = []
    for yol in sorted(SLM.glob("*.json")):
        d = json.loads(yol.read_text(encoding="utf-8"))
        d["_dosya"] = yol
        liste.append(d)
    return sorted(liste, key=lambda d: sira.get(d.get("katman", ""), 9))


def esitle() -> None:
    """
    Dosyalari ES ile esitler.

    Etkin olmayan politika ES'TEN SILINIR -- bayrakla kapatilmis gibi
    davranmaz, gercekten kayitli olmaz. Gerekcesi modul basligindaki
    "POLITIKA BAZLI DISABLE DIYE BIR SEY YOK" bolumunde.
    """
    ok, kayitli = call("GET", "/_slm/policy")
    kayitli = kayitli if ok and isinstance(kayitli, dict) else {}
    for p in politika_dosyalari():
        ad = p["ad"]
        if p.get("etkin"):
            ok, res = call("PUT", f"/_slm/policy/{ad}", p["politika"])
            not_ = ("ETKIN   " + p["politika"]["schedule"]) if ok else str(res)[:70]
        elif ad in kayitli:
            call("DELETE", f"/_slm/policy/{ad}")
            not_ = "KAPALI  ES'ten kaldirildi"
        else:
            not_ = "KAPALI  kayitli degil"
        print(f"      {ad:16s} {p.get('katman', ''):13s} {not_}")


def etkinlik(ad: str, deger: bool) -> None:
    """Dosyadaki bayragi cevirir, sonra ES ile esitler."""
    for p in politika_dosyalari():
        if p["ad"] != ad:
            continue
        yol = p["_dosya"]
        d = json.loads(yol.read_text(encoding="utf-8"))
        d["etkin"] = deger
        yol.write_text(json.dumps(d, indent=2, ensure_ascii=False) + "\n",
                       encoding="utf-8")
        print(f"\n  {ad} -> {'ETKIN' if deger else 'KAPALI'}  ({yol.name})\n")
        esitle()
        return
    print(f"\n  Boyle bir politika yok: {ad}")
    print("  Mevcut: " + ", ".join(p["ad"] for p in politika_dosyalari()))


def setup() -> None:
    print("\n[1/3] snapshot deposu")
    ok, res = call("PUT", f"/_snapshot/{DEPO}", {
        "type": "fs",
        "settings": {"location": YOL, "compress": True},
    })
    if not ok and "access_denied" in str(res):
        # Docker named volume root'a ait olarak olusur; ES uid 1000 ile
        # calisir ve icine yazamaz. Ilk kurulumda bir kez duzeltilir.
        print(f"      {DEPO:20s} IZIN HATASI -- volume root'a ait")
        print("      Duzeltme (bir kez):")
        print("        docker run --rm -v siem-es-snapshots:/v alpine "
              "chown -R 1000:0 /v")
        return
    print(f"      {DEPO:20s} {'OK' if ok else res}")

    # Depoyu DOGRULA: yol yanlissa veya yazilamiyorsa burada anlasilir,
    # ilk yedek denemesinde degil.
    ok, res = call("POST", f"/_snapshot/{DEPO}/_verify")
    print(f"      dogrulama            {'OK -- yazilabilir' if ok else res}")

    # Politikalar KOD; tanimlari elasticsearch/config/slm/*.json icinde.
    # Kapsamlarinda .kibana* ve .alerts-* de var: Kibana saved object'leri
    # olmadan geri yukleme veriyi getirir ama ekranlari getirmez.
    print("\n[2/3] saklama katmanlari (SLM)")
    esitle()

    print("\n[3/3] ilk yedek")
    snapshot()


def snapshot(politika: str = "") -> None:
    if not politika:
        etkinler = [p["ad"] for p in politika_dosyalari() if p.get("etkin")]
        if not etkinler:
            print("      Etkin politika yok -- once --enable calistir.")
            return
        politika = etkinler[0]
    print(f"      politika: {politika}")
    ok, res = call("POST", f"/_slm/policy/{politika}/_execute")
    if not ok:
        print(f"      HATA {res}")
        return
    ad = res.get("snapshot_name", "?")
    print(f"      {ad} aliniyor...", end=" ", flush=True)
    for _ in range(60):
        time.sleep(2)
        ok, s = call("GET", f"/_snapshot/{DEPO}/{ad}")
        if ok and s["snapshots"][0]["state"] != "IN_PROGRESS":
            sn = s["snapshots"][0]
            print(f"{sn['state']}  {len(sn['indices'])} indeks  "
                  f"{sn.get('duration_in_millis', 0)/1000:.1f} sn")
            if sn.get("failures"):
                print(f"      HATALAR: {sn['failures'][:2]}")
            return
    print("hala suruyor")


def listele() -> None:
    ok, res = call("GET", f"/_snapshot/{DEPO}/_all")
    if not ok:
        print(res)
        return
    print(f"\n  {'yedek':30s} {'katman':13s} {'durum':9s} {'indeks':>6s} {'sure':>7s}  tarih")
    print(f"  {'-'*30} {'-'*13} {'-'*9} {'-'*6} {'-'*7}  {'-'*20}")
    # Hangi politikanin urettigi snapshot metadata'sinda; adindan tahmin
    # etmeye gerek yok, elle alinanlar da boylece ayirt edilir.
    katman = {p["ad"]: p.get("katman", "") for p in politika_dosyalari()}
    for s in res["snapshots"]:
        pol = (s.get("metadata") or {}).get("policy", "elle")
        print(f"  {s['snapshot'][:30]:30s} {katman.get(pol, pol)[:13]:13s} "
              f"{s['state']:9s} {len(s['indices']):6d} "
              f"{s.get('duration_in_millis', 0)/1000:6.1f}s  {s.get('start_time','')[:19]}")


def yazma_indeksleri() -> set[str]:
    """Her veri akisinin AKTIF yazma indeksi -- bunlara belge akmaya devam eder."""
    ok, res = call("GET", "/_data_stream/logs-*")
    if not ok or not isinstance(res, dict):
        return set()
    return {s["indices"][-1]["index_name"]
            for s in res.get("data_streams", []) if s.get("indices")}


def drill() -> None:
    """
    GERI YUKLEME TATBIKATI.

    En son yedekten TEK bir backing index'i baska bir adla geri yukler ve
    belge sayisini karsilastirir. Uretim verisine dokunmaz: hedef ad
    'tatbikat-' onekiyle acilir, sonunda silinir.

    HANGI INDEKS SECILIR VE NEDEN
    Aktif yazma indeksine yedek alindiktan sonra da belge akar. Onunla
    karsilastirmak her calistirmada SAHTE bir uyusmazlik uretir -- ve sahte
    uyusmazlik, gercek bozulmayi gurultunun icinde gizler. Bu yuzden once
    DONMUS (rollover olmus) bir indeks aranir: yazma durmustur, sayi sabittir,
    karsilastirma birebirdir. Donmus indeks yoksa tatbikat yine calisir ama
    sonuc "birebir dogrulanamadi" olarak isaretlenir.
    """
    ok, res = call("GET", f"/_snapshot/{DEPO}/_all")
    if not ok or not res.get("snapshots"):
        print("\n  Yedek yok -- once --setup calistir.")
        return
    son = [s for s in res["snapshots"] if s["state"] == "SUCCESS"][-1]
    print(f"\n  GERI YUKLEME TATBIKATI\n\n  yedek: {son['snapshot']}  "
          f"({son.get('start_time','')[:19]})")

    adaylar = [i for i in son["indices"] if i.startswith(".ds-logs-")]
    if not adaylar:
        print("  Yedekte log indeksi yok.")
        return
    yazma = yazma_indeksleri()
    donmus = [i for i in adaylar if i not in yazma]
    kesin = bool(donmus)
    kaynak = max(donmus or adaylar, key=sayim)
    beklenen = sayim(kaynak)
    hedef = "tatbikat-" + kaynak.replace(".ds-", "", 1)
    print(f"  kaynak: {kaynak}")
    print(f"  tur   : {'DONMUS -- birebir karsilastirilabilir' if kesin else 'AKTIF YAZMA -- yedekten sonra buyumus olabilir'}")
    print(f"  canlidaki belge: {beklenen}\n")

    call("DELETE", f"/{hedef}")
    basla = time.time()
    ok, res = call("POST", f"/_snapshot/{DEPO}/{son['snapshot']}/_restore?wait_for_completion=true", {
        "indices": kaynak,
        # DIKKAT: '.*' tum adi yer ve yerine sabit metni koyar -- indeks
        # 'tatbikat-' adiyla acilmaya calisir, geri yukleme sessizce bos kalir.
        # Yakalama grubu sart: .ds-<ad> -> tatbikat-<ad>
        "rename_pattern": r"\.ds-(.+)",
        "rename_replacement": "tatbikat-$1",
        "include_aliases": False,               # veri akisina baglanmasin
        "index_settings": {"index.number_of_replicas": 0,
                           "index.lifecycle.name": None},
    })
    if not ok:
        print(f"  GERI YUKLEME BASARISIZ\n  {str(res)[:300]}")
        return
    sure = time.time() - basla
    olusan = (res.get("snapshot") or {}).get("indices") or []
    print(f"  olusan indeks : {', '.join(olusan) or 'YOK'}")
    call("POST", f"/{hedef}/_refresh")
    geri = sayim(hedef)

    print(f"  geri yuklenen : {geri} belge")
    print(f"  sure          : {sure:.1f} saniye")

    if kesin:
        if geri != beklenen:
            print(f"\n  SONUC: UYUSMUYOR -- canlida {beklenen}, yedekten {geri}")
            print("  Indeks donmus oldugu icin bu fark ACIKLANAMAZ. Yedek eksik.")
            print("  Test indeksi SILINMEDI, incelenebilir: " + hedef)
            return
        print(f"\n  SONUC: BASARILI -- {beklenen} belgenin tamami geri geldi (birebir).")
    else:
        fark = beklenen - geri
        print(f"  fark          : {fark:+d} (yedekten sonra gelen belgeler)")
        if geri <= 0 or fark < 0:
            print(f"\n  SONUC: BASARISIZ -- canlida {beklenen}, yedekten {geri}")
            print("  Yedek canlidan BUYUK veya bos; bu ingest ile aciklanamaz.")
            print("  Test indeksi SILINMEDI, incelenebilir: " + hedef)
            return
        print(f"\n  SONUC: BASARILI -- {geri} belge geri geldi.")
        print("  NOT: kaynak aktif yazma indeksi oldugu icin sayi BIREBIR")
        print("       dogrulanamadi. Kesin dogrulama rollover olmus bir")
        print("       indeks gerektirir; bir sonraki tatbikatta secilir.")

    call("DELETE", f"/{hedef}")
    print(f"  test indeksi silindi ({hedef})")


def durum() -> None:
    ok, _ = call("GET", f"/_snapshot/{DEPO}")
    print(f"\n  depo: {DEPO}  {'kayitli' if ok else 'YOK'}\n")

    ok, kayitli = call("GET", "/_slm/policy")
    kayitli = kayitli if ok and isinstance(kayitli, dict) else {}

    print(f"  {'politika':16s} {'katman':13s} {'durum':7s} {'saklama':8s} "
          f"{'sonraki calisma':20s} son yedek")
    print(f"  {'-'*16} {'-'*13} {'-'*7} {'-'*8} {'-'*20} {'-'*26}")
    for p in politika_dosyalari():
        k = kayitli.get(p["ad"])
        sak = p["politika"].get("retention", {}).get("expire_after", "-")
        sonraki = (k or {}).get("next_execution") or (k or {}).get("next_execution_millis")
        if isinstance(sonraki, int):
            sonraki = datetime.fromtimestamp(sonraki / 1000,
                                             timezone.utc).isoformat(timespec="minutes")
        son = ((k or {}).get("last_success") or {}).get("snapshot_name", "-")
        hata = ((k or {}).get("last_failure") or {}).get("snapshot_name")
        print(f"  {p['ad']:16s} {p.get('katman', ''):13s} "
              f"{'ETKIN' if k else 'KAPALI':7s} {sak:8s} "
              f"{str(sonraki or '-')[:20]:20s} {son[:26]}")
        if hata:
            print(f"  {'':16s} son HATA: {hata}")

    # Yedekleri hangi politikanin urettigine gore say -- katmanin gercekten
    # calisip calismadigi buradan anlasilir, takvimden degil.
    ok, res = call("GET", f"/_snapshot/{DEPO}/_all")
    if not ok:
        return
    sayac: dict[str, int] = {}
    for sn in res.get("snapshots", []):
        pol = (sn.get("metadata") or {}).get("policy", "elle")
        sayac[pol] = sayac.get(pol, 0) + 1
    print(f"\n  depodaki yedek: {len(res.get('snapshots', []))}  "
          f"({', '.join(f'{k}={v}' for k, v in sorted(sayac.items())) or '-'})")


def main() -> None:
    ap = argparse.ArgumentParser()
    for f in ("setup", "list", "drill", "status", "policies"):
        ap.add_argument(f"--{f}", action="store_true")
    ap.add_argument("--snapshot", nargs="?", const="", default=None,
                    metavar="POLITIKA", help="bos birakilirsa ilk etkin katman")
    ap.add_argument("--enable", metavar="POLITIKA")
    ap.add_argument("--disable", metavar="POLITIKA")
    a = ap.parse_args()

    yapildi = False
    if a.setup:
        setup(); yapildi = True
    if a.policies:
        print("\n  politikalar esitleniyor\n"); esitle(); yapildi = True
    if a.enable:
        etkinlik(a.enable, True); yapildi = True
    if a.disable:
        etkinlik(a.disable, False); yapildi = True
    if a.snapshot is not None:
        snapshot(a.snapshot); yapildi = True
    if a.list:
        listele(); yapildi = True
    if a.drill:
        drill(); yapildi = True
    if a.status:
        durum(); yapildi = True
    if not yapildi:
        ap.print_help()


if __name__ == "__main__":
    main()
