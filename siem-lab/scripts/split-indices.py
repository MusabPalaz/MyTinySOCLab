#!/usr/bin/env python3
"""
Indeks bolme -- tek indeksi kaynak basina veri akislarina ayirir.

NE YAPIYOR
Once butun loglar tek bir veri akisina yaziliyordu: logs-security-default.
Bu script onu kaynaklarina ayirir:

    logs-fortigate-default   logs-winevent-default   logs-dns-default
    logs-squid-default       logs-syslog-default     logs-other-default

NEDEN
    HIZ      Windows kurali artik guvenlik duvarinin 6000 kaydini taramiyor.
    MALIYET  Kaynak basina saklama suresi verilebiliyor (guvenlik duvari 7 gun,
             Windows 90 gun gibi) -- tek indekste hepsi ayni sure yasar.
    YETKI    Bir ekibe sadece proxy loglarini acmak mumkun oluyor.

ESKI SORGULAR KIRILMIYOR
Butun akislar 'logs-security-all' alias'i altinda toplaniyor. Elasticsearch
joker desenleri alias adlarini da cozdugu icin 'logs-security-*' yazan her
sorgu -- 22 kural, 57 dashboard paneli, ES|QL rehberi -- aynen calisiyor.
Bu bilincli: gecisi tek seferde yapip her seyi ayni anda duzeltmek zorunda
kalmamak icin.

BELGENIN ICI DEGISMIYOR
event.dataset hala "security.fgt". Degisen sadece belgenin hangi indekste
durdugu. Yeni olarak data_stream.dataset alani eklendi ("fortigate"): kisa ve
indeks adiyla ayni olan kaynak adi.

Kullanim:
    python scripts/split-indices.py --plan      # ne yapilacak, hicbir sey yazma
    python scripts/split-indices.py --setup     # sablon + akis + alias kur
    python scripts/split-indices.py --migrate   # eski veriyi tasi
    python scripts/split-indices.py --verify    # sayilari karsilastir
    python scripts/split-indices.py --cutover   # eski akisi sil (geri donusu yok)

    python scripts/split-indices.py --retention       # saklama surelerini uygula
    python scripts/split-indices.py --show-retention  # hangi akis kac gun sakliyor

    python scripts/split-indices.py --enrich          # GeoIP/ASN'i mevcut veriye uygula
    python scripts/split-indices.py --show-enrichment # zenginlestirme calisiyor mu
"""
from __future__ import annotations

import argparse
import base64
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
ES = "http://localhost:9200"
SOURCES_CONF = LAB / "elasticsearch" / "config" / "sources.conf"
COMPONENTS = LAB / "elasticsearch" / "config"
OLD_STREAM = "logs-security-default"
ALIAS = "logs-security-all"


def env(key: str) -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f".env icinde {key} yok")


def call(method: str, path: str, body: dict | None = None) -> tuple[bool, dict | str]:
    auth = "Basic " + base64.b64encode(f"elastic:{env('ELASTIC_PASSWORD')}".encode()).decode()
    req = urllib.request.Request(
        ES + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "Authorization": auth},
        method=method)
    try:
        raw = urllib.request.urlopen(req).read().decode()
        return True, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        return False, e.read().decode()[:400]
    except Exception as e:                                    # baglanti hatasi
        return False, str(e)[:200]


def sources() -> list[dict]:
    """sources.conf'u okur. es-setup.sh ile AYNI dosya -- tek dogruluk kaynagi."""
    out = []
    for line in SOURCES_CONF.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 4)
        out.append({"dataset": parts[0], "event_dataset": parts[1],
                    "observer": parts[2], "saklama": int(parts[3]),
                    "aciklama": parts[4] if len(parts) > 4 else ""})
    return out


def rollover_gun(saklama: int) -> int:
    """
    Kac gunde bir yeni indeks acilacagi.

    NEDEN ONEMLI -- ILM'in en cok yanlis anlasilan detayi:
    'delete' fazindaki min_age, BELGENIN yasindan degil, INDEKSIN ROLLOVER
    ettigi andan sayilir. Yani 7 gunde bir rollover eden bir indekste 30 gunluk
    silme kurali, en eski belgenin 37 gun yasamasi demektir.

    Saklama suresi kisa oldukca bu tasma orantili olarak buyur. 30 gunluk bir
    politikada 7 gun tasma %23'tur -- "30 gun sakliyoruz" beyanini yanlis
    cikarir. O yuzden kisa saklamali kaynaklarda gunluk rollover kullaniyoruz:
    tasma en fazla 1 gun olur.
    """
    return 1 if saklama <= 30 else 7


def ilm_policy(saklama: int) -> dict:
    """Kaynak icin yasam dongusu politikasi uretir."""
    devir = rollover_gun(saklama)
    return {"policy": {
        "_meta": {"managed_by": "siem-lab",
                  "aciklama": f"{saklama} gun saklama (rollover {devir}g + silme "
                              f"{saklama - devir}g); azami belge yasi {saklama} gun"},
        "phases": {
            "hot": {"min_age": "0ms", "actions": {
                "rollover": {"max_age": f"{devir}d", "max_primary_shard_size": "5gb"}}},
            # min_age rollover'dan sayildigi icin devir suresini dusuyoruz;
            # boylece en eski belge tam olarak 'saklama' gununde silinir.
            "delete": {"min_age": f"{saklama - devir}d", "actions": {"delete": {}}},
        }}}


def count(index: str, query: dict | None = None) -> int:
    ok, res = call("POST", f"/{index}/_count",
                   {"query": query} if query else None)
    return res.get("count", 0) if ok else -1


# =============================================================================
#  KURULUM -- bilesen sablonlari, kaynak sablonlari, veri akislari, alias
# =============================================================================
def setup() -> None:
    # Zenginlestirme boru hatti EN BASTA kurulmali: ayar bileseni onu
    # index.default_pipeline olarak gosteriyor ve var olmayan bir boru hattini
    # gosteren indekse yazma denemesi hata verir.
    print("\n[1/7] zenginlestirme boru hatti")
    pipe = json.loads((COMPONENTS / "ingest-pipeline-siem-enrich.json")
                      .read_text(encoding="utf-8"))
    ok, res = call("PUT", "/_ingest/pipeline/siem-enrich", pipe)
    print(f"      siem-enrich (GeoIP + ASN)   {'OK' if ok else res}")

    print("\n[2/7] bilesen sablonlari")
    for comp in ("mappings", "settings"):
        body = json.loads((COMPONENTS / f"component-template-siem-logs-{comp}.json")
                          .read_text(encoding="utf-8"))
        ok, res = call("PUT", f"/_component_template/siem-logs-{comp}", body)
        print(f"      siem-logs-{comp:9s} {'OK' if ok else res}")

    # Saklama suresi kaynaga gore degistigi icin her kaynagin kendi ILM'i var.
    # Policy'ler sablonlardan ONCE olusturulmali: sablon var olmayan bir
    # policy'yi gosterirse indeks acilir ama yasam dongusu hic islemez.
    print("\n[3/7] saklama politikalari (ILM)")
    for s in sources():
        ok, res = call("PUT", f"/_ilm/policy/logs-{s['dataset']}-ilm",
                       ilm_policy(s["saklama"]))
        devir = rollover_gun(s["saklama"])
        print(f"      {'logs-' + s['dataset'] + '-ilm':22s} {s['saklama']:3d} gun"
              f"   (rollover {devir}g + silme {s['saklama'] - devir}g)"
              f"   {'OK' if ok else res}")

    print("\n[4/7] kaynak index template'leri")
    for s in sources():
        ok, res = call("PUT", f"/_index_template/siem-logs-{s['dataset']}", {
            "index_patterns": [f"logs-{s['dataset']}-*"],
            "data_stream": {},
            "priority": 500,
            "composed_of": ["siem-logs-mappings", "siem-logs-settings"],
            # Sablonun KENDI template blogu composed_of bilesenlerini ezer:
            # ortak ayarlar bilesenden, saklama suresi buradan gelir.
            "template": {"settings": {
                "index.lifecycle.name": f"logs-{s['dataset']}-ilm"}},
            "_meta": {"managed_by": "siem-lab", "kaynak": s["dataset"],
                      "saklama_gun": s["saklama"], "aciklama": s["aciklama"]},
        })
        print(f"      {'logs-' + s['dataset'] + '-*':18s} -> "
              f"{'logs-' + s['dataset'] + '-ilm':22s} {'OK' if ok else res}")

    # Akislari SIMDI olustur: yoksa alias baglanamaz ve ilk belge gelene kadar
    # o kaynak 'logs-security-*' sorgularinda hic gorunmez.
    print("\n[5/7] veri akislari")
    for s in sources():
        name = f"logs-{s['dataset']}-default"
        ok, res = call("PUT", f"/_data_stream/{name}")
        state = "OK" if ok else ("zaten var" if "already exists" in str(res) else res)
        print(f"      {name:26s} {state}")

    print("\n[6/7] alias")
    actions = [{"add": {"index": f"logs-{s['dataset']}-default", "alias": ALIAS}}
               for s in sources()]
    ok, res = call("POST", "/_aliases", {"actions": actions})
    print(f"      {ALIAS:26s} {'OK' if ok else res}")
    print(f"      'logs-security-*' bu alias'i cozer -- eski sorgular calisir.")

    # Logstash superuser degil; yazma yetkisi indeks desenine bagli. Eski rol
    # sadece logs-security-* diyordu -- yeni akislarin HICBIRINI kapsamiyordu.
    # Bu adim atlanirsa boru hatti sessizce 403 alir ve veri kaybolur.
    print("\n[7/7] logstash yazma yetkisi")
    ok, res = call("PUT", "/_security/role/siem_writer", {
        "cluster": ["monitor", "manage_index_templates", "manage_ilm", "read_ilm"],
        "indices": [{"names": ["logs-*"],
                     "privileges": ["write", "create", "create_doc", "create_index",
                                    "auto_configure", "view_index_metadata", "manage"]}],
    })
    print(f"      siem_writer -> logs-*      {'OK' if ok else res}")

    # Sablon sadece YENI indeksleri etkiler; yasayanlara ayrica uygula.
    apply_retention()


def apply_retention() -> None:
    """
    Saklama politikasini MEVCUT indekslere de uygular.

    Index template'i degistirmek yalnizca BUNDAN SONRA acilacak indeksleri
    etkiler. Halihazirda yasayan backing index'ler eski politikalarina bagli
    kalir -- yani sadece sablonu guncellersen "saklama suresini degistirdim"
    demen dogru olmaz; degisiklik ilk rollover'a kadar yururluge girmez.
    Bu fonksiyon farki kapatir.
    """
    print("\n[saklama] mevcut indekslere uygulaniyor\n")
    for s in sources():
        akis = f"logs-{s['dataset']}-default"
        ok, res = call("PUT", f"/{akis}/_settings",
                       {"index.lifecycle.name": f"logs-{s['dataset']}-ilm"})
        print(f"      {akis:26s} {s['saklama']:3d} gun   {'OK' if ok else str(res)[:90]}")

    # ILM DEGISIKLIGI ANINDA GECERLI OLMAZ -- iki ayri gecikme var:
    #
    #  1) ILM her indeksin faz tanimini ONBELLEKTE tutar (phase_execution).
    #     Policy degistiginde onbellek bir sonraki YOKLAMADA yenilenir.
    #     Yoklama araligi varsayilan 10 dakikadir (indices.lifecycle.poll_interval).
    #     Bu sure dolana kadar 'explain' hala ESKI policy adini gosterir.
    #
    #  2) Indeks gercekten ERROR adimina dustuyse (ornegin policy o an yoktu)
    #     kendiliginden toparlamaz, acik bir retry gerekir.
    #
    # Ikisi farkli seylerdir: birincisi beklemekle gecer, ikincisi gecmez.
    # Retry'i sadece GERCEKTEN ERROR adimindakilere gonderiyoruz; digerine
    # gonderilirse Elasticsearch "error ile karsilasmamis" diye reddeder.
    print("\n[saklama] ILM durumu")
    ok, exp = call("GET", "/logs-*/_ilm/explain")
    if not ok:
        print(f"      {exp}")
        return
    hatali = [i for i, v in exp["indices"].items() if v.get("step") == "ERROR"]
    bekleyen = [i for i, v in exp["indices"].items()
                if v.get("step") != "ERROR" and v.get("step_info", {}).get("type")]
    for idx in hatali:
        ok, res = call("POST", f"/{idx}/_ilm/retry")
        print(f"      retry  {idx[-48:]:48s} {'OK' if ok else str(res)[:60]}")
    if bekleyen:
        print(f"      {len(bekleyen)} indeks yeni policy'yi bir sonraki yoklamada alacak")
        print(f"      (varsayilan 10 dk; hemen gormek icin:")
        print(f"       PUT _cluster/settings "
              f'{{"transient":{{"indices.lifecycle.poll_interval":"10s"}}}})')
    if not hatali and not bekleyen:
        print("      hepsi guncel, hata yok")


def enrich_existing() -> None:
    """
    Zenginlestirmeyi MEVCUT indekslere ve MEVCUT belgelere uygular.

    Uc ayri sey gerekiyor, ucu de sablon degisikligiyle kendiliginden olmuyor:

      1. ESLEME  Yeni alanlarin (source.geo.location gibi) tipi yasayan
                 indekse eklenmeli. Eklenmezse dinamik esleme devreye girer ve
                 geo_point olmasi gereken alan object olur -- harita panelleri
                 ve mesafe sorgulari calismaz, ustelik geri donusu icin
                 reindex gerekir.

      2. AYAR    index.default_pipeline yasayan indekse yazilmali; yoksa yeni
                 gelen belgeler zenginlestirilmeden yazilir.

      3. BELGE   Halihazirda duran belgelerde geo/as alani yok. _update_by_query
                 onlari boru hattindan tekrar gecirir.
    """
    print("\n[zenginlestirme] mevcut indekslere uygulaniyor\n")
    tam = json.loads((COMPONENTS / "component-template-siem-logs-mappings.json")
                     .read_text(encoding="utf-8"))["template"]["mappings"]["properties"]

    # SADECE yeni alanlari gonder, mapping blogunun tamamini DEGIL.
    # Tumunu gondermek 'data_stream.dataset' alaninda patliyor: o alan
    # constant_keyword ve degeri indeks basina zaten atanmis; sablondaki
    # degersiz halini yollamak "Cannot update parameter [value]" hatasi verir.
    # Tek bir alanin reddi TUM istegi reddettirir -- geo alanlari da yazilmaz,
    # sonra dinamik esleme devreye girip location'i geo_point yerine object
    # yapar. Bu sessiz bir bozulmadir: veri gelir, harita calismaz.
    yeni = {
        "source": {"properties": {
            "geo": tam["source"]["properties"]["geo"],
            "as":  tam["source"]["properties"]["as"]}},
        "destination": {"properties": {
            "geo": tam["destination"]["properties"]["geo"],
            "as":  tam["destination"]["properties"]["as"]}},
        "network": {"properties": {
            "direction": tam["network"]["properties"]["direction"]}},
    }

    for s in sources():
        akis = f"logs-{s['dataset']}-default"
        ok_m, res_m = call("PUT", f"/{akis}/_mapping", {"properties": yeni})
        ok_s, res_s = call("PUT", f"/{akis}/_settings",
                           {"index.default_pipeline": "siem-enrich"})
        durum = "OK" if (ok_m and ok_s) else str(res_m if not ok_m else res_s)[:110]
        print(f"      {akis:26s} esleme+ayar   {durum}")

    print("\n[zenginlestirme] mevcut belgeler yeniden isleniyor")
    for s in sources():
        akis = f"logs-{s['dataset']}-default"
        # conflicts=proceed: canli besleme ayni anda yazarsa surum catismasi
        # olur; tek bir catisma yuzunden tum islemin durmasi istenmez.
        ok, res = call("POST",
                       f"/{akis}/_update_by_query"
                       f"?pipeline=siem-enrich&conflicts=proceed&refresh=true"
                       f"&wait_for_completion=true", {})
        if not ok:
            print(f"      {akis:26s} HATA {str(res)[:90]}")
            continue
        print(f"      {akis:26s} {res.get('updated', 0):6d} belge guncellendi"
              + (f"  ({len(res.get('failures', []))} hata)" if res.get("failures") else ""))


def bozuk_esleme() -> list[str]:
    """
    geo.location alani geo_point DISINDA bir tiple eslenmis akislari bulur.

    Bir alanin tipi yerinde degistirilemez. Dinamik esleme location'i object
    (lat/lon float) yaparsa harita panelleri ve mesafe sorgulari calismaz --
    ama sorgu HATA VERMEZ, sadece o alan kullanilamaz. Sessiz bozulma oldugu
    icin acikca aranmasi gerekir.
    """
    bozuk = []
    for s in sources():
        akis = f"logs-{s['dataset']}-default"
        ok, res = call("GET", f"/{akis}/_field_caps?fields=source.geo.location,"
                              f"destination.geo.location,source.geo.location.lat,"
                              f"destination.geo.location.lat")
        if not ok:
            continue
        alanlar = res.get("fields", {})
        # location.lat'in varligi = location object olarak eslenmis demektir
        if any(k.endswith("location.lat") for k in alanlar):
            bozuk.append(s["dataset"])
        else:
            for k in ("source.geo.location", "destination.geo.location"):
                if k in alanlar and "geo_point" not in alanlar[k]:
                    bozuk.append(s["dataset"])
                    break
    return bozuk


def rebuild_streams(datasets: list[str]) -> None:
    """
    Bir akisi yeniden kurar: veriyi gecici indekse alir, akisi silip yeniden
    olusturur (sablondan DOGRU esleme gelir), veriyi geri yazar.

    NEDEN GEREKIYOR
    Elasticsearch'te bir alanin tipi degistirilemez. Yanlis eslenmis bir alani
    duzeltmenin tek yolu belgeleri yeni esleme ile yeniden yazmaktir.

    GUVENLIK
    Her adimda sayim karsilastiriliyor; sayi tutmazsa islem o akista durur ve
    gecici indeks SILINMEZ -- veri elde kalir.
    """
    for ds in datasets:
        akis = f"logs-{ds}-default"
        tmp = f"yeniden-kurulum-{ds}"
        onceki = count(akis)
        print(f"\n      {akis}  ({onceki} belge)")

        call("DELETE", f"/{tmp}")
        ok, res = call("POST", "/_reindex?wait_for_completion=true&refresh=true",
                       {"source": {"index": akis}, "dest": {"index": tmp}})
        if not ok or count(tmp) != onceki:
            print(f"        DURDU -- gecici kopya eksik ({count(tmp)}/{onceki})")
            continue
        print(f"        gecici kopya      {count(tmp)} belge")

        ok, res = call("DELETE", f"/_data_stream/{akis}")
        if not ok:
            print(f"        DURDU -- akis silinemedi: {str(res)[:90]}")
            continue
        call("PUT", f"/_data_stream/{akis}")

        # default_pipeline indeks ayari oldugu icin reindex de zenginlestirmeden
        # gecer; ayrica yazmaya gerek yok.
        ok, res = call("POST", "/_reindex?wait_for_completion=true&refresh=true",
                       {"conflicts": "proceed",
                        "source": {"index": tmp},
                        "dest": {"index": akis, "op_type": "create"}})
        sonra = count(akis)
        if not ok or sonra != onceki:
            print(f"        DIKKAT -- geri yazim eksik ({sonra}/{onceki}); "
                  f"gecici indeks '{tmp}' KORUNDU")
            continue
        print(f"        geri yazildi      {sonra} belge")
        call("DELETE", f"/{tmp}")

    # Akis silinince alias da dusuyor -- hepsini yeniden bagla.
    actions = [{"add": {"index": f"logs-{s['dataset']}-default", "alias": ALIAS}}
               for s in sources()]
    ok, _ = call("POST", "/_aliases", {"actions": actions})
    print(f"\n      alias {ALIAS} yeniden baglandi: {'OK' if ok else 'HATA'}")


def show_enrichment() -> None:
    """Zenginlestirmenin gercekten isledigini veriden dogrular."""
    ok, res = call("POST", "/_query", {"query":
        "FROM logs-security-* | WHERE source.geo.country_iso_code IS NOT NULL "
        "| STATS olay = COUNT(*), asn = VALUES(source.as.organization.name) "
        "BY source.geo.country_name | SORT olay DESC | LIMIT 10"})
    print("\n      DISARIDAN GELEN TRAFIK -- ulke bazinda\n")
    if ok:
        for v in res["values"]:
            asn = v[1] if isinstance(v[1], str) else ", ".join(v[1] or [])
            print(f"        {str(v[2]):22s} {v[0]:5d} olay   {str(asn)[:60]}")
    else:
        print(f"        HATA {str(res)[:200]}")

    ok, res = call("POST", "/_query", {"query":
        "FROM logs-security-* | STATS olay = COUNT(*) BY network.direction "
        "| SORT olay DESC"})
    print("\n      TRAFIK YONU\n")
    if ok:
        for v in res["values"]:
            print(f"        {str(v[1]):12s} {v[0]:6d}")


def show_retention() -> None:
    """Hangi akis hangi politikaya bagli, kac gun sakliyor."""
    ok, res = call("GET", "/_data_stream/logs-*")
    if not ok:
        print(res); return
    politika = {}
    for s in sources():
        politika[f"logs-{s['dataset']}-default"] = (s["saklama"], s["aciklama"])

    print(f"\n      {'akis':26s} {'ILM policy':22s} {'gun':>4s}  {'belge':>7s}")
    print(f"      {'-'*26} {'-'*22} {'-'*4}  {'-'*7}")
    for d in sorted(res["data_streams"], key=lambda x: x["name"]):
        gun, _ = politika.get(d["name"], ("?", ""))
        print(f"      {d['name']:26s} {str(d.get('ilm_policy')):22s} {gun:>4}  "
              f"{count(d['name']):7d}")

    # Politikanin gercekten ne yaptigini ES'in kendi agzindan dogrula.
    print("\n      ILM'in raporladigi silme esikleri:")
    for s in sources():
        ok, pol = call("GET", f"/_ilm/policy/logs-{s['dataset']}-ilm")
        if not ok:
            print(f"        logs-{s['dataset']}-ilm  YOK"); continue
        faz = pol[f"logs-{s['dataset']}-ilm"]["policy"]["phases"]
        print(f"        {'logs-'+s['dataset']+'-ilm':22s} "
              f"rollover {faz['hot']['actions']['rollover']['max_age']:>3s}  ->  "
              f"sil {faz['delete']['min_age']:>4s} sonra")


# =============================================================================
#  TASIMA -- eski akistaki belgeleri kaynagina gore dagit
# =============================================================================
def migrate(plan_only: bool = False) -> None:
    if count(OLD_STREAM) < 0:
        print(f"\n[tasima] {OLD_STREAM} yok -- tasinacak veri kalmamis.")
        return

    print(f"\n[tasima] kaynak: {OLD_STREAM}  ({count(OLD_STREAM)} belge)\n")
    toplam = 0
    for s in sources():
        # 'other' akisina, listede adi gecen HICBIR event.dataset'e uymayanlar
        # gider. Sorguyu bu yuzden must_not ile kuruyoruz.
        if s["dataset"] == "other":
            bilinen = [x["event_dataset"] for x in sources() if x["event_dataset"] != "-"]
            query = {"bool": {"must_not": [{"terms": {"event.dataset": bilinen}}]}}
            etiket = "digerleri"
        else:
            query = {"term": {"event.dataset": s["event_dataset"]}}
            etiket = s["event_dataset"]

        n = count(OLD_STREAM, query)
        hedef = f"logs-{s['dataset']}-default"
        if plan_only:
            print(f"      {etiket:22s} -> {hedef:26s} {n:6d} belge")
            toplam += n
            continue
        if n == 0:
            print(f"      {etiket:22s} -> {hedef:26s} {'0 - atlandi':>12s}")
            continue

        # op_type=create sart: veri akislarina sadece yeni belge yazilabilir,
        # ustune yazma (index) desteklenmiyor.
        # Script ise data_stream.* alanlarini ekliyor -- yeni belgelerde bunlari
        # Logstash yaziyor, tasinan eski belgelerde de ayni alanlar olsun ki
        # "FROM logs-* | STATS BY data_stream.dataset" butun veride calissin.
        ok, res = call("POST", "/_reindex?wait_for_completion=true&refresh=true", {
            "conflicts": "proceed",
            "source": {"index": OLD_STREAM, "query": query, "size": 1000},
            "dest": {"index": hedef, "op_type": "create"},
            "script": {
                "source": "ctx._source.data_stream = "
                          "['type':'logs','dataset':params.ds,'namespace':'default'];",
                "params": {"ds": s["dataset"]},
            },
        })
        if not ok:
            print(f"      {etiket:22s} -> {hedef:26s} HATA {res[:160]}")
            continue
        yazilan = res.get("created", 0)
        hata = len(res.get("failures", []))
        toplam += yazilan
        print(f"      {etiket:22s} -> {hedef:26s} {yazilan:6d} belge"
              + (f"  ({hata} hata)" if hata else ""))

    print(f"\n      {'PLAN' if plan_only else 'TASINAN'}: {toplam} belge")


# =============================================================================
#  DOGRULAMA -- sayilar tutuyor mu, alias her seyi goruyor mu
# =============================================================================
def verify() -> None:
    print("\n[dogrulama]\n")
    print(f"      {'indeks':28s} {'belge':>8s}")
    print(f"      {'-'*28} {'-'*8}")
    toplam = 0
    for s in sources():
        n = count(f"logs-{s['dataset']}-default")
        toplam += max(n, 0)
        print(f"      {'logs-' + s['dataset'] + '-default':28s} {n:8d}")
    print(f"      {'-'*28} {'-'*8}")
    print(f"      {'TOPLAM':28s} {toplam:8d}")

    eski = count(OLD_STREAM)
    print(f"\n      {'eski akis (' + OLD_STREAM + ')':28s} {eski if eski >= 0 else 'yok':>8}")

    # Asil sinav: bolunmeden once yazilmis sorgu hala ayni sonucu veriyor mu?
    for desen in (ALIAS, "logs-security-*"):
        n = count(desen)
        durum = "OK" if n == toplam else f"UYUSMUYOR (beklenen {toplam})"
        print(f"      {'sorgu: ' + desen:28s} {n:8d}   {durum}")

    ok, res = call("POST", "/_query", {
        "query": "FROM logs-security-* | STATS belge = COUNT(*) "
                 "BY data_stream.dataset | SORT belge DESC"})
    if ok:
        print("\n      ES|QL 'FROM logs-security-*' kaynak dagilimi:")
        for row in res["values"]:
            print(f"        {str(row[1]):14s} {row[0]:6d}")
    else:
        print(f"\n      ES|QL HATA: {res[:200]}")


def cutover() -> None:
    """Eski akisi siler. Ayri komut -- tasima dogrulanmadan calistirilmasin."""
    eski, yeni = count(OLD_STREAM), sum(
        max(count(f"logs-{s['dataset']}-default"), 0) for s in sources())
    if eski < 0:
        print(f"\n[cutover] {OLD_STREAM} zaten yok.")
        return
    if yeni < eski:
        print(f"\n[cutover] IPTAL -- yeni indekslerde {yeni}, eskisinde {eski} belge var.")
        print("          Once --migrate calistir.")
        return
    ok, res = call("DELETE", f"/_data_stream/{OLD_STREAM}")
    print(f"\n[cutover] {OLD_STREAM} silindi: {'OK' if ok else res}")


def main() -> None:
    ap = argparse.ArgumentParser()
    for flag in ("plan", "setup", "migrate", "verify", "cutover",
                 "retention", "show-retention", "enrich", "show-enrichment"):
        ap.add_argument(f"--{flag}", action="store_true")
    args = ap.parse_args()

    if args.plan:
        print("\n=== KAYNAKLAR (sources.conf) ===\n")
        for s in sources():
            print(f"      {s['dataset']:12s} {s['event_dataset']:20s} "
                  f"-> logs-{s['dataset']}-*   {s['aciklama']}")
        migrate(plan_only=True)
    if args.setup:
        setup()
    if args.migrate:
        migrate()
        time.sleep(1)
    if args.verify:
        verify()
    if args.enrich:
        bozuk = bozuk_esleme()
        if bozuk:
            print(f"\n[zenginlestirme] BOZUK ESLEME: {', '.join(bozuk)}")
            print("      geo.location geo_point degil -- akislar yeniden kuruluyor")
            rebuild_streams(bozuk)
        enrich_existing()
    if args.show_enrichment:
        show_enrichment()
    if args.retention:
        apply_retention()
    if args.show_retention:
        show_retention()
    if args.cutover:
        cutover()
    if not any(vars(args).values()):
        ap.print_help()


if __name__ == "__main__":
    main()
