#!/usr/bin/env python3
"""
Dashboard uretici -- ES|QL panellerinden dashboard JSON'lari olusturur.

NEDEN KOD
Dashboard'u GUI'de kurmak hizlidir ama tek seferliktir: baska bir Elastic
kurulumuna tasimak, degisikligi gozden gecirmek, geri almak mumkun olmaz.
Burada her dashboard bir JSON dosyasi -- kurallarda oldugu gibi.

NEDEN ES|QL PANELLERI
Klasik Lens panelleri her alan icin ayri agregasyon tanimi ister ve JSON'lari
cok uzar. ES|QL panelinde sorgu neyse panel odur: okunabilir, kopyalanabilir,
Discover'da birebir test edilebilir.

Panel tipleri:
    metric  -> tek sayi
    table   -> siralanmis tablo
    xy      -> zaman serisi (yigilmis cubuk)

Kullanim:
    python scripts/build-dashboards.py            # dashboards/*.json uret
    python scripts/build-dashboards.py --load     # uret + Kibana'ya yukle
"""
from __future__ import annotations

import argparse
import base64
import json
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
OUT = LAB / "dashboards"
EXPORT = OUT / "exported"
KIBANA = "http://localhost:5601"
DATA_VIEW = "616c4aba-7b6f-41f9-8513-7dac07e2dc72"      # logs-security-*
# Alarm panelleri BASKA bir indeksi sorgular (.alerts-security.*). ES|QL sorgusu
# indeksi kendi yazsa da Lens embeddable'in katman referansi o indeksi KAPSAYAN
# bir data view'i gostermeli; gostermezse panel dashboard'da render edilmez.
ALERT_VIEW = "siem-lab-alerts"
ALERTS = ".alerts-security.alerts-default*"
REF_NAME = "textBasedLanguages-datasource-layer-l1"

# -----------------------------------------------------------------------------
#  KAYNAK INDEKSLERI
# -----------------------------------------------------------------------------
#  Loglar artik tek indekste degil, kaynak basina ayri veri akislarinda duruyor.
#  Her panel SADECE ihtiyaci olan kaynagi okur: kimlik dogrulama paneli guvenlik
#  duvarinin 6000 kaydini bosuna taramaz.
#
#  LOGS hala calisiyor: 'logs-security-all' alias'i butun akislari kapsiyor ve
#  joker desen o alias'i cozuyor. Kaynak farketmeyen paneller (EPS, log sagligi)
#  bunu kullanir.
#
#  Kaynak listesi: elasticsearch/config/sources.conf
LOGS   = "logs-security-*"                       # hepsi (alias uzerinden)
FGT    = "logs-fortigate-*"
SQUID  = "logs-squid-*"
WIN    = "logs-winevent-*"
DNS    = "logs-dns-*"
SYSLOG = "logs-syslog-*"
OTHER  = "logs-other-*"
WAF    = "logs-waf-*"

# Birden fazla kaynagin ayni soruyu cevapladigi durumlar. ES|QL virgulle
# ayrilmis desen listesi kabul ediyor: FROM logs-fortigate-*,logs-dns-*
NET  = f"{FGT},{DNS}"                            # event.category: network olanlar
TRAF = f"{FGT},{SQUID}"                          # byte sayaci tasiyan kaynaklar
PORT = f"{FGT},{SYSLOG}"                         # destination.port tasiyan kaynaklar
AUTH = f"{WIN},{SYSLOG},{OTHER}"                 # kimlik dogrulama


def password() -> str:
    for line in (LAB / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("ELASTIC_PASSWORD="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(".env icinde ELASTIC_PASSWORD yok")


# =============================================================================
#  Panel kuruculari
# =============================================================================
#  Panel basina data view. Lens, ES|QL sorgusu indeksi kendi yazsa bile katman
#  basina bir index-pattern referansi ister ve o referans sorgunun okudugu
#  indeksi KAPSAMALI. Tek kaynak okuyan panele o kaynagin gorunumu, birden
#  fazla kaynak okuyana hepsini kapsayan gorunum verilir.
VIEWS = {LOGS: "siem-tum-kaynaklar", FGT: "siem-fortigate", SQUID: "siem-squid",
         WAF: "siem-waf",
         WIN: "siem-winevent", DNS: "siem-dns", SYSLOG: "siem-syslog",
         OTHER: "siem-other"}


def _view_for(esql: str) -> str:
    """Sorgu hangi indeksi okuyorsa onu kapsayan data view'i sec."""
    if ".alerts-" in esql:
        return ALERT_VIEW
    hedef = esql.split("FROM", 1)[1].strip().split("|")[0].strip()
    return VIEWS.get(hedef, "siem-tum-kaynaklar")


def _layer(esql: str, cols: list[tuple[str, str]]) -> dict:
    return {"textBased": {"layers": {"l1": {
        "index": _view_for(esql),
        "query": {"esql": esql},
        "columns": [{"columnId": c, "fieldName": c, "meta": {"type": t}} for c, t in cols],
        "timeField": "@timestamp",
    }}}}


def metric(title: str, esql: str, field: str, subtitle: str = "") -> dict:
    return {"title": title, "visualizationType": "lnsMetric", "state": {
        "datasourceStates": _layer(esql, [(field, "number")]),
        "visualization": {"layerId": "l1", "layerType": "data",
                          "metricAccessor": field, "subtitle": subtitle},
        "filters": [], "query": {"esql": esql}}}


def table(title: str, esql: str, cols: list[tuple[str, str]]) -> dict:
    return {"title": title, "visualizationType": "lnsDatatable", "state": {
        "datasourceStates": _layer(esql, cols),
        "visualization": {"layerId": "l1", "layerType": "data",
                          "columns": [{"columnId": c} for c, _ in cols]},
        "filters": [], "query": {"esql": esql}}}


def xy(title: str, esql: str, x: str, y: str | list[str], split: str | None = None,
       kind: str = "bar_stacked") -> dict:
    # y birden fazla olabilir: ayni eksende iki seri (ort/tepe, giden/gelen gibi).
    ys = [y] if isinstance(y, str) else list(y)
    cols = [(x, "date")] + [(c, "number") for c in ys] + ([(split, "string")] if split else [])
    layer = {"layerId": "l1", "layerType": "data", "seriesType": kind,
             "xAccessor": x, "accessors": ys}
    if split:
        layer["splitAccessor"] = split
    return {"title": title, "visualizationType": "lnsXY", "state": {
        "datasourceStates": _layer(esql, cols),
        "visualization": {"legend": {"isVisible": True, "position": "right"},
                          "preferredSeriesType": kind, "valueLabels": "hide",
                          "layers": [layer]},
        "filters": [], "query": {"esql": esql}}}


def dashboard(slug: str, title: str, description: str,
              panels: list[tuple[dict, dict]]) -> dict:
    """
    Panelleri AYRI Lens nesneleri olarak uretir, dashboard onlara referans verir.

    NEDEN BY-REFERENCE
    Panelleri dashboard'un icine gomen (by-value) yaklasim tek panelde calisiyor
    ama coklu panelde Lens embeddable'i patliyor:
      "Cannot read properties of undefined (reading 'map')"
    Referansli yapida her panel kendi basina gecerli bir Lens nesnesi; Kibana
    onu Visualize Library'den de acabiliyor, baska dashboard'da tekrar
    kullanabiliyor ve tek tek duzenleyebiliyor. Uretim SOC'larinda tercih
    edilen yapi da budur.

    Donus: {"lens": [...], "dashboard": {...}} -- tek dosyada paket.
    """
    lens_objs, pjson, refs = [], [], []
    for i, (attrs, grid) in enumerate(panels, start=1):
        pid = f"p{i}"
        lens_id = f"siem-lab-{slug}-{pid}"
        view = _view_for(attrs["state"]["query"]["esql"])

        lens_objs.append({
            "id": lens_id,
            "attributes": attrs,
            # ES|QL sorgusu indeksi kendi yazsa da Lens KATMAN BASINA bir
            # index-pattern referansi bekler; yoksa dashboard'da render etmez.
            "references": [{"type": "index-pattern", "id": view, "name": REF_NAME}],
        })
        pjson.append({
            "type": "lens",
            "panelIndex": pid,
            "gridData": {**grid, "i": pid},
            "panelRefName": f"panel_{pid}",
            "embeddableConfig": {"enhancements": {}},
            "title": attrs["title"],
        })
        refs.append({"name": f"panel_{pid}", "type": "lens", "id": lens_id})

    return {"lens": lens_objs, "dashboard": {"attributes": {
        "title": title,
        "description": description,
        "panelsJSON": json.dumps(pjson),
        # optionsJSON'i MINIMUM tut. syncColors/syncCursor/syncTooltips
        # anahtarlari eklendiginde Lens panelleri render edilmiyor
        # ("Cannot read properties of undefined"); ayni paneller bu anahtarlar
        # olmadan sorunsuz aciliyor.
        "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "timeRestore": False,
        "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "", "language": "kuery"}, "filter": []})},
    }, "references": refs}}


# yerlesim kisayollari (Kibana gridi 48 kolon)
def g(x, y, w, h): return {"x": x, "y": y, "w": w, "h": h}


# =============================================================================
#  DASHBOARD 1 -- SOC Genel Bakis
# =============================================================================
def soc_overview() -> dict:
    return dashboard(
        "soc-overview",
        "SOC - Genel Bakis",
        "Vardiya baslangicinda ilk bakilacak ekran: acik alarmlar, hangi kural, hangi varlik.",
        [
            (metric("Toplam alarm",
                    f"FROM {ALERTS} | STATS alarm = COUNT(*)", "alarm",
                    "secili zaman araliginda"), g(0, 0, 12, 8)),
            (metric("Kritik + Yuksek",
                    f'FROM {ALERTS} | WHERE kibana.alert.severity IN ("critical","high") '
                    f"| STATS alarm = COUNT(*)", "alarm", "oncelikli inceleme"), g(12, 0, 12, 8)),
            (metric("Alarm ureten kural",
                    f"FROM {ALERTS} | STATS kural = COUNT_DISTINCT(kibana.alert.rule.name)",
                    "kural", "farkli kural sayisi"), g(24, 0, 12, 8)),
            (metric("Etkilenen varlik",
                    f"FROM {ALERTS} | STATS varlik = COUNT_DISTINCT(host.name)",
                    "varlik", "alarm alan host"), g(36, 0, 12, 8)),

            (xy("Alarm zaman serisi (severity)",
                f"FROM {ALERTS} | STATS alarm = COUNT(*) "
                f"BY pencere = BUCKET(@timestamp, 50, ?_tstart, ?_tend), kibana.alert.severity",
                "pencere", "alarm", "kibana.alert.severity"), g(0, 8, 48, 14)),

            (table("Kural bazinda alarm",
                   f"FROM {ALERTS} | STATS alarm = COUNT(*), "
                   f"son = MAX(@timestamp) BY kibana.alert.rule.name, kibana.alert.severity "
                   f"| SORT alarm DESC | LIMIT 20",
                   [("kibana.alert.rule.name", "string"), ("kibana.alert.severity", "string"),
                    ("alarm", "number"), ("son", "date")]), g(0, 22, 28, 16)),

            (table("KORELASYON: ayni host'ta birden fazla kural",
                   f"FROM {ALERTS} | STATS kural = COUNT_DISTINCT(kibana.alert.rule.name), "
                   f"kurallar = VALUES(kibana.alert.rule.name) BY host.name "
                   f"| WHERE kural >= 2 | SORT kural DESC | LIMIT 10",
                   [("host.name", "string"), ("kural", "number"), ("kurallar", "string")]),
             g(28, 22, 20, 16)),
        ])


# =============================================================================
#  DASHBOARD 2 -- Ag Trafigi
# =============================================================================
def network() -> dict:
    return dashboard(
        "network",
        "Ag Trafigi",
        "Kim nereye baglaniyor, ne engelleniyor, kim veri gonderiyor.",
        [
            (metric("Ag olayi",
                    f'FROM {NET} | WHERE event.category == "network" | STATS olay = COUNT(*)',
                    "olay"), g(0, 0, 12, 8)),
            (metric("Engellenen",
                    f'FROM {NET} | WHERE event.category == "network" '
                    f'AND event.outcome == "failure" | STATS olay = COUNT(*)',
                    "olay", "event.outcome: failure"), g(12, 0, 12, 8)),
            (metric("Giden veri (MB)",
                    f"FROM {TRAF} | STATS mb = ROUND(SUM(source.bytes)/1048576.0, 1)", "mb"),
             g(24, 0, 12, 8)),
            (metric("Farkli hedef",
                    f"FROM {LOGS} | STATS hedef = COUNT_DISTINCT(destination.ip)", "hedef"),
             g(36, 0, 12, 8)),

            (xy("Trafik zaman serisi (sonuc)",
                f'FROM {NET} | WHERE event.category == "network" | STATS olay = COUNT(*) '
                f"BY pencere = BUCKET(@timestamp, 50, ?_tstart, ?_tend), event.outcome",
                "pencere", "olay", "event.outcome"), g(0, 8, 48, 14)),

            (table("TARAMA ADAYI: cok hedefe dokunanlar",
                   f'FROM {NET} | WHERE event.category == "network" '
                   f"| STATS hedef = COUNT_DISTINCT(destination.ip), "
                   f"port = COUNT_DISTINCT(destination.port), olay = COUNT(*) BY source.ip "
                   f"| WHERE hedef >= 10 | SORT hedef DESC | LIMIT 15",
                   [("source.ip", "string"), ("hedef", "number"),
                    ("port", "number"), ("olay", "number")]), g(0, 22, 24, 16)),

            (table("En cok veri gonderenler (MB)",
                   f"FROM {TRAF} | STATS giden_mb = ROUND(SUM(source.bytes)/1048576.0, 2), "
                   f"gelen_mb = ROUND(SUM(destination.bytes)/1048576.0, 2) "
                   f"BY source.ip, destination.ip | WHERE giden_mb > 1 "
                   f"| SORT giden_mb DESC | LIMIT 15",
                   [("source.ip", "string"), ("destination.ip", "string"),
                    ("giden_mb", "number"), ("gelen_mb", "number")]), g(24, 22, 24, 16)),

            (table("Engellenen hedef portlar",
                   f'FROM {PORT} | WHERE event.outcome == "failure" '
                   f"AND destination.port IS NOT NULL "
                   f"| STATS olay = COUNT(*), kaynak = COUNT_DISTINCT(source.ip) "
                   f"BY destination.port | SORT olay DESC | LIMIT 15",
                   [("destination.port", "number"), ("olay", "number"),
                    ("kaynak", "number")]), g(0, 38, 24, 14)),

            (table("En cok gidilen alan adlari",
                   f"FROM {SQUID} | WHERE url.domain IS NOT NULL "
                   f"| STATS olay = COUNT(*) BY url.domain | SORT olay DESC | LIMIT 15",
                   [("url.domain", "string"), ("olay", "number")]), g(24, 38, 24, 14)),

            # --- GeoIP / ASN zenginlestirmesi -------------------------------
            # Bu paneller boru hattinin (siem-enrich) doldurdugu alanlari okur.
            # Zenginlestirme kapaliysa bos donerler -- bos panel "veri yok"
            # demek degil, "zenginlestirme calismiyor" demek olabilir.
            (table("GEO: disaridan gelen trafik",
                   f'FROM {LOGS} | WHERE network.direction == "inbound" '
                   f"| STATS olay = COUNT(*), kaynak = COUNT_DISTINCT(source.ip), "
                   f"saglayici = VALUES(source.as.organization.name) "
                   f"BY source.geo.country_name | SORT olay DESC | LIMIT 15",
                   [("source.geo.country_name", "string"), ("olay", "number"),
                    ("kaynak", "number"), ("saglayici", "string")]), g(0, 52, 26, 15)),

            (table("GEO: disa giden hedefler",
                   f'FROM {LOGS} | WHERE network.direction == "outbound" '
                   f"| STATS olay = COUNT(*), mb = ROUND(SUM(source.bytes)/1048576.0, 1), "
                   f"hedef = COUNT_DISTINCT(destination.ip) "
                   f"BY destination.geo.country_name, destination.as.organization.name "
                   # mb'ye gore siralarken NULL satirlar basa gecer: byte
                   # sayaci olmayan kaynaklardan (DNS gibi) gelen gruplar
                   # tabloyu doldurur ve asil hacim asagida kalir.
                   f"| WHERE mb IS NOT NULL | SORT mb DESC | LIMIT 15",
                   [("destination.geo.country_name", "string"),
                    ("destination.as.organization.name", "string"),
                    ("olay", "number"), ("mb", "number"), ("hedef", "number")]),
             g(26, 52, 22, 15)),

            (xy("Trafik yonu zaman serisi",
                f"FROM {LOGS} | WHERE network.direction IS NOT NULL "
                f"| STATS olay = COUNT(*) "
                f"BY pencere = BUCKET(@timestamp, 50, ?_tstart, ?_tend), network.direction",
                "pencere", "olay", "network.direction"), g(0, 67, 48, 13)),
        ])


# =============================================================================
#  DASHBOARD 3 -- Kimlik Dogrulama
# =============================================================================
def authentication() -> dict:
    A = f'FROM {AUTH} | WHERE event.category == "authentication"'
    return dashboard(
        "authentication",
        "Kimlik Dogrulama",
        "Basarisiz girisler, brute force ve password spraying gostergeleri.",
        [
            (metric("Basarisiz giris",
                    f'{A} AND event.outcome == "failure" | STATS olay = COUNT(*)', "olay"),
             g(0, 0, 12, 8)),
            (metric("Basarili giris",
                    f'{A} AND event.outcome == "success" | STATS olay = COUNT(*)', "olay"),
             g(12, 0, 12, 8)),
            (metric("Hedeflenen hesap",
                    f'{A} AND event.outcome == "failure" '
                    f"| STATS hesap = COUNT_DISTINCT(user.name)", "hesap"), g(24, 0, 12, 8)),
            (metric("Kaynak IP",
                    f'{A} AND event.outcome == "failure" '
                    f"| STATS kaynak = COUNT_DISTINCT(source.ip)", "kaynak"), g(36, 0, 12, 8)),

            (xy("Giris denemeleri (sonuc)",
                f"{A} | STATS olay = COUNT(*) "
                f"BY pencere = BUCKET(@timestamp, 50, ?_tstart, ?_tend), event.outcome",
                "pencere", "olay", "event.outcome"), g(0, 8, 48, 14)),

            (table("ONEMLI: basarisiz -> basarili zinciri",
                   f"{A} | STATS fail = COUNT(*) WHERE event.outcome == \"failure\", "
                   f"succ = COUNT(*) WHERE event.outcome == \"success\", "
                   f"son = MAX(@timestamp) BY user.name, source.ip "
                   f"| WHERE fail >= 3 AND succ >= 1 | SORT fail DESC | LIMIT 15",
                   [("user.name", "string"), ("source.ip", "string"),
                    ("fail", "number"), ("succ", "number"), ("son", "date")]),
             g(0, 22, 26, 16)),

            (table("SPRAYING ADAYI: cok hesaba az deneme",
                   f'{A} AND event.outcome == "failure" '
                   f"| STATS hesap = COUNT_DISTINCT(user.name), deneme = COUNT(*), "
                   f"hesaplar = VALUES(user.name) BY source.ip "
                   f"| WHERE hesap >= 3 | SORT hesap DESC | LIMIT 15",
                   [("source.ip", "string"), ("hesap", "number"),
                    ("deneme", "number"), ("hesaplar", "string")]), g(26, 22, 22, 16)),

            (table("Hesap bazinda basarisiz giris",
                   f'{A} AND event.outcome == "failure" '
                   f"| STATS deneme = COUNT(*), kaynak = COUNT_DISTINCT(source.ip) "
                   f"BY user.name | SORT deneme DESC | LIMIT 20",
                   [("user.name", "string"), ("deneme", "number"), ("kaynak", "number")]),
             g(0, 38, 24, 14)),

            (table("Hesap yayilimi (kac makinede)",
                   f'{A} AND event.outcome == "success" '
                   f"| STATS host = COUNT_DISTINCT(host.name), hostlar = VALUES(host.name) "
                   f"BY user.name | SORT host DESC | LIMIT 20",
                   [("user.name", "string"), ("host", "number"), ("hostlar", "string")]),
             g(24, 38, 24, 14)),

            # Yurt disindan giris denemesi, coğrafya olmadan gorulemezdi:
            # onceden sadece "tanimadigim IP" denebiliyordu.
            (table("GEO: yurt disindan giris denemeleri",
                   f"{A} AND source.geo.country_iso_code IS NOT NULL "
                   f"| STATS deneme = COUNT(*), "
                   f'basarisiz = COUNT(*) WHERE event.outcome == "failure", '
                   f'basarili = COUNT(*) WHERE event.outcome == "success", '
                   f"hesap = COUNT_DISTINCT(user.name) "
                   f"BY source.geo.country_name, source.as.organization.name "
                   f"| SORT deneme DESC | LIMIT 15",
                   [("source.geo.country_name", "string"),
                    ("source.as.organization.name", "string"),
                    ("deneme", "number"), ("basarisiz", "number"),
                    ("basarili", "number"), ("hesap", "number")]), g(0, 52, 48, 15)),
        ])


# =============================================================================
#  DASHBOARD 4 -- Log Saglik
# =============================================================================
def ingest_health() -> dict:
    return dashboard(
        "ingest-health",
        "Log Sagligi",
        "Hangi kaynak ne kadar log gonderiyor. Bir kaynak sustuysa kor nokta demektir.",
        [
            (metric("Toplam belge",
                    f"FROM {LOGS} | STATS belge = COUNT(*)", "belge"), g(0, 0, 16, 8)),
            (metric("Aktif kaynak",
                    f"FROM {LOGS} | STATS kaynak = COUNT_DISTINCT(event.dataset)", "kaynak"),
             g(16, 0, 16, 8)),
            (metric("Farkli host",
                    f"FROM {LOGS} | STATS host = COUNT_DISTINCT(host.name)", "host"),
             g(32, 0, 16, 8)),

            (xy("Kaynak bazinda hacim",
                f"FROM {LOGS} | STATS belge = COUNT(*) "
                f"BY pencere = BUCKET(@timestamp, 50, ?_tstart, ?_tend), event.dataset",
                "pencere", "belge", "event.dataset"), g(0, 8, 48, 15)),

            (table("KAYNAK DURUMU: son gorulme",
                   f"FROM {LOGS} | STATS belge = COUNT(*), ilk = MIN(@timestamp), "
                   f"son = MAX(@timestamp) BY event.dataset, observer.product "
                   f"| SORT son DESC",
                   [("event.dataset", "string"), ("observer.product", "string"),
                    ("belge", "number"), ("ilk", "date"), ("son", "date")]),
             g(0, 23, 26, 14)),

            (table("Saatlik dagilim",
                   f'FROM {LOGS} | EVAL saat = DATE_EXTRACT("HOUR_OF_DAY", @timestamp) '
                   f"| STATS belge = COUNT(*) BY saat | SORT saat ASC | LIMIT 24",
                   [("saat", "number"), ("belge", "number")]), g(26, 23, 22, 14)),

            (table("Olay tipi dagilimi",
                   f"FROM {LOGS} | STATS belge = COUNT(*) BY event.category, event.outcome "
                   f"| SORT belge DESC | LIMIT 20",
                   [("event.category", "string"), ("event.outcome", "string"),
                    ("belge", "number")]), g(0, 37, 24, 14)),

            (table("En aktif hostlar",
                   f"FROM {LOGS} | WHERE host.name IS NOT NULL "
                   f"| STATS belge = COUNT(*), kategori = COUNT_DISTINCT(event.category) "
                   f"BY host.name | SORT belge DESC | LIMIT 15",
                   [("host.name", "string"), ("belge", "number"), ("kategori", "number")]),
             g(24, 37, 24, 14)),
        ])


# =============================================================================
#  DASHBOARD 5 -- EPS (SIEM performansi)
# =============================================================================
#  EPS = events per second. Bir SIEM'in en temel kapasite olcusu: lisans
#  boyutlandirmasi, donanim planlamasi ve "kaynak sustu mu" kontrolu buna bakar.
#
#  IKI FARKLI EPS VAR, IKISI DE DOGRU
#    aralik EPS  = toplam olay / secili araligin saniyesi
#                  Gece bosluklarini da sayar. Kapasite/lisans hesabi budur.
#    aktif EPS   = log GELEN dakikalarin ortalamasi
#                  Bosluklari saymaz. Sistem calisirken gercek hizi budur.
#  Ikisi arasindaki fark ne kadar buyukse trafik o kadar patlamali (bursty)
#  demektir; donanim tepe degere gore secilir, ortalamaya gore degil.
#
#  OLCUM YONTEMI
#  Once 1 dakikalik kovalara sayilir, sonra o kovalar uzerinden ortalama/tepe/p95
#  alinir. Dogrudan dashboard kovasina bolmek yaniltir: kova genisligi zaman
#  araligina gore degistigi icin ayni veri farkli EPS gosterir.
# =============================================================================
def eps() -> dict:
    # 1 dakikalik kova -> uzerine ikinci STATS. Kova sabit oldugu icin sonuc
    # secili zaman araligindan bagimsiz; 15 dakikada da 30 gunde de ayni EPS.
    DK = f"FROM {LOGS} | STATS c = COUNT(*) BY dk = BUCKET(@timestamp, 1 minute)"
    ARALIK = 'DATE_DIFF("seconds", ?_tstart, ?_tend)'
    return dashboard(
        "eps",
        "SIEM Performans - EPS",
        "Saniyede kac olay isleniyor: ortalama, tepe, p95 ve kaynak bazinda dagilim. "
        "Kapasite planlamasi ve kor nokta tespiti icin.",
        [
            (metric("Ortalama EPS",
                    f"FROM {LOGS} | STATS c = COUNT(*) "
                    f"| EVAL eps = ROUND(c * 1.0 / {ARALIK}, 3) | KEEP eps", "eps",
                    "secili aralik / bosluklar dahil"), g(0, 0, 12, 8)),
            (metric("Tepe EPS",
                    f"{DK} | STATS eps = ROUND(MAX(c)/60.0, 2)", "eps",
                    "en yogun 1 dakika"), g(12, 0, 12, 8)),
            (metric("Toplam olay",
                    f"FROM {LOGS} | STATS olay = COUNT(*)", "olay",
                    "secili aralikta"), g(24, 0, 12, 8)),
            (metric("Gunluk olay",
                    f"FROM {LOGS} | STATS c = COUNT(*) "
                    f"| EVAL gunluk = ROUND(c * 86400.0 / {ARALIK}, 0) | KEEP gunluk",
                    "gunluk", "lisans boyutlandirmasi"), g(36, 0, 12, 8)),

            (metric("Aktif dakika EPS",
                    f"{DK} | STATS eps = ROUND(AVG(c)/60.0, 3)", "eps",
                    "sadece log gelen dakikalar"), g(0, 8, 16, 7)),
            (metric("p95 EPS",
                    f"{DK} | STATS eps = ROUND(PERCENTILE(c, 95)/60.0, 2)", "eps",
                    "dakikalarin %95'i bunun altinda"), g(16, 8, 16, 7)),
            (metric("Son log (dk once)",
                    f"FROM {LOGS} | STATS son = MAX(@timestamp) "
                    f'| EVAL gecikme_dk = ROUND(DATE_DIFF("minutes", son, NOW()) * 1.0, 1) '
                    f"| KEEP gecikme_dk", "gecikme_dk",
                    "buyurse besleme durmus demektir"), g(32, 8, 16, 7)),

            # Ortalama ve tepe AYNI grafikte: aradaki makas patlamaligi gosterir.
            (xy("EPS zaman serisi (ortalama / tepe)",
                f"{DK} | EVAL eps = c / 60.0 "
                f"| STATS ort_eps = ROUND(AVG(eps), 3), tepe_eps = ROUND(MAX(eps), 2) "
                f"BY pencere = BUCKET(dk, 50, ?_tstart, ?_tend) | SORT pencere ASC",
                "pencere", ["ort_eps", "tepe_eps"], kind="line"), g(0, 15, 48, 14)),

            (xy("Kaynak bazinda EPS",
                f"FROM {LOGS} | STATS c = COUNT(*) "
                f"BY dk = BUCKET(@timestamp, 1 minute), event.dataset "
                f"| EVAL eps = c / 60.0 | STATS eps = ROUND(AVG(eps), 3) "
                f"BY pencere = BUCKET(dk, 50, ?_tstart, ?_tend), event.dataset "
                f"| SORT pencere ASC",
                "pencere", "eps", "event.dataset"), g(0, 29, 48, 14)),

            (table("Kaynak bazinda EPS ozeti",
                   f"FROM {LOGS} | STATS c = COUNT(*) "
                   f"BY dk = BUCKET(@timestamp, 1 minute), event.dataset "
                   f"| STATS olay = SUM(c), ort_eps = ROUND(AVG(c)/60.0, 3), "
                   f"tepe_eps = ROUND(MAX(c)/60.0, 2), dakika = COUNT(*) "
                   f"BY event.dataset | SORT olay DESC",
                   [("event.dataset", "string"), ("olay", "number"),
                    ("ort_eps", "number"), ("tepe_eps", "number"),
                    ("dakika", "number")]), g(0, 43, 26, 15)),

            # Bir kaynagin susmasi alarm uretmez -- sadece kor nokta yaratir.
            # Bu tablo o yuzden var: en ustteki satir en uzun sessiz kalan kaynak.
            (table("KOR NOKTA: kaynak sessizligi",
                   f"FROM {LOGS} | STATS olay = COUNT(*), son = MAX(@timestamp) "
                   f"BY event.dataset, observer.product "
                   f'| EVAL sessiz_dk = ROUND(DATE_DIFF("minutes", son, NOW()) * 1.0, 0) '
                   f"| SORT sessiz_dk DESC",
                   [("event.dataset", "string"), ("observer.product", "string"),
                    ("sessiz_dk", "number"), ("olay", "number"), ("son", "date")]),
             g(26, 43, 22, 15)),
        ])


# =============================================================================
#  DASHBOARD 6 -- Flow (ag akisi)
# =============================================================================
#  Elimizde NetFlow/IPFIX yok; guvenlik duvari ve proxy loglari akis kaydi
#  gorevi goruyor. Bir akisi tanimlayan alanlar burada da tam:
#      source.ip  destination.ip  destination.port  network.protocol
#      source.bytes (giden)  destination.bytes (gelen)
#  network.bytes ve network.packets bu veride hic dolmuyor -- o yuzden hacim
#  hesaplari source.bytes + destination.bytes uzerinden yapiliyor.
#
#  NEDEN AYRI DASHBOARD
#  "Ag Trafigi" guvenlik sorusu sorar (kim tariyor, ne engellendi). Bu ekran
#  hacim sorusu sorar (ne kadar veri, hangi yonde, hangi protokolde). Ikisi
#  ayni panelde karisirsa ikisi de okunmaz olur.
# =============================================================================
def flow() -> dict:
    F = f"FROM {TRAF} | WHERE source.bytes IS NOT NULL OR destination.bytes IS NOT NULL"
    return dashboard(
        "flow",
        "Ag Akisi - Flow",
        "Hacim ve throughput: ne kadar veri, hangi yonde, hangi protokolde, kim tasiyor.",
        [
            (metric("Toplam trafik (GB)",
                    f"{F} | STATS gb = ROUND((SUM(source.bytes) + SUM(destination.bytes)) "
                    f"/ 1073741824.0, 3)", "gb", "giden + gelen"), g(0, 0, 12, 8)),
            (metric("Ortalama throughput (Mbps)",
                    f"{F} | STATS b = SUM(source.bytes) + SUM(destination.bytes) "
                    f"BY dk = BUCKET(@timestamp, 1 minute) "
                    f"| STATS mbps = ROUND(AVG(b) * 8 / 60000000.0, 3)", "mbps",
                    "trafik olan dakikalar"), g(12, 0, 12, 8)),
            (metric("Tepe throughput (Mbps)",
                    f"{F} | STATS b = SUM(source.bytes) + SUM(destination.bytes) "
                    f"BY dk = BUCKET(@timestamp, 1 minute) "
                    f"| STATS mbps = ROUND(MAX(b) * 8 / 60000000.0, 2)", "mbps",
                    "en yogun 1 dakika"), g(24, 0, 12, 8)),
            (metric("Akis kaydi",
                    f"{F} | STATS akis = COUNT(*)", "akis",
                    "byte sayaci olan olay"), g(36, 0, 12, 8)),

            (metric("Farkli konusma",
                    f'{F} | EVAL konusma = CONCAT(TO_STRING(source.ip), " -> ", '
                    f"TO_STRING(destination.ip)) | STATS konusma = COUNT_DISTINCT(konusma)",
                    "konusma", "kaynak-hedef cifti"), g(0, 8, 16, 7)),
            (metric("Ortalama akis (KB)",
                    f"{F} | EVAL toplam = source.bytes + destination.bytes "
                    f"| STATS ort_kb = ROUND(AVG(toplam)/1024.0, 1)", "ort_kb",
                    "akis basina veri"), g(16, 8, 16, 7)),
            (metric("Farkli hedef port",
                    f"{F} | STATS port = COUNT_DISTINCT(destination.port)", "port",
                    "servis cesitliligi"), g(32, 8, 16, 7)),

            # Giden ve gelen AYRI seri: normal kullanicida gelen baskin olur.
            # Giden cizginin gelenin uzerine cikmasi veri sizintisinin ilk isaretidir.
            (xy("Throughput zaman serisi (giden / gelen Mbps)",
                f"{F} | STATS giden = SUM(source.bytes), gelen = SUM(destination.bytes) "
                f"BY dk = BUCKET(@timestamp, 1 minute) "
                f"| STATS giden_mbps = ROUND(AVG(giden) * 8 / 60000000.0, 4), "
                f"gelen_mbps = ROUND(AVG(gelen) * 8 / 60000000.0, 4) "
                f"BY pencere = BUCKET(dk, 50, ?_tstart, ?_tend) | SORT pencere ASC",
                "pencere", ["giden_mbps", "gelen_mbps"], kind="line"), g(0, 15, 48, 14)),

            (xy("Protokol bazinda akis",
                f"{F} | WHERE network.protocol IS NOT NULL | STATS akis = COUNT(*) "
                f"BY pencere = BUCKET(@timestamp, 50, ?_tstart, ?_tend), network.protocol",
                "pencere", "akis", "network.protocol"), g(0, 29, 48, 13)),

            (table("TOP TALKER: en cok veri tasiyan akislar",
                   f"{F} | WHERE destination.port IS NOT NULL "
                   f"| STATS akis = COUNT(*), giden_mb = ROUND(SUM(source.bytes)/1048576.0, 2), "
                   f"gelen_mb = ROUND(SUM(destination.bytes)/1048576.0, 2) "
                   f"BY source.ip, destination.ip, destination.port, network.protocol "
                   f"| SORT giden_mb DESC | LIMIT 15",
                   [("source.ip", "string"), ("destination.ip", "string"),
                    ("destination.port", "number"), ("network.protocol", "string"),
                    ("akis", "number"), ("giden_mb", "number"), ("gelen_mb", "number")]),
             g(0, 42, 28, 16)),

            # Asimetri orani = giden / gelen. Ic aglarda normal deger 1'in ALTINDA
            # olur (indirilen veri yuklenenden fazladir). Oranin buyumesi
            # yukleme agirlikli davranis demektir: yedekleme, senkron, exfil.
            (table("ASIMETRI: giden >> gelen",
                   f"{F} | STATS giden_mb = ROUND(SUM(source.bytes)/1048576.0, 2), "
                   f"gelen_mb = ROUND(SUM(destination.bytes)/1048576.0, 2), akis = COUNT(*) "
                   f"BY source.ip | EVAL oran = ROUND(giden_mb / (gelen_mb + 0.01), 1) "
                   f"| WHERE giden_mb > 1 | SORT oran DESC | LIMIT 15",
                   [("source.ip", "string"), ("giden_mb", "number"),
                    ("gelen_mb", "number"), ("oran", "number"), ("akis", "number")]),
             g(28, 42, 20, 16)),

            (table("Protokol dagilimi",
                   f"{F} | WHERE network.protocol IS NOT NULL "
                   f"| STATS akis = COUNT(*), "
                   f"mb = ROUND((SUM(source.bytes)+SUM(destination.bytes))/1048576.0, 2), "
                   f"kaynak = COUNT_DISTINCT(source.ip) BY network.protocol "
                   f"| SORT akis DESC | LIMIT 15",
                   [("network.protocol", "string"), ("akis", "number"),
                    ("mb", "number"), ("kaynak", "number")]), g(0, 58, 24, 14)),

            (table("Hedef port dagilimi",
                   f"{F} | WHERE destination.port IS NOT NULL | STATS akis = COUNT(*), "
                   f"mb = ROUND((SUM(source.bytes)+SUM(destination.bytes))/1048576.0, 2), "
                   f"kaynak = COUNT_DISTINCT(source.ip) BY destination.port "
                   f"| SORT akis DESC | LIMIT 15",
                   [("destination.port", "number"), ("akis", "number"),
                    ("mb", "number"), ("kaynak", "number")]), g(24, 58, 24, 14)),
        ])


# =============================================================================
#  DASHBOARD 7 -- WAF (web uygulama guvenlik duvari)
# =============================================================================
#  Iki farkli soruya bakiyor ve ikisini karistirmamak gerekiyor:
#
#    GUVENLIK   Kim saldiriyor, neyi deniyor, engellendi mi?
#    TUNING     Hangi kural cok tetikleniyor? Bu kural gercekten saldiri mi
#               yakaliyor, yoksa mesru trafige mi takiliyor?
#
#  Ikincisi WAF isinin buyuk kismidir. Kural setini kurmak bir gunluk is;
#  yanlis pozitifleri ayiklamak sureklidir.
#
#  NOT: Bu kaynak sadece CRS'in FLAGLEDIGI istekleri gorur (RelevantOnly).
#  "Kac istek geldi" sorusunun cevabi burada degil, erisim logunda.
# =============================================================================
def waf() -> dict:
    return dashboard(
        "waf",
        "WAF - Web Uygulama Guvenligi",
        "OWASP CRS kural eslesmeleri: kim neyi denedi, engellendi mi, hangi kural tetikledi.",
        [
            (metric("Engellenen istek",
                    f'FROM {WAF} | WHERE event.outcome == "failure" | STATS istek = COUNT(*)',
                    "istek", "arka uca hic ulasmadi"), g(0, 0, 12, 8)),
            (metric("Farkli kaynak",
                    f"FROM {WAF} | STATS kaynak = COUNT_DISTINCT(source.ip)", "kaynak",
                    "kac ayri adres"), g(12, 0, 12, 8)),
            (metric("Tepe anomali puani",
                    f"FROM {WAF} | STATS puan = MAX(waf.anomaly_score)", "puan",
                    "esik 5 -- ustu engellenir"), g(24, 0, 12, 8)),
            (metric("Tetiklenen CRS kurali",
                    f"FROM {WAF} | STATS kural = COUNT_DISTINCT(rule.id)", "kural",
                    "farkli kural sayisi"), g(36, 0, 12, 8)),

            (xy("Saldiri turu zaman serisi",
                f"FROM {WAF} | STATS istek = COUNT(*) "
                f"BY pencere = BUCKET(@timestamp, 50, ?_tstart, ?_tend), waf.attack_type",
                "pencere", "istek", "waf.attack_type"), g(0, 8, 48, 14)),

            (table("Saldiri turu dagilimi",
                   f"FROM {WAF} | STATS istek = COUNT(*), "
                   f"ort_puan = ROUND(AVG(waf.anomaly_score), 1), "
                   f"kaynak = COUNT_DISTINCT(source.ip) "
                   f"BY waf.attack_type | SORT istek DESC | LIMIT 15",
                   [("waf.attack_type", "string"), ("istek", "number"),
                    ("ort_puan", "number"), ("kaynak", "number")]), g(0, 22, 24, 15)),

            # TUNING PANELI. En cok tetiklenen kural, istisna gozden gecirmesi
            # icin ilk adaydir: gercekten saldiri mi yakaliyor, yoksa mesru
            # trafige mi takiliyor? Karar veriye degil, o URL'i bilen kisiye ait.
            (table("TUNING: en cok tetiklenen CRS kurallari",
                   f"FROM {WAF} | WHERE rule.id IS NOT NULL "
                   f"| STATS tetiklenme = COUNT(*), kaynak = COUNT_DISTINCT(source.ip), "
                   f"ornek_url = VALUES(url.path) "
                   f"BY rule.id, rule.name | SORT tetiklenme DESC | LIMIT 15",
                   [("rule.id", "string"), ("rule.name", "string"),
                    ("tetiklenme", "number"), ("kaynak", "number"),
                    ("ornek_url", "string")]), g(24, 22, 24, 15)),

            (table("Kaynak bazinda ozet",
                   f"FROM {WAF} | STATS istek = COUNT(*), "
                   f"tur = COUNT_DISTINCT(waf.attack_type), "
                   f"tepe_puan = MAX(waf.anomaly_score), son = MAX(@timestamp) "
                   f"BY source.ip | SORT istek DESC | LIMIT 15",
                   [("source.ip", "string"), ("istek", "number"), ("tur", "number"),
                    ("tepe_puan", "number"), ("son", "date")]), g(0, 37, 24, 14)),

            (table("En cok hedeflenen yollar",
                   f"FROM {WAF} | WHERE url.path IS NOT NULL "
                   f"| STATS istek = COUNT(*), kaynak = COUNT_DISTINCT(source.ip) "
                   f"BY url.path | SORT istek DESC | LIMIT 15",
                   [("url.path", "string"), ("istek", "number"), ("kaynak", "number")]),
             g(24, 37, 24, 14)),
        ])


DASHBOARDS = {
    "soc-overview": soc_overview,
    "network": network,
    "authentication": authentication,
    "ingest-health": ingest_health,
    "eps": eps,
    "flow": flow,
    "waf": waf,
}


def upload(slug: str, bundle: dict, pw: str) -> str:
    """Once panelleri, sonra dashboard'u yukler -- referanslar cozulebilsin diye."""
    auth = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()

    def post(path: str, body: dict) -> str | None:
        req = urllib.request.Request(f"{KIBANA}{path}", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json",
                                              "kbn-xsrf": "true", "Authorization": auth},
                                     method="POST")
        try:
            urllib.request.urlopen(req)
            return None
        except urllib.error.HTTPError as e:
            return e.read().decode()[:160]

    for obj in bundle["lens"]:
        err = post(f"/api/saved_objects/lens/{obj['id']}?overwrite=true",
                   {"attributes": obj["attributes"], "references": obj["references"]})
        if err:
            return f"HATA (panel {obj['id']}) {err}"
    err = post(f"/api/saved_objects/dashboard/siem-lab-{slug}?overwrite=true",
               bundle["dashboard"])
    return f"HATA {err}" if err else "OK"


def export_ndjson(slug: str, title: str, pw: str) -> str:
    """
    Kibana'nin kendi export API'si ile tasinabilir NDJSON uretir.

    NEDEN BU API
    Dashboard tek basina ise yaramaz: panelleri (lens) ve onlarin data view'lari
    da gerekir. includeReferencesDeep=true bagimlilik agacini takip edip hepsini
    tek pakete koyar. Elle birlestirilen JSON'da bir referans kacarsa hedef
    kurulumda panel bos gelir.

    Cikti dogrudan Kibana'ya import edilebilir:
      Stack Management -> Saved Objects -> Import
    """
    auth = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()
    req = urllib.request.Request(
        f"{KIBANA}/api/saved_objects/_export",
        data=json.dumps({"objects": [{"type": "dashboard", "id": f"siem-lab-{slug}"}],
                         "includeReferencesDeep": True,
                         "excludeExportDetails": False}).encode(),
        headers={"Content-Type": "application/json", "kbn-xsrf": "true",
                 "Authorization": auth}, method="POST")
    try:
        raw = urllib.request.urlopen(req).read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return f"HATA {e.read().decode()[:160]}"

    EXPORT.mkdir(parents=True, exist_ok=True)
    path = EXPORT / f"{slug}.ndjson"
    path.write_text(raw, encoding="utf-8")

    kinds: dict[str, int] = {}
    for line in raw.strip().splitlines():
        obj = json.loads(line)
        if "type" in obj:
            kinds[obj["type"]] = kinds.get(obj["type"], 0) + 1
    return "  ".join(f"{v} {k}" for k, v in sorted(kinds.items()))


def export_all(pw: str) -> str:
    """Dort dashboard'i tek pakette disa aktarir -- toplu tasima icin."""
    auth = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()
    req = urllib.request.Request(
        f"{KIBANA}/api/saved_objects/_export",
        data=json.dumps({"objects": [{"type": "dashboard", "id": f"siem-lab-{s}"}
                                     for s in DASHBOARDS],
                         "includeReferencesDeep": True,
                         "excludeExportDetails": False}).encode(),
        headers={"Content-Type": "application/json", "kbn-xsrf": "true",
                 "Authorization": auth}, method="POST")
    try:
        raw = urllib.request.urlopen(req).read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return f"HATA {e.read().decode()[:160]}"
    EXPORT.mkdir(parents=True, exist_ok=True)
    (EXPORT / "all-dashboards.ndjson").write_text(raw, encoding="utf-8")
    return f"{len(raw.strip().splitlines())} satir"


def validate(bundle: dict, pw: str) -> str:
    """
    Her panelin ES|QL'ini Elasticsearch'e sorup gercekten calistigini dogrular.

    NEDEN
    Bozuk bir panel Kibana'da hata vermez -- bos gorunur. Bos panel ile "o
    aralikta veri yok" ayirt edilemedigi icin sorun aylarca fark edilmeyebilir.
    Ayrica sorgu calissa bile panelin bekledigi sutun adi donmuyorsa
    (ROUND(...) sonucu adlandirilmadiysa mesela) panel yine bos kalir; o yuzden
    sadece HTTP 200 degil, SUTUN ADLARI da karsilastiriliyor.
    """
    auth = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()
    # Panellerin ?_tstart/?_tend parametreleri normalde Kibana'dan gelir; burada
    # genis bir aralik veriyoruz ki sorgu sozdizimi denenebilsin.
    # Deger MUTLAK zaman damgasi olmali: "now-30d" gibi ifadeler parametre
    # olarak duz metin sayilir, BUCKET/DATE_DIFF onu tarih olarak kabul etmez.
    now = datetime.now(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    params = [{"_tstart": (now - timedelta(days=30)).strftime(fmt)},
              {"_tend": now.strftime(fmt)}]
    problems = []

    for obj in bundle["lens"]:
        attrs = obj["attributes"]
        esql = attrs["state"]["query"]["esql"]
        req = urllib.request.Request(
            "http://localhost:9200/_query",
            data=json.dumps({"query": esql, "params": params}).encode(),
            headers={"Content-Type": "application/json", "Authorization": auth})
        try:
            res = json.load(urllib.request.urlopen(req))
        except urllib.error.HTTPError as e:
            # Kok sebebi yaz -- "hata var" demek panelin neden bos oldugunu
            # bulmaya yetmiyor, sorgunun hangi kelimede patladigi lazim.
            try:
                why = json.loads(e.read().decode())["error"]["root_cause"][0]["reason"]
            except Exception:
                why = f"HTTP {e.code}"
            problems.append(f"{attrs['title'][:28]}: {why[:90]}")
            continue
        returned = {c["name"] for c in res["columns"]}
        wanted = {c["fieldName"] for c in
                  attrs["state"]["datasourceStates"]["textBased"]["layers"]["l1"]["columns"]}
        if wanted - returned:
            problems.append(f"{attrs['title'][:30]}: eksik sutun {sorted(wanted - returned)}")

    return "  ".join(problems) if problems else f"{len(bundle['lens'])} panel dogrulandi"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--load", action="store_true", help="uretip Kibana'ya yukle")
    ap.add_argument("--export", action="store_true",
                    help="Kibana'dan NDJSON disa aktar (dashboards/exported/)")
    ap.add_argument("--validate", action="store_true",
                    help="her panelin ES|QL'ini Elasticsearch'te calistir")
    args = ap.parse_args()

    OUT.mkdir(exist_ok=True)
    pw = password() if (args.load or args.export or args.validate) else ""

    for name, build in DASHBOARDS.items():
        bundle = build()
        path = OUT / f"{name}.json"
        path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        line = f"  {name:16s} {len(bundle['lens']):2d} panel  -> {path.name}"
        if args.validate:
            line += f"   {validate(bundle, pw)}"
        if args.load:
            line += f"   {upload(name, bundle, pw)}"
        print(line)

    if args.export:
        print("\n  NDJSON disa aktarim -> dashboards/exported/")
        for name in DASHBOARDS:
            print(f"    {name + '.ndjson':28s} {export_ndjson(name, name, pw)}")
        print(f"    {'all-dashboards.ndjson':28s} {export_all(pw)}")

    if args.load:
        print("\n  Kibana -> Analytics -> Dashboard   (baslik: SOC / Ag / Kimlik / Log)")


if __name__ == "__main__":
    main()
