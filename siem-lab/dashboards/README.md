# Dashboard'lar

Alti dashboard, 57 panel. Hepsi ES|QL sorgularindan uretiliyor.

```bash
python scripts/build-dashboards.py             # JSON uret
python scripts/build-dashboards.py --validate  # her panelin sorgusunu ES'te calistir
python scripts/build-dashboards.py --load      # uret + Kibana'ya yukle
```

| Dosya | Dashboard | Panel | Ne icin |
|---|---|---|---|
| `soc-overview.json` | SOC - Genel Bakis | 7 | Vardiya baslangici: acik alarmlar, hangi kural, hangi varlik |
| `network.json` | Ag Trafigi | 9 | Kim nereye baglaniyor, ne engelleniyor, kim veri gonderiyor |
| `authentication.json` | Kimlik Dogrulama | 9 | Basarisiz girisler, brute force, password spraying |
| `ingest-health.json` | Log Sagligi | 8 | Hangi kaynak var, hangi tipte, kapsam sorusu |
| `eps.json` | SIEM Performans - EPS | 11 | Saniyede kac olay, tepe yuk, kapasite, kor nokta |
| `flow.json` | Ag Akisi - Flow | 13 | Ne kadar veri, hangi yonde, hangi protokolde |

`ingest-health` ile `eps` ayni seye bakmiyor: birincisi **kaynak var mi**,
ikincisi **ne hizda geliyor** sorusunu cevaplar. `network` ile `flow` de
oyle: birincisi guvenlik (kim tariyor, ne engellendi), ikincisi hacim.

Panel sorgularini degistirmek icin `scripts/build-dashboards.py` icindeki
ES|QL metnini duzenle ve `--load` ile tekrar calistir. JSON dosyalarini elle
duzenleme; uretici onlari her calismada yeniden yazar.

---

## Panel hangi indeksi okuyor

Loglar kaynak basina ayri indekslerde. Her panel sadece ihtiyaci olani okur;
uretici bunlari sabit olarak tutar:

| Sabit | Indeks | Kullanan paneller |
|---|---|---|
| `LOGS` | `logs-security-*` (hepsi) | EPS, log sagligi |
| `NET` | `logs-fortigate-*,logs-dns-*` | ag olaylari |
| `TRAF` | `logs-fortigate-*,logs-squid-*` | byte / throughput |
| `PORT` | `logs-fortigate-*,logs-syslog-*` | engellenen portlar |
| `AUTH` | `logs-winevent-*,logs-syslog-*,logs-other-*` | kimlik dogrulama |
| `SQUID` | `logs-squid-*` | alan adlari (url.domain sadece burada) |

Hangi panelin hangi kaynaga baglanacagi **tahminle degil olcerek** belirlendi:
her panel sorgusu tek tek her kaynaga calistirilip sonuc doneni kapsama alindi.
Daraltmadan sonra 50 log panelinin tamami eskisiyle birebir ayni sonucu veriyor.

Daraltmanin sessiz tuzagi: `url.domain` sadece Squid'de var. O paneli
`logs-fortigate-*` icinde birakirsan **hata vermez, bos doner**: ve bos panel
ile "bu aralikta veri yok" ayirt edilemez.

---

## EPS nasil olculuyor

EPS (events per second) bir SIEM'in temel kapasite olcusu: lisans
boyutlandirmasi, donanim secimi ve "kaynak sustu mu" kontrolu buna bakar.

**Iki farkli EPS var, ikisi de dogru:**

| | Nasil | Ne icin |
|---|---|---|
| **Ortalama EPS** | toplam olay / secili araligin saniyesi | Kapasite ve lisans. Gece bosluklarini da sayar. |
| **Aktif dakika EPS** | log GELEN dakikalarin ortalamasi | Sistem calisirken gercek hiz. Bosluklari saymaz. |

Bu labda ikisi arasinda ~7 kat fark var (0.019 ve 0.138). Fark ne kadar
buyukse trafik o kadar patlamali demektir, **donanim tepe degere gore
secilir, ortalamaya gore degil.** Tepe EPS 14, ortalamanin 700 katindan fazla.

**Olcum yontemi:** once 1 dakikalik sabit kovalara sayiliyor, sonra o kovalar
uzerinden ortalama/tepe/p95 aliniyor:

```
FROM logs-security-*
| STATS c = COUNT(*) BY dk = BUCKET(@timestamp, 1 minute)
| STATS tepe = ROUND(MAX(c)/60.0, 2)
```

Dogrudan dashboard kovasina bolmek yaniltir: kova genisligi secili zaman
araligina gore degistigi icin ayni veri farkli EPS gosterir. Sabit 1 dakika
kullanildiginda panel 15 dakikalik da 30 gunluk da araliktan ayni sonucu verir.

---

## Flow verisi nereden geliyor

Elimizde NetFlow/IPFIX yok. Guvenlik duvari ve proxy loglari akis kaydi
gorevi goruyor, bir akisi tanimlayan alanlar burada da tam:

```
source.ip  destination.ip  destination.port  network.protocol
source.bytes (giden)  destination.bytes (gelen)
```

**Dolmayan alanlar:** `network.bytes`, `network.packets`, `network.transport`
bu veride hep bos. O yuzden hacim hesaplari `source.bytes + destination.bytes`
uzerinden yapiliyor, paket sayisi hic kullanilmiyor. Gercek NetFlow gelirse
bu paneller aynen calisir, ustune paket metrikleri eklenebilir.

**Asimetri orani** (`giden / gelen`) flow dashboard'undaki en kullanisli
kolon. Ic aglarda normal deger 1'in ALTINDADIR, indirilen veri yuklenenden
fazladir. Oranin buyumesi yukleme agirlikli davranis demektir: yedekleme,
bulut senkronu veya veri sizintisi.

---

## Kibana saved object semasi: ogrenilenler

Bu dashboard'lari API'den kurarken cikan tuzaklar. Hepsi denenerek bulundu.

### 1. ES|QL paneli index-pattern REFERANSI ister

Sorgu `FROM logs-security-*` yazsa bile Lens, katman basina bir
`index-pattern` referansi bekler:

```json
"references": [
  { "type": "index-pattern", "id": "<data view id>",
    "name": "textBasedLanguages-datasource-layer-l1" }
]
```

Referans yoksa panel **Lens editorunde sorunsuz acilir**, dashboard'da ise
soyle patlar:

```
Cannot read properties of undefined (reading 'map')
```

Hata mesaji sebebi soylemedigi icin en cok vakit yiyen madde buydu.

### 2. Panelleri by-reference kur, by-value degil

Panel iki sekilde gomulebilir:

| | by-value | by-reference |
|---|---|---|
| Panel nerede | dashboard'un icinde | ayri Lens nesnesi |
| Tek panel | calisir | calisir |
| Coklu panel | **render etmiyor** | calisir |
| Visualize Library | gorunmez | gorunur, tekrar kullanilabilir |

Uretici by-reference kuruyor: once `siem-lab-<slug>-p<N>` Lens nesnelerini,
sonra onlara referans veren dashboard'u yaziyor. Sira onemli, dashboard once
yazilirsa referanslar cozulemez.

### 3. Alarm panelleri ayri data view kullanir

`.alerts-security.alerts-default*` gizli (hidden) bir indeks. Kendi data
view'i gerekiyor:

```bash
POST /api/data_views/data_view
{ "data_view": { "id": "siem-lab-alerts",
                 "title": ".alerts-security.alerts-default*",
                 "timeFieldName": "@timestamp",
                 "allowHidden": true } }
```

`allowHidden: true` olmadan data view olusmaz.

### 4. Zaman araligi: `?_tstart` / `?_tend`

Zaman serisi panelinde kova boyutunu sabitleme; dashboard'un zaman
seciciyle uyumlu olmasi icin parametreleri kullan:

```
| STATS c = COUNT(*) BY pencere = BUCKET(@timestamp, 50, ?_tstart, ?_tend)
```

Kibana bunlari secili araliga gore doldurur; 15 dakikada da 30 gunde de
panel duzgun bolunur.

### 5. Panel bos gorunur, hata vermez

Bozuk bir ES|QL panelinin Kibana'da hic gorsel isareti yok: bos gorunur.
"Bu aralikta veri yok" ile "sorgu calismiyor" ayirt edilemez. Ayrica sorgu
calissa bile panelin bekledigi **sutun adi** donmuyorsa panel yine bos kalir.

`--validate` her paneli Elasticsearch'te calistirip hem sorguyu hem sutun
adlarini karsilastirir:

```bash
python scripts/build-dashboards.py --validate
```

Bir tuzak: `?_tstart` / `?_tend` parametreleri MUTLAK zaman damgasi ister.
`"now-30d"` gonderilirse duz metin sayilir ve `BUCKET` / `DATE_DIFF` hata
verir, dogrulayicinin kendisi ilk calismada buna takildi.

### 6. Tarayici onbellegi bozuk kalabilir

Bir dashboard ID'si bir kez hatali bir surumle yuklendiyse, sunucuda nesneyi
silip yeniden olustursan bile **tarayici eski halini gostermeye devam eder**.
Ayni icerik yeni bir ID ile aninda calisir.

Belirti: dashboard hala "Cannot read properties of undefined" veriyor ama
ayni paneller baska bir ID altinda sorunsuz aciliyor.

Cozum, tarayici konsolunda:

```js
Object.keys(localStorage)
  .filter(k => /dashboard|lens/i.test(k))
  .forEach(k => localStorage.removeItem(k));
location.reload();
```

### 7. Dashboard'lar arasi gecis eski paneli gosterebilir

URL'de sadece hash degistigi icin (`#/view/siem-lab-eps` -> `#/view/siem-lab-flow`)
Kibana SPA basligi gunceller ama Lens panelleri eski dashboard'un verisini
gostermeye devam edebilir. Yeni baslik + eski sayilar goruyorsan panel bozuk
degil; sayfayi tam yenile.

Ayrica Lens tablolarinin **kendi ic kaydirmasi** var. Fare tablonun uzerindeyken
sayfayi kaydirirsan tablonun icini kaydirmis olursun ve ilk satirlar kayar,
sorgu yanlis siraliyormus gibi gorunur.
