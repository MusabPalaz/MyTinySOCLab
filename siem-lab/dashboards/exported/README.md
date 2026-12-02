# Tasinabilir dashboard paketleri (NDJSON)

Baska bir Elastic kurulumuna dogrudan import edilebilen paketler.
Kibana'nin kendi export API'siyle uretildi; bagimliliklar (Lens panelleri ve
data view'lar) pakete dahil.

| Dosya | Icerik |
|---|---|
| `soc-overview.ndjson` | 1 dashboard + 7 lens + 1 data view |
| `network.ndjson` | 1 dashboard + 9 lens + 1 data view |
| `authentication.ndjson` | 1 dashboard + 9 lens + 1 data view |
| `ingest-health.ndjson` | 1 dashboard + 8 lens + 1 data view |
| `eps.ndjson` | 1 dashboard + 11 lens + 1 data view |
| `flow.ndjson` | 1 dashboard + 13 lens + 1 data view |
| `all-dashboards.ndjson` | **hepsi birden**: 6 dashboard + 57 lens + 2 data view |

Yeniden uretmek icin:

```bash
python scripts/build-dashboards.py --export
```

---

## Import

### GUI

**Stack Management -> Saved Objects -> Import** -> dosyayi sec -> Import

### API

```bash
curl -u elastic:PAROLA -X POST \
  "http://HEDEF:5601/api/saved_objects/_import?overwrite=true" \
  -H "kbn-xsrf: true" \
  -F file=@all-dashboards.ndjson
```

Belirli bir space'e:

```bash
curl -u elastic:PAROLA -X POST \
  "http://HEDEF:5601/s/SPACE_ADI/api/saved_objects/_import?overwrite=true" \
  -H "kbn-xsrf: true" \
  -F file=@all-dashboards.ndjson
```

---

## Hedef kurulumda olmasi gerekenler

Paket dashboard'u ve panelleri getirir; **veriyi getirmez**. Panellerin dolu
gelmesi icin hedefte su ikisi lazim:

**1. Indeks adlari**

Paneller ES|QL sorgusu icinde indeksi acikca yazar. Loglar kaynak basina ayri
indekslerde durdugu icin panel basina degisir:

```
FROM logs-fortigate-*                        tek kaynak
FROM logs-fortigate-*,logs-dns-*             birkac kaynak
FROM logs-security-*                         hepsi (alias)
FROM .alerts-security.alerts-default*        alarmlar
```

Hedef kurulumda indeks adlari farkliysa `scripts/build-dashboards.py` icindeki
kaynak sabitlerini (`LOGS`, `FGT`, `SQUID`, `WIN`, `DNS`, `SYSLOG`, `OTHER`)
degistirip yeniden uretmek yeterli, sorgular bu sabitlerden kuruluyor.

**`logs-security-*` bir alias'i cozer.** Kaynak indeksleri
`logs-security-all` alias'i altinda toplaniyor. Hedef kurulumda o alias yoksa
"hepsi" panelleri bos doner; ya alias'i kur ya da `LOGS` sabitini hedefin
kendi desenine cevir.

**2. ECS alan adlari**

Sorgular su alanlari kullanir. Hedef veri ECS'e normalize degilse paneller
bos doner:

```
event.category  event.outcome  event.dataset  event.code  event.action
source.ip  destination.ip  destination.port  source.bytes  destination.bytes
user.name  host.name  observer.product
url.domain  dns.question.name  http.response.status_code  rule.name
network.protocol  network.application                    (flow panelleri)
kibana.alert.rule.name  kibana.alert.severity            (alarm panelleri)
```

**EPS panelleri** sadece `@timestamp` ve `event.dataset` ister, hedef veri
ne kadar normalize olursa olsun calisirlar. Tasinmasi en kolay dashboard budur.

**Flow panelleri** `source.bytes` / `destination.bytes` olmadan bos doner.
Hedefte gercek NetFlow varsa `network.bytes` daha dogru olur; o durumda
`scripts/build-dashboards.py` icindeki `flow()` fonksiyonunda byte alanlarini
degistirmek yeterli.

Bu, tasinabilirligin gercek sarti: **dashboard degil, ALAN ADLARI tasinir.**
Aynise dashboard calisir, degilse sorgular yeniden yazilir.

---

## Import sonrasi notlar

**ID'ler degisebilir.** Baska bir space'e veya kuruluma import edildiginde
Kibana catismayi onlemek icin yeni ID uretebilir. Dashboard'lari adiyla bul:
*SOC - Genel Bakis*, *Ag Trafigi*, *Kimlik Dogrulama*, *Log Sagligi*,
*SIEM Performans - EPS*, *Ag Akisi - Flow*.

**Zaman araligi kaydedilmiyor** (`timeRestore: false`). Dashboard acildiginda
Kibana'nin varsayilan araligini kullanir; ust saggan istedigini sec.

**Alarm data view'i gizli indeks okur.** `.alerts-security.alerts-default*`
pakete dahil ve `allowHidden: true` ile geliyor, elle olusturmaya gerek yok.
