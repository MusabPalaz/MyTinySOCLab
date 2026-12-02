# ES|QL Cheat Sheet — SOC L1 → L3

Splunk SPL'den Elastic ES|QL'e geçiş rehberi ve hazır sorgu kütüphanesi.

**Ortam:** Elasticsearch + Kibana 8.17 · kaynak başına indeks · ECS 8.11
**Kaynaklar:** FortiGate, DNSense, Squid, Windows Event, Syslog (Linux)

> Buradaki **50 sorgunun tamamı** bu labın canlı verisine karşı çalıştırılıp
> doğrulandı. Kopyala-yapıştır çalışırlar.
>
> Her sorgu **kendi kaynağının indeksine** bağlı: Windows sorgusu
> `logs-winevent-*`, proxy sorgusu `logs-squid-*` okur. Hangi sorgunun hangi
> indekse gideceği tahminle değil, her sorgu her kaynağa tek tek çalıştırılıp
> **ölçülerek** belirlendi. Bkz. [8. İndeks seçimi](#8-i̇ndeks-seçimi).

---

## İçindekiler

1. [Nasıl kullanılır](#1-nasıl-kullanılır)
2. [SPL → ES|QL sözlüğü](#2-spl--esql-sözlüğü)
3. [L1 — Triyaj](#3-l1--triyaj)
4. [L2 — Araştırma](#4-l2--araştırma)
5. [L3 — Threat Hunting](#5-l3--threat-hunting)
6. [Alan referansı](#6-alan-referansı)
7. [Sık yapılan hatalar](#7-sık-yapılan-hatalar)
8. [İndeks seçimi (`index=` karşılığı)](#8-i̇ndeks-seçimi)

---

## 1. Nasıl kullanılır

### Nereye yazılır

**Kibana → Discover → veri görünümü seçicisi → `ES|QL`**

Splunk'ta arama ve analiz tek dildir. Elastic'te ikiye ayrılır:

| | KQL | ES\|QL |
|---|---|---|
| Ne yapar | **Filtreler** | Filtreler **+ dönüştürür** |
| Sözdizimi | `event.outcome: "failure"` | `\| WHERE event.outcome == "failure"` |
| Toplama | yok | `STATS`, `EVAL`, `SORT`, `LIMIT` |
| Nerede | Discover, kural sorgusu, dashboard filtresi | Discover ES\|QL modu, ES\|QL kuralı |
| Ne zaman | "bu olayları göster" | "kim kaç kere, ne kadar" |

**Pratik kural:** alarm triyajında KQL, "en çok kim / hangi eğilim" sorularında ES|QL.

### Sorgu iskeleti

```
FROM <indeks>
| WHERE  <filtre>
| EVAL   <hesaplanan alan>
| STATS  <toplama> BY <gruplama>
| WHERE  <toplama sonrası filtre>
| SORT   <alan> DESC
| LIMIT  <n>
```

Sıra önemli: `STATS`'tan sonra sadece `STATS` çıktısındaki alanlar kalır.
`STATS`'tan önceki alanı sonra kullanmak istersen `BY`'a eklemen veya `VALUES()`
ile taşıman gerekir.

`<indeks>` yerine kaynağın indeksi gelir — `logs-winevent-*`, `logs-squid-*`,
birden fazlaysa virgülle, hepsi için `logs-security-*`. Ayrıntı: 8. bölüm.

### Zaman aralığı

ES|QL'de `earliest`/`latest` **yoktur**. Zaman aralığını Discover'ın üstündeki
zaman seçicisi belirler. Sorguya gömmek istersen:

```
FROM logs-security-*
| WHERE @timestamp > NOW() - 24 hours
```

### Serbest metin arama

Splunk'taki gibi alan adı yazmadan değer aratmak istersen **KQL** kullan:

```
10.0.20.100
arpspoof
```

Çalışır çünkü `message` alanı ham satırın tamamını tutar ve tam metin indekslidir.
ES|QL'de karşılığı:

```
FROM logs-security-*
| WHERE message LIKE "*arpspoof*"
```

---

## 2. SPL → ES|QL sözlüğü

### Komutlar

| Splunk SPL | ES\|QL |
|---|---|
| `index=security` | `FROM logs-security-*` (hepsi) |
| `index=fortigate` | `FROM logs-fortigate-*` |
| `index=fortigate OR index=dns` | `FROM logs-fortigate-*,logs-dns-*` |
| `\| search status=deny` | `\| WHERE siem.device_action == "deny"` |
| `\| stats count by src_ip` | `\| STATS c = COUNT(*) BY source.ip` |
| `\| stats dc(dest_ip)` | `\| STATS COUNT_DISTINCT(destination.ip)` |
| `\| stats values(user)` | `\| STATS VALUES(user.name)` |
| `\| stats sum(bytes)` | `\| STATS SUM(source.bytes)` |
| `\| stats min(_time) as _time` | `\| STATS ilk = MIN(@timestamp)` |
| `\| table _time src dest` | `\| KEEP @timestamp, source.ip, destination.ip` |
| `\| fields - foo` | `\| DROP foo` |
| `\| rename a AS b` | `\| RENAME a AS b` |
| `\| eval x = a + b` | `\| EVAL x = a + b` |
| `\| where count > 5` | `\| WHERE c > 5` |
| `\| sort -count` | `\| SORT c DESC` |
| `\| head 20` | `\| LIMIT 20` |
| `\| top user` | `\| STATS c=COUNT(*) BY user.name \| SORT c DESC \| LIMIT 10` |
| `\| rare user` | `\| STATS c=COUNT(*) BY user.name \| SORT c ASC \| LIMIT 10` |
| `\| dedup host` | `\| STATS ... BY host.name` |
| `\| bin _time span=5m` | `\| STATS ... BY BUCKET(@timestamp, 5 minute)` |
| `\| mvexpand field` | `\| MV_EXPAND field` |
| `\| rex / extract` | `\| GROK` veya `\| DISSECT` |
| `\| lookup TABLE key` | `\| ENRICH policy_adi` |
| `\| tstats count by index` | `\| STATS COUNT(*) BY event.dataset` |

### Fonksiyonlar

| Splunk | ES\|QL |
|---|---|
| `if(x, a, b)` | `CASE(x, a, b)` |
| `case(c1,v1, c2,v2, 1==1,v3)` | `CASE(c1,v1, c2,v2, v3)` |
| `match(field, "regex")` | `field RLIKE "regex"` |
| `like(field, "%x%")` | `field LIKE "*x*"` |
| `len(field)` | `LENGTH(field)` |
| `lower(field)` | `TO_LOWER(field)` |
| `round(x, 2)` | `ROUND(x, 2)` |
| `split(f, ".")` | `SPLIT(f, ".")` |
| `mvindex(x, 0)` | `MV_FIRST(x)` |
| `mvindex(x, -1)` | `MV_LAST(x)` |
| `cidrmatch("10.0.0.0/8", ip)` | `CIDR_MATCH(ip, "10.0.0.0/8")` |
| `strftime(_time, "%Y-%m-%d")` | `DATE_FORMAT("yyyy-MM-dd", @timestamp)` |
| `date_hour` | `DATE_EXTRACT("HOUR_OF_DAY", @timestamp)` |
| `count(eval(match(action,"fail")))` | `COUNT(*) WHERE action == "fail"` |
| `iplocation src` | *(yok — ingest pipeline'da geoip gerekir)* |
| `eventstats` / `streamstats` | *(doğrudan karşılığı yok — iki aşamalı `STATS`)* |

### Yoklar ve karşılıkları

| Splunk özelliği | Elastic'te ne yapılır |
|---|---|
| `iplocation` | Ingest pipeline'a `geoip` processor eklenir, `source.geo.*` alanları oluşur |
| `eventstats` (satır bazında toplam) | İki `STATS` art arda — ikincisi birincinin çıktısını toplar |
| `streamstats` (kayan pencere) | `BUCKET()` ile sabit pencere; gerçek kayan pencere yok |
| `transaction` | Yok — `STATS ... BY correlation_id` ile yaklaşılır |
| `lookup` CSV | `ENRICH` (önce enrich policy tanımlanmalı) |
| `summariesonly` / datamodel | Elastic'te veri zaten ECS'e normalize; datamodel katmanı yok |

---

## 3. L1 — Triyaj

> Alarm geldiğinde ilk yarım saatte lazım olanlar. Hepsi tek satır sonuç verir,
> yorum gerektirmez.

### 1.1 Hangi kaynaklardan log geliyor

```
FROM logs-security-*
| STATS olay = COUNT(*) BY event.dataset, observer.product
| SORT olay DESC
```
> Vardiya başında ilk bakılacak yer. Bir kaynak listeden düştüyse **kör nokta** var.

### 1.2 Son olaylar

```
FROM logs-security-*
| KEEP @timestamp, event.dataset, event.action, source.ip, user.name
| SORT @timestamp DESC
| LIMIT 20
```

### 1.3 En sık olaylar (`| top`)

```
FROM logs-security-*
| STATS olay = COUNT(*) BY event.action
| SORT olay DESC
| LIMIT 15
```

### 1.4 En nadir olaylar (`| rare`)

```
FROM logs-security-*
| STATS olay = COUNT(*) BY event.action
| SORT olay ASC
| LIMIT 10
```
> Nadir olan ilginçtir. Saldırgan gürültüye karışmaya çalışır, tam olarak
> bu listede görünür.

### 1.5 Başarısız kimlik doğrulamalar

```
FROM logs-winevent-*,logs-syslog-*,logs-other-*
| WHERE event.category == "authentication" AND event.outcome == "failure"
| STATS deneme = COUNT(*) BY user.name, source.ip
| SORT deneme DESC
| LIMIT 20
```

### 1.6 Windows başarısız logon (EventID 4625)

```
FROM logs-winevent-*
| WHERE event.code == "4625"
| STATS c = COUNT(*) BY host.name, user.name
| SORT c DESC
```

### 1.7 EventID dağılımı

```
FROM logs-winevent-*
| WHERE event.dataset == "security.winevent"
| STATS c = COUNT(*) BY event.code
| SORT c DESC
```

### 1.8 Engellenen ağ trafiği

```
FROM logs-fortigate-*,logs-dns-*
| WHERE event.category == "network" AND event.outcome == "failure"
| STATS c = COUNT(*) BY source.ip, destination.ip, destination.port
| SORT c DESC
| LIMIT 20
```

### 1.9 Başarılı logon — ilk/son görülme (`| dedup`)

```
FROM logs-winevent-*
| WHERE event.code == "4624"
| STATS ilk = MIN(@timestamp), son = MAX(@timestamp), c = COUNT(*)
        BY host.name, user.name
| SORT son DESC
```
> SPL'deki `dedup` yerine `STATS ... BY` kullanılır ve üstüne zaman aralığı
> bedava gelir.

### 1.10 Tek bir IP'nin tüm hareketi

```
FROM logs-security-*
| WHERE source.ip == "10.0.20.100"
| KEEP @timestamp, event.action, destination.ip, destination.port, event.outcome
| SORT @timestamp DESC
| LIMIT 20
```

### 1.11 Proxy durum kodları

```
FROM logs-squid-*
| WHERE event.dataset == "security.squid"
| STATS c = COUNT(*) BY http.response.status_code
| SORT c DESC
```

### 1.12 HTTP hataları — kim alıyor

```
FROM logs-squid-*
| WHERE http.response.status_code >= 400
| STATS c = COUNT(*) BY source.ip, http.response.status_code
| SORT c DESC
| LIMIT 20
```

### 1.13 En çok sorulan alan adları

```
FROM logs-dns-*
| WHERE dns.question.name IS NOT NULL
| STATS c = COUNT(*) BY dns.question.name
| SORT c DESC
| LIMIT 20
```

### 1.14 Çalıştırılan süreçler

```
FROM logs-winevent-*
| WHERE event.code == "1"
| STATS c = COUNT(*) BY process.executable
| SORT c DESC
| LIMIT 20
```

### 1.15 Yurt dışından giriş denemeleri

```
FROM logs-winevent-*,logs-syslog-*,logs-other-*
| WHERE event.category == "authentication" AND source.geo.country_iso_code IS NOT NULL
| STATS deneme = COUNT(*),
        basarisiz = COUNT(*) WHERE event.outcome == "failure",
        basarili  = COUNT(*) WHERE event.outcome == "success",
        hesap = COUNT_DISTINCT(user.name)
        BY source.geo.country_name, source.as.organization.name
| SORT deneme DESC
```
> `basarili` sütunu sıfırdan büyükse **durup bak**. Yurt dışından başarısız
> denemeler gürültü olabilir; başarılı olan gürültü değildir.

### 1.16 Açık alarmların özeti

```
FROM .alerts-security.alerts-default*
| STATS alarm = COUNT(*) BY kibana.alert.rule.name, kibana.alert.severity
| SORT alarm DESC
```

---

## 4. L2 — Araştırma

> Alarmı doğrulamak, kapsamı çıkarmak, korelasyon kurmak. Eşik ve gruplama
> mantığı burada başlar.

### 2.1 Başarısız → başarılı zinciri

```
FROM logs-winevent-*,logs-syslog-*,logs-other-*
| WHERE event.category == "authentication"
| STATS fail = COUNT(*) WHERE event.outcome == "failure",
        succ = COUNT(*) WHERE event.outcome == "success",
        ilk  = MIN(@timestamp),
        son  = MAX(@timestamp)
        BY user.name, source.ip
| WHERE fail >= 3 AND succ >= 1
| SORT fail DESC
```
> **Brute force triyajının tek en önemli sorgusu.** Başarısız denemeler
> gürültüdür; onların ardından gelen başarılı giriş olaydır.
> SPL karşılığı: `count(eval(match(action,"failure")))` → `COUNT(*) WHERE ...`

### 2.2 Port çeşitliliği (dikey tarama)

```
FROM logs-fortigate-*
| WHERE event.category == "network"
| STATS port_sayisi = COUNT_DISTINCT(destination.port),
        portlar = VALUES(destination.port)
        BY source.ip, destination.ip
| WHERE port_sayisi > 5
| SORT port_sayisi DESC
| LIMIT 15
```

### 2.3 Yatay tarama (5 dakikalık pencere)

```
FROM logs-fortigate-*
| WHERE event.category == "network"
| STATS hedef = COUNT_DISTINCT(destination.ip)
        BY pencere = BUCKET(@timestamp, 5 minute), source.ip
| WHERE hedef > 20
| SORT hedef DESC
| LIMIT 15
```
> **Dikey vs yatay:** dikey = tek host, çok port. Yatay = tek port, çok host.
> Elastic'in hazır kuralı dikeyi arar; iç ağda asıl tehlikeli olan yataydır.

### 2.4 Veri çıkışı (MB cinsinden)

```
FROM logs-fortigate-*,logs-squid-*
| STATS giden_mb = ROUND(SUM(source.bytes) / 1048576.0, 2),
        gelen_mb = ROUND(SUM(destination.bytes) / 1048576.0, 2),
        c = COUNT(*)
        BY source.ip, destination.ip
| WHERE giden_mb > 20
| SORT giden_mb DESC
| LIMIT 15
```

### 2.5 Hangi ülkeye ne kadar veri gitti

```
FROM logs-fortigate-*,logs-squid-*
| WHERE network.direction == "outbound"
| STATS mb = ROUND(SUM(source.bytes)/1048576.0, 1),
        akis = COUNT(*), hedef = COUNT_DISTINCT(destination.ip)
        BY destination.geo.country_name, destination.as.organization.name
| WHERE mb IS NOT NULL
| SORT mb DESC
| LIMIT 15
```
> `mb IS NOT NULL` şart: byte sayacı olmayan kaynaklardan gelen gruplar
> sıralamada başa geçer ve asıl hacmi aşağı iter.

### 2.6 İç / dış yön ayrımı

```
FROM logs-security-*
| WHERE source.ip IS NOT NULL
| EVAL yon = CASE(
      CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"),
      "internal", "external")
| STATS c = COUNT(*), mb = ROUND(SUM(source.bytes) / 1048576.0, 1) BY yon
```

### 2.7 SMB taraması (445/139)

```
FROM logs-fortigate-*
| WHERE destination.port IN (445, 139)
| STATS hedef = COUNT_DISTINCT(destination.ip), ornek = VALUES(destination.ip)
        BY pencere = BUCKET(@timestamp, 10 minute), source.ip
| WHERE hedef >= 5
| SORT hedef DESC
```

### 2.8 DNS alt alan çeşitliliği (tünelleme şüphesi)

```
FROM logs-dns-*
| WHERE dns.question.name IS NOT NULL
| EVAL parcalar = SPLIT(dns.question.name, "."), alt = MV_FIRST(parcalar)
| STATS alt_sayisi = COUNT_DISTINCT(alt), sorgu = COUNT(*) BY source.ip
| WHERE alt_sayisi >= 15
| SORT alt_sayisi DESC
```

### 2.9 Uzun komut satırı

```
FROM logs-winevent-*
| WHERE process.command_line IS NOT NULL
| EVAL uzunluk = LENGTH(process.command_line)
| WHERE uzunluk > 100
| KEEP @timestamp, host.name, user.name, uzunluk, process.command_line
| SORT uzunluk DESC
| LIMIT 15
```

### 2.10 Şüpheli ebeveyn süreç

```
FROM logs-winevent-*
| WHERE process.parent.executable RLIKE ".*(wscript|mshta|rundll32|winword|excel|outlook).*"
| STATS c = COUNT(*), cocuk = VALUES(process.executable)
        BY host.name, process.parent.executable
| SORT c DESC
```
> Office uygulamasının veya script host'un süreç doğurması normal değildir.
> Phishing zincirinin en görünür halkası budur.

### 2.11 Şüpheli dosya uzantısı indirme

```
FROM logs-squid-*
| WHERE url.original LIKE "*.exe" OR url.original LIKE "*.ps1"
     OR url.original LIKE "*.msi" OR url.original LIKE "*.hta"
| STATS c = COUNT(*), url = VALUES(url.original) BY source.ip, destination.ip
| SORT c DESC
| LIMIT 10
```
> **Bu labda sonuç vermez.** Squid eşlemesi sadece `url.domain` dolduruyor,
> `url.original` (tam URL) hiçbir kaynakta yok. Desen doğru; tam URL loglayan
> bir proxy'de çalışır. Alan boşsa sorgu hata vermez, sessizce boş döner —
> yeni bir alanla çalışmadan önce `WHERE <alan> IS NOT NULL | STATS COUNT(*)`
> ile alanın dolu olduğunu doğrula.

### 2.12 En çok ziyaret edilen alan adları

```
FROM logs-squid-*
| WHERE url.domain IS NOT NULL
| STATS c = COUNT(*) BY url.domain
| SORT c DESC
| LIMIT 15
```

### 2.13 Hesap kaç makinede kullanılmış

```
FROM logs-winevent-*
| WHERE event.code == "4624"
| STATS c = COUNT(*), hostlar = COUNT_DISTINCT(host.name) BY user.name
| SORT hostlar DESC
| LIMIT 15
```

### 2.14 IPS imza çeşitliliği

```
FROM logs-fortigate-*
| WHERE event.category == "intrusion_detection"
| STATS c = COUNT(*), imza = COUNT_DISTINCT(rule.name) BY source.ip
| WHERE imza >= 2
| SORT imza DESC
| LIMIT 15
```

### 2.15 Saat bazlı aktivite profili

```
FROM logs-security-*
| EVAL saat = DATE_EXTRACT("HOUR_OF_DAY", @timestamp)
| STATS c = COUNT(*) BY saat, event.dataset
| SORT saat ASC
```

### 2.16 Mesai dışı aktivite

```
FROM logs-security-*
| EVAL saat = DATE_EXTRACT("HOUR_OF_DAY", @timestamp)
| WHERE saat < 6 OR saat > 20
| STATS c = COUNT(*) BY host.name, user.name
| SORT c DESC
| LIMIT 15
```
> Insider threat ve fidye yazılımı operasyonlarının ortak özelliği: SOC'un
> zayıf olduğu saatlerde çalışırlar.

### 2.17 Yeni görülen kaynak IP'ler

```
FROM logs-security-*
| STATS ilk = MIN(@timestamp), son = MAX(@timestamp), c = COUNT(*) BY source.ip
| SORT ilk DESC
| LIMIT 15
```

---

## 5. L3 — Threat Hunting

> Alarm beklemeden arama. Hipotez kurup veriye sorarsın; çoğu sorgu boş döner,
> bu normaldir.

### 3.1 Beacon tespiti (düzenli aralıklı bağlantı)

```
FROM logs-fortigate-*,logs-squid-*,logs-dns-*
| WHERE event.category IN ("network", "web")
| STATS baglanti = COUNT(*), ilk = MIN(@timestamp), son = MAX(@timestamp)
        BY source.ip, destination.ip, destination.port
| WHERE baglanti >= 20
| EVAL sure_dk = ROUND((TO_LONG(son) - TO_LONG(ilk)) / 60000.0, 1)
| EVAL ort_aralik_sn = ROUND(sure_dk * 60 / baglanti, 1)
| WHERE sure_dk > 10
| SORT baglanti DESC
| LIMIT 15
```
> `ort_aralik_sn` değeri yuvarlak ve sabitse (60, 120, 300 gibi) bu bir
> **C2 beacon**'dır. İnsan trafiği düzensizdir, yazılım düzenlidir.

### 3.2 Nadir süreçler (living-off-the-land)

```
FROM logs-winevent-*
| WHERE process.executable IS NOT NULL
| STATS host_sayisi = COUNT_DISTINCT(host.name), c = COUNT(*) BY process.executable
| WHERE host_sayisi <= 2 AND c <= 5
| SORT c ASC
| LIMIT 20
```
> Estate genelinde 2 makinede ve 5 kez çalışmış bir ikili ya çok özel bir
> araçtır ya da saldırganın getirdiğidir.

### 3.3 İstatistiksel sapma (Splunk `eventstats` karşılığı)

```
FROM logs-fortigate-*,logs-dns-*
| WHERE event.category == "network"
| STATS c = COUNT(*) BY pencere = BUCKET(@timestamp, 30 minute), source.ip
| STATS ort = AVG(c), maks = MAX(c), p95 = PERCENTILE(c, 95) BY source.ip
| WHERE maks > p95 AND maks > 50
| SORT maks DESC
| LIMIT 15
```
> **İki aşamalı `STATS`** — SPL'deki `eventstats` bu şekilde taklit edilir.
> Birinci `STATS` pencere başına sayar, ikincisi o sayıların istatistiğini alır.

### 3.4 Yeni ikili — baseline karşılaştırması

```
FROM logs-winevent-*,logs-syslog-*,logs-other-*
| WHERE process.executable IS NOT NULL
| STATS ilk = MIN(@timestamp), c = COUNT(*) BY process.executable, host.name
| SORT ilk DESC
| LIMIT 20
```
> Zaman aralığını 30 güne aç. Listenin başındakiler ortamda **ilk kez**
> görülen ikililerdir.

### 3.5 Hesap yayılımı (lateral movement göstergesi)

```
FROM logs-winevent-*,logs-syslog-*,logs-other-*
| WHERE event.category == "authentication" AND event.outcome == "success"
| STATS host_sayisi = COUNT_DISTINCT(host.name), hostlar = VALUES(host.name)
        BY user.name
| WHERE host_sayisi >= 3
| SORT host_sayisi DESC
```
> **Bu labda boş döner — ve bu iyi haber.** Hiçbir hesap 3'ten fazla makinede
> başarılı logon yapmamış. Av sorgularında boş sonuç "bulgu yok" demektir,
> "sorgu bozuk" değil. Eşiği `>= 2` yapıp taban çizgisini görebilirsin.

### 3.6 Password spraying imzası

```
FROM logs-winevent-*,logs-syslog-*,logs-other-*
| WHERE event.category == "authentication" AND event.outcome == "failure"
| STATS hesap = COUNT_DISTINCT(user.name), deneme = COUNT(*),
        hesaplar = VALUES(user.name)
        BY pencere = BUCKET(@timestamp, 30 minute), source.ip
| WHERE hesap >= 4
| SORT hesap DESC
```
> Brute force **hesap** başına sayar, spraying **kaynak** başına. Aynı saldırının
> iki şekli; biri için yazılan kural diğerini görmez.

### 3.7 DGA şüphesi (alan adı uzunluğu)

```
FROM logs-dns-*
| WHERE dns.question.name IS NOT NULL
| EVAL p = SPLIT(dns.question.name, "."), alt = MV_FIRST(p), n = LENGTH(alt)
| WHERE n >= 12
| STATS c = COUNT(*), ort_uzunluk = ROUND(AVG(n), 1),
        ornek = VALUES(dns.question.name)
        BY source.ip
| WHERE c >= 5
| SORT c DESC
| LIMIT 10
```

### 3.8 İç ağdan lateral movement

```
FROM logs-fortigate-*
| WHERE destination.port IN (445, 139, 3389, 5985, 5986, 22)
    AND CIDR_MATCH(source.ip, "10.0.0.0/8")
| STATS hedef = COUNT_DISTINCT(destination.ip), portlar = VALUES(destination.port),
        c = COUNT(*)
        BY source.ip
| WHERE hedef >= 3
| SORT hedef DESC
```

### 3.9 Asimetrik trafik (exfiltration göstergesi)

```
FROM logs-fortigate-*
| WHERE event.category == "network"
| STATS giden = SUM(source.bytes), gelen = SUM(destination.bytes), c = COUNT(*)
        BY source.ip, destination.ip
| EVAL oran = ROUND(giden / (gelen + 1.0), 2)
| WHERE oran > 5 AND giden > 1000000
| SORT oran DESC
| LIMIT 15
```
> Normal web trafiğinde **gelen > giden**. Tersi ise veri dışarı gidiyor demektir.

### 3.10 Saldırı zinciri olan hostlar

```
FROM logs-winevent-*
| WHERE host.name IS NOT NULL
| STATS kategoriler = COUNT_DISTINCT(event.category), kats = VALUES(event.category),
        eylemler = COUNT_DISTINCT(event.action), c = COUNT(*)
        BY host.name
| WHERE kategoriler >= 3
| SORT kategoriler DESC
```
> Tek bir host'ta hem `process`, hem `authentication`, hem `network` kategorisinde
> olay varsa orada bir zincir yürüyor olabilir.

### 3.11 Alarm korelasyonu — aynı host'ta birden fazla kural

```
FROM .alerts-security.alerts-default*
| STATS kural = COUNT_DISTINCT(kibana.alert.rule.name),
        kurallar = VALUES(kibana.alert.rule.name),
        ilk = MIN(@timestamp), son = MAX(@timestamp)
        BY host.name
| WHERE kural >= 2
| SORT kural DESC
```
> **Vardiyanın en değerli sorgusu.** Tek alarm şüphe, üç alarm olaydır.

### 3.12 Hangi kural ne kadar üretiyor (tuning)

```
FROM .alerts-security.alerts-default*
| STATS alarm = COUNT(*) BY kibana.alert.rule.name
| SORT alarm DESC
| LIMIT 25
```
> Listenin başındaki kural muhtemelen fazla gürültülü. Eşiğini ölçüp yükselt
> veya exception ekle.

### 3.13 Ham log içinde arama

```
FROM logs-winevent-*
| WHERE event.original LIKE "*arpspoof*" OR message LIKE "*arpspoof*"
| KEEP @timestamp, host.name, event.action
| LIMIT 10
```
> `event.original` alanı `ignore_above: 1024` taşır — uzun FortiGate satırları
> indekslenmez. **Ham logda arama yaparken `message` kullan.**

### 3.14 Ayrıştırılmamış logu parçalama (`DISSECT`)

```
FROM logs-syslog-*
| WHERE event.dataset == "security.syslog" AND event.original IS NOT NULL
| DISSECT event.original "<%{pri}>%{ay} %{gun} %{saat} %{makine} %{surec}: %{mesaj}"
| KEEP @timestamp, makine, surec, mesaj
| LIMIT 10
```
> SPL'deki `rex` karşılığı. Sabit ayraçlı formatlarda `DISSECT` (hızlı),
> değişken yapıda `GROK` (esnek, yavaş).

### 3.15 Günlük hacim trendi

```
FROM logs-security-*
| EVAL gun = DATE_FORMAT("yyyy-MM-dd", @timestamp)
| STATS c = COUNT(*) BY gun, event.dataset
| SORT gun DESC
| LIMIT 20
```
> Bir kaynağın hacmi aniden düştüyse log akışı kesilmiştir. Bu bir güvenlik
> olayı kadar önemlidir — **görmediğin şeyi tespit edemezsin.**

---

## 6. Alan referansı

### Sınıflandırma (kapalı sözlük — değerleri standarttır)

| Alan | Değerler |
|---|---|
| `event.category` | `network` · `web` · `process` · `authentication` · `intrusion_detection` · `file` · `host` |
| `event.outcome` | `success` · `failure` · `unknown` |
| `event.kind` | `event` · `alert` |
| `event.type` | `connection` · `access` · `start` · `end` · `info` · `protocol` |
| `event.dataset` | `security.fgt` · `security.dns` · `security.squid` · `security.winevent` · `security.syslog` |

> Ürün adı geçmeyen sorgu **taşınabilir** sorgudur. FortiGate yerine Palo Alto
> koysan `event.outcome == "failure"` aynı şeyi ifade eder.

### Kim / nerede

| Alan | Tip | Not |
|---|---|---|
| `source.ip` / `destination.ip` | `ip` | `CIDR_MATCH()` çalışır |
| `source.port` / `destination.port` | `long` | `IN (445, 139)` |
| `source.bytes` / `destination.bytes` | `long` | MB için `/ 1048576.0` |
| `user.name` | `keyword` | |
| `host.name` | `keyword` | **Firewall loglarında boştur** — ağ olaylarını `source.ip` ile grupla |
| `observer.product` | `keyword` | `FGT` · `DNS` · `SQUID` · `WINEVENT` · `SYSLOG` |

### Coğrafya ve ağ sahibi (zenginleştirme)

Bu alanları log kaynağı göndermez; Elasticsearch yazarken GeoIP/ASN
veritabanından doldurur. Özel IP'lerde (10.x, 192.168.x) **boş kalırlar** —
bu bir eksiklik değil, tanım gereği.

| Alan | Tip | Not |
|---|---|---|
| `source.geo.country_name` / `country_iso_code` | `keyword` | `"Türkiye"` / `"TR"` |
| `source.geo.city_name` / `region_name` | `keyword` | |
| `source.geo.location` | `geo_point` | Harita ve mesafe sorguları için |
| `source.as.number` | `long` | ASN, ör. `15169` |
| `source.as.organization.name` | `keyword` | `"Google LLC"` — barındırma firması adı görürsen dikkat |
| `network.direction` | `keyword` | `inbound` · `outbound` · `internal` |
| `destination.geo.*` / `destination.as.*` | | Aynısı hedef taraf için |

> `network.direction` coğrafyadan değil, RFC1918 özel ağ aralıklarından
> hesaplanır. "Geo yoksa içeridir" varsayımından daha güvenilirdir.

### Ne oldu

| Alan | Not |
|---|---|
| `event.action` | Pipeline'ın yazdığı etiket — **kural yazarken kullanma**, taşınamaz |
| `event.code` | Windows EventID (`4624`, `4625`, `4663`, `4698`, `1`, `10`, `11`) — taşınabilir |
| `process.executable` / `process.command_line` / `process.parent.executable` | Süreç kanıtı |
| `rule.name` | IPS/IDS imza adı |
| `dns.question.name` | Sorulan alan adı |
| `url.original` / `url.domain` | Web trafiği |
| `http.response.status_code` | `long` — `>= 400` |
| `siem.device_action` | Cihazın kendi eylem adı (`deny`, `blocked`, `Allowed`) |
| `event.original` | Ham log — **1024 karakterden uzunsa aranamaz** |
| `message` | Ham satırın tamamı, tam metin indeksli — **arama için bunu kullan** |

### Windows EventID hatırlatması

| ID | Anlamı |
|---|---|
| 4624 | Başarılı logon |
| 4625 | Başarısız logon |
| 4634 | Logoff |
| 4663 | Nesne erişimi (dosya) |
| 4688 | Süreç oluşturma (Security) |
| 4698 | Zamanlanmış görev oluşturuldu |
| 4768 / 4769 | Kerberos TGT / TGS isteği |
| 5007 | Defender yapılandırma değişikliği |
| 6416 | Yeni harici cihaz (USB) |
| 1 | Sysmon süreç oluşturma |
| 10 | Sysmon süreç erişimi (LSASS dump) |
| 11 | Sysmon dosya oluşturma |

---

## 7. Sık yapılan hatalar

| Hata | Sonuç | Doğrusu |
|---|---|---|
| `WHERE field: "x"` | Sözdizimi hatası | `WHERE field == "x"` |
| `\| STATS`'tan sonra eski alanı kullanmak | `Unknown column` | Alanı `BY`'a ekle veya `VALUES()` ile taşı |
| `earliest=-24h` yazmak | Sözdizimi hatası | Zaman seçicisini kullan veya `WHERE @timestamp > NOW() - 24 hours` |
| `LIMIT` unutmak | Tarayıcı kilitlenir | Keşif sorgularında daima `LIMIT` koy |
| `host.name` ile ağ olaylarını gruplamak | Olayların %99'u kaybolur | Firewall loglarında hostname yok — `source.ip` kullan |
| `event.original` içinde aramak | Uzun satırlar bulunmaz | `message` kullan |
| `event.action` ile kural yazmak | Kural başka ortamda çalışmaz | `event.code`, `process.*`, `event.outcome` kullan |
| KQL'de `*"iki kelime"*` | **Parse hatası, kural sessizce çalışmaz** | `(*iki* and *kelime*)` |
| `COUNT(*)` yerine `count` | `Unknown column` | ES\|QL'de otomatik `count` alanı yoktur |

### KQL vs ES|QL sözdizimi karışıklığı

En sık yapılan hata bu ikisini karıştırmak:

```
KQL     event.outcome: "failure" and source.ip: "10.0.20.100"
ES|QL   | WHERE event.outcome == "failure" AND source.ip == "10.0.20.100"
```

| | KQL | ES\|QL |
|---|---|---|
| Eşitlik | `:` | `==` |
| VE / VEYA | `and` / `or` | `AND` / `OR` |
| Çoklu değer | `field: (a or b)` | `field IN ("a", "b")` |
| Joker | `field: *x*` | `field LIKE "*x*"` |
| Regex | yok | `field RLIKE "..."` |

---

## 8. İndeks seçimi

Splunk'ta aramanın ilk kelimesi `index=` olur. ES|QL'de `FROM` aynı işi yapar.
Loglar kaynak başına ayrı indekslerde durur:

| Kaynak | İndeks | Ne var içinde |
|---|---|---|
| FortiGate | `logs-fortigate-*` | trafik, engelleme, IPS imzaları, VPN |
| Squid | `logs-squid-*` | HTTP istekleri, URL, alan adı, durum kodu |
| Windows | `logs-winevent-*` | Security log + Sysmon: süreç, olay kodu, logon |
| DNS | `logs-dns-*` | sorgular, engellenen alan adları |
| Syslog | `logs-syslog-*` | Linux: sshd, sudo |
| — | `logs-other-*` | henüz kendi indeksi olmayan kaynaklar |
| **hepsi** | `logs-security-*` | yukarıdakilerin tamamı (alias) |

```esql
FROM logs-fortigate-*                       -- tek kaynak
FROM logs-fortigate-*,logs-dns-*            -- birkaç kaynak (virgül)
FROM logs-security-*                        -- hepsi
```

### Hangisini seçmeli

**Kaynağı biliyorsan onu yaz.** `url.domain` sadece Squid'de var; onu
`logs-fortigate-*` içinde aramak boş sonuç döndürür, hata vermez — en can
sıkıcı hata türü budur.

Hangi alanın hangi kaynakta olduğu:

| Alan | Kaynak |
|---|---|
| `process.*`, `event.code` | winevent (kısmen syslog) |
| `rule.name` (IPS imzası) | fortigate |
| `url.domain`, `http.response.status_code` | squid |
| `dns.question.name` | dns |
| `source.bytes`, `destination.bytes` | fortigate, squid |
| `destination.port` | fortigate, syslog |
| `event.category: authentication` | winevent, syslog |

**Emin değilsen `logs-security-*` yaz.** Yanlış indekste arayıp boş sonuç
almaktansa fazladan tarama yapmak iyidir. Sonucu görünce daraltırsın.

### Kural yazarken bir fark var

Bu rehberdeki sorgular **elde çalıştırılıyor**: sonucu görüyorsun, boşsa
indeksi genişletiyorsun. Tespit kuralları öyle değil — arka planda sessizce
çalışırlar. O yüzden kurallarda kapsama her zaman **`logs-other-*` de eklenir**:
tanımadığımız yeni bir kaynak geldiğinde kendi indeksi açılana kadar oraya
düşer, kural onu görmezse kör nokta oluşur.

Elde sorguda bu gerekmez; tek istisna **kimlik doğrulama** sorguları, çünkü bu
labda `logs-other-*` içinde gerçek logon kayıtları var. O yüzden 1.5, 2.1, 3.4,
3.5 ve 3.6 sorguları onu da okuyor.

### Daraltmak sadece hızlandırmaz, bazen düzeltir

3.9 (asimetrik trafik) sorgusu `logs-security-*` ile çalıştırıldığında bir
bağlantıyı **iki kez** sayıyordu:

```
10.2.50.11 -> 13.107.136.9    fortigate   source.bytes = 7.804.047   (gerçek bağlantı)
10.2.50.11 -> 13.107.136.9    dns         source.bytes = yok         (sadece isim çözümü)
```

Aynı hedefe yapılan DNS sorgusu, bağlantı sayacına ekleniyordu. Byte toplamı
değişmiyor ama `COUNT(*)` şişiyor. `logs-fortigate-*` ile sayı doğru çıkıyor.

**Ders:** aynı olay birden fazla cihaz tarafından loglanır. Güvenlik duvarı
bağlantıyı görür, DNS sunucusu ismin çözülmesini, proxy isteği. "Kaç bağlantı"
sorusunu soruyorsan **tek bir cihazın gözünden** sor.

### Bir sorgunun doğru indekste olduğunu nasıl anlarsın

Şüphedeysen sorguyu hepsine çalıştır ve kaynak dağılımına bak:

```esql
FROM logs-security-*
| WHERE event.code == "4625"
| STATS eslesme = COUNT(*) BY data_stream.dataset
```

Sonuç veren kaynaklar kapsama girer, boş dönenler girmez.

### Hangi kaynağın ne kadar yer tuttuğu

```esql
FROM logs-security-*
| STATS belge = COUNT(*), son = MAX(@timestamp) BY data_stream.dataset
| SORT belge DESC
```

`data_stream.dataset` indeksin kendi adıdır (`fortigate`), `event.dataset` ise
belgenin içindeki ECS alanıdır (`security.fgt`). İkisi aynı şeyi söyler;
gruplarken kısa olanı kullanmak daha okunaklı.

### Bir belgenin hangi indekste olduğunu görmek

```esql
FROM logs-security-* METADATA _index
| WHERE user.name == "svc_backup"
| KEEP @timestamp, _index, event.action, source.ip
| SORT @timestamp DESC
| LIMIT 20
```

`METADATA _index` olmadan `_index` alanına erişilemez.

---

## Ek: bu labın kendi kaynakları

| Dosya | Ne için |
|---|---|
| `siem-lab/KURALLAR.md` | Kural yazma rehberi — eşik seçme yöntemi, GUI adımları |
| `siem-lab/detection/*.json` | 22 tespit kuralı, her birinde L1 triyaj adımları (KQL + ES\|QL) |
| `siem-lab/scripts/measure-thresholds.py` | Eşik ölçümü — sinyal/gürültü ayrımı |
| `siem-lab/scripts/check-alerts.py` | Ateşleyen kurallar + **kural sağlık kontrolü** |
| `siem-lab/scripts/replay-scenario.ps1` | Senaryo tekrar oynatma (kural testi) |
| `siem-lab/scripts/split-indices.py` | Kaynak başına indeks kurulumu ve geçiş |
| `siem-lab/elasticsearch/config/sources.conf` | Kaynak → indeks kayıt defteri |
| `siem-onboard/ECS-ALANLARI.md` | ECS alan sözlüğü (101 alan, 17 namespace) |

---

*Kaynak: `splunk_CheatSheat.txt` · Elasticsearch 8.17.4 · ECS 8.11 · 50 sorgu canlı veriye karşı doğrulandı*
