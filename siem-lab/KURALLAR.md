# Tespit Kuralı Yazma Rehberi

Kibana GUI üzerinden tespit kuralı (detection rule) yazmayı öğrenmek için pratik rehber.
Bu labdaki **gerçek veriye** göre yazıldı, buradaki her sayı ölçümle bulundu, tahmin değil.

**Ortam:** Elasticsearch + Kibana 8.17.4, `basic` lisans
**Veri:** kaynak başına indeks · 5 kaynak (FortiGate, DNSense, Squid, Windows Event, Syslog)

---

## İçindekiler

1. [Kural yazmanın 5 adımı](#1-kural-yazmanın-5-adımı)
2. [GUI: adım adım kural oluşturma](#2-gui-adım-adım-kural-oluşturma)
3. [Kural anatomisi, verdiğin 6 karar](#3-kural-anatomisi-verdiğin-6-karar)
4. [Pencere ve kontrol aralığı: en sık yapılan hata](#4-pencere-ve-kontrol-aralığı-en-sık-yapılan-hata)
5. [Gruplamayı (Group by) doğru seçmek](#5-gruplamayı-group-by-doğru-seçmek)
6. [Eşik nasıl seçilir, tahminle değil ölçerek](#6-eşik-nasıl-seçilir-tahminle-değil-ölçerek)
7. [Alıştırma: sırayla yazılacak 6 kural](#7-alıştırma-sırayla-yazılacak-6-kural)
8. [Kuralı test etme, senaryo tekrar oynatma](#8-kuralı-test-etme-senaryo-tekrar-oynatma)
9. [Kuralın çalıştığını doğrulama](#9-kuralın-çalıştığını-doğrulama)
10. [Bu labda kullanabileceğin alanlar](#10-bu-labda-kullanabileceğin-alanlar)
11. [Yaygın hatalar](#11-yaygın-hatalar)
12. [Basic lisansın sınırları](#12-basic-lisansın-sınırları)

---

## 1. Kural yazmanın 5 adımı

Sıra önemli. Atlanan her adım sonradan **yanlış alarm** olarak geri gelir.

```
1. HİPOTEZ    Hangi davranışı yakalamak istiyorum?
                  |
2. BUL        Bu davranış veride hangi alanlarda görünüyor?  -> Discover
                  |
3. ÖLÇ        Normalde ne sıklıkta oluyor? (gürültü tabanı)  -> histogram
                  |
4. KUR        Eşiği ölçüme göre seç, kuralı oluştur          -> Rules GUI
                  |
5. DOĞRULA    Tetikle, ateşlediğini gör, gerekirse ayarla    -> replay-scenario.ps1
```

Acemi hatası 1. adımdan 4. adıma atlamaktır. "Port taramasını yakalayayım" deyip eşiği
`> 5` yazarsın; meğer normal ağ gürültüsü zaten dakikada 8 üretiyormuş, kural sürekli
öter, kimse bakmaz olur. **Alarm yorgunluğu** (alert fatigue) tam olarak budur ve bir
SIEM'i işe yaramaz hale getiren 1 numaralı sebeptir.

Tersi de olur: eşiği `> 500` yazarsın, gerçek saldırı 60 olayla geçer, hiç görmezsin.

Eşiği ölçmeden seçmek yazı-tura atmaktır. 6. bölüm bunun yöntemi.

---

## 2. GUI: adım adım kural oluşturma

**Yol:** Kibana → sol menü → **Stack Management** → *Alerts and Insights* → **Rules** → **Create rule**

> Not: Security uygulamasındaki "Detection rules" ekranı **bu değil**. Bu labda çalışan yol
> Stack Management'taki genel kural motorudur; mevcut brute-force kuralın da orada.

### 2.1 Kural tipini seç

Açılan listeden **Elasticsearch query** seç.

Neden bu? Çünkü KQL yazmana, eşik koymana ve alana göre gruplamana aynı anda izin veren
tek ücretsiz tip bu. (`Index threshold` gruplayabilir ama KQL kabul etmez.)

### 2.2 Formu doldur

| Alan | Ne yazacaksın | Neden |
|---|---|---|
| **Name** | `ARP Spoofing - Aşırı who-has İsteği` | Alarm listesinde bunu göreceksin. Ne olduğunu tek başına anlatmalı. |
| **Tags** | `lab`, `network`, `mitre-t1557` | Filtrelemek için. İleride 50 kuralın olunca şart. |
| **Check every** | `1 minute` | Kural ne sıklıkta çalışsın. |
| **Select an index** | `logs-winevent-*` | Kanıt hangi kaynaktaysa onu seç; birden fazlaysa hepsini ekle. Sonuna `*` koy, data stream arkada tarih tarih bölünüyor. |
| **Time field** | `@timestamp` | Hangi alan "zaman" sayılacak. |
| **Define your query using** | `KQL or Lucene` | Query DSL'den okunaklı. |
| **Query bar** | `event.action: "ARP Anomaly (who-has)"` | Asıl mantık burada. |
| **Group over** | `Top 20 values of` → `source.ip` | Eşik kim başına sayılacak. |
| **Threshold** | `IS ABOVE OR EQUALS` → `10` | Kaç olayda alarm. |
| **Set the time window** | `5 minutes` | Kaç dakikalık pencereye bakılacak. |
| **Exclude matches from previous runs** | ☑ **işaretle** *(sadece kısa pencereli kurallarda)* | 4. bölüme bak, işaretlemezsen aynı olay her kontrolde tekrar sayılır. Uzun pencereli kurallarda İŞARETLEME. |

### 2.3 Kaydetmeden önce: Test query

Formda **Test query** düğmesi var. Bas.

```
Query matched 45 documents in the last 5m.       <- sorgu doğru, eşik tutuyor
Query matched 0 documents in the last 5m.        <- ya sorgu yanlış ya veri o pencerede yok
```

Bu düğme kural yazarken en çok kullanacağın şey. Kaydetmeden önce **her zaman** bas.

### 2.4 Action ekle

**Actions** bölümünde `Server log` seç, mesaj gövdesine şunu yaz:

```
[{{rule.name}}] {{context.group}} icin {{context.hits.length}} olay ({{context.conditions}})
```

Alarm `docker logs siem-kibana` çıktısına düşecek.

Basic lisansta e-posta / webhook / Slack **yok** (12. bölüm). `Server log` ve `Index`
dışında bir şey seçemezsin.

---

## 3. Kural anatomisi: verdiğin 6 karar

Her tespit kuralı aslında altı sorunun cevabıdır. GUI'deki alanlar bunlardır:

```
  1. NEREDE?   index          logs-fortigate-*   <- kanıt hangi kaynakta?
  2. NE?       query (KQL)    event.action: "Network Service Scanning"
  3. KİM?      group by       source.ip
  4. KAÇ?      threshold      >= 20
  5. NE KADAR  time window    5 dakika
     SÜREDE?
  6. SONRA NE? action         Server log
```

Bir kuralı okurken bu altı parçayı ayrı ayrı görebiliyorsan kuralı anlamışsındır.
Yazarken de bu sırayla düşün.

### 1. karar: hangi indeks

Loglar kaynağına göre ayrı indekslerde durur. Kuralı **kanıtın gerçekten
bulunabileceği** indekslere bağla:

| Kural neye bakıyor | İndeks |
|---|---|
| süreç, komut satırı, Windows olay kodu | `logs-winevent-*` (+ Linux karşılığı varsa `logs-syslog-*`) |
| IPS imzası, engellenen trafik, VPN | `logs-fortigate-*` |
| URL, alan adı, HTTP durum kodu | `logs-squid-*` |
| DNS sorgusu | `logs-dns-*` |
| kimlik doğrulama | `logs-winevent-*,logs-syslog-*` |
| hepsi | `logs-security-*` |

**Her kurala `logs-other-*` de ekle.** Tanımadığımız yeni bir kaynak geldiğinde
kendi indeksi açılana kadar oraya düşer; kural onu görmezse kör nokta oluşur.

Dar tutmak sorguyu hızlandırır. Ama **fazla dar tutmak tespit kaybettirir** ve
bunun hiçbir belirtisi olmaz, kural çalışır, sadece hiç ateşlemez. Bu labda
cryptojacking kuralı önce `logs-dns-*` olmadan yazıldı; madenci havuzuna
(`pool.supportxmr.com`) yapılan DNS sorguları kapsam dışında kaldı. Kanıtın
üçte biri sessizce kayboldu.

**Kural:** daraltmadan önce ölç. Sorguyu her kaynağa tek tek çalıştır, hangisi
sonuç veriyorsa onu ekle:

```esql
FROM logs-security-*
| WHERE process.command_line LIKE "*mimikatz*"
| STATS eslesme = COUNT(*) BY data_stream.dataset
```

Sonuç boş dönen kaynağı kurala koymana gerek yok.

### Cümleye çevir

Kuralın ne dediğini tek cümlede söyleyemiyorsan kural muhtemelen yanlıştır:

> "**5 dakika** içinde **aynı kaynak IP'den** **20 veya daha fazla** *Network Service
> Scanning* olayı gelirse alarm üret."

Bu cümlede altı parçanın hepsi var. Yazmadan önce cümleyi kur, sonra forma çevir.

---

## 4. Pencere ve kontrol aralığı: en sık yapılan hata

İki ayrı zaman ayarı var ve karıştırılıyor:

- **Check every (kontrol aralığı)**: kural *ne sıklıkta çalışır*
- **Time window (pencere)**: kural her çalıştığında *geriye ne kadar bakar*

```
Check every = 1 dk,  Window = 5 dk

  t=0dk  |---------- 5 dk pencere ----------|   olay X görüldü -> ALARM
  t=1dk    |---------- 5 dk pencere ----------| olay X hâlâ içeride -> ALARM (tekrar!)
  t=2dk      |---------- 5 dk pencere ----------| olay X hâlâ içeride -> ALARM (tekrar!)
  t=3dk        |---------- 5 dk ----------|      ...
  t=4dk          |---------- 5 dk ----------|    ...
  t=5dk            |---------- 5 dk ----------|  olay X çıktı -> sustu

  TEK OLAY, BEŞ BİLDİRİM.
```

Burada ayrım önemli: Kibana **yeni alarm üretmez**: grup (`10.0.20.100`) için açılan
alarm "aktif" durumda kalır. Tekrar eden şey **action**'dır. Action eklerken çıkan
*action frequency* seçeneği varsayılan olarak "her kontrolde çalış" olduğu için her
dakika bir satır log'a düşer.

İki ayarla çözülür:

- **"Exclude matches from previous runs"** kutusunu işaretle → kural daha önce saydığı
  belgeleri bir daha saymaz.
- Action'ın frequency ayarını **"On status changes"** yap → sadece alarm açılıp
  kapandığında haber verir.

> **Uzun pencereli kurallarda "Exclude matches from previous runs" İŞARETLENMEZ.**
> Kural 4 gibi 30 dakikalık pencerede 10 olay arayan bir kuralda bu kutu işaretliyse,
> kural her çalıştığında sadece o dakikanın 1-2 yeni olayını sayar, 10'a asla ulaşamaz
> ve **hiç ateşlemez**. Bu kutu "kısa pencere + patlama" kuralları içindir.

Ters durum daha tehlikeli:

```
Check every = 5 dk,  Window = 1 dk

  t=0dk  |-1dk-|                       <- bakılan
         .......4 dakika KÖR NOKTA......
  t=5dk                          |-1dk-|  <- bakılan

  Aradaki 4 dakikaya HİÇ BAKILMAZ. Saldırı oraya denk gelirse görülmez.
```

**Kural: `time window` her zaman `check every`den büyük veya eşit olmalı.**
Emniyet payı için pencereyi kontrol aralığının 2–5 katı tut.

---

## 5. Gruplamayı (Group by) doğru seçmek

Bu, kuralın en çok kaçırılan ayarı.

### Gruplamasız (Group over → All documents)

```
Sorgu: event.action: "Network Service Scanning"    Eşik: >= 20 / 5 dk
```

5 dakikada 20 tarama olayı olursa alarm üretir, **ama kimin yaptığını söylemez.**
Üstelik 20 farklı IP'nin birer olayı da eşiği geçirir. Bu bir tarama değil, normal gürültüdür.
Yanlış alarm.

### Gruplamalı (Group over → Top 20 values of `source.ip`)

```
Sorgu: event.action: "Network Service Scanning"    Eşik: >= 20 / 5 dk    Group: source.ip
```

Eşik artık **her IP için ayrı ayrı** sayılır. 20 farklı IP'nin birer olayı eşiği geçemez.
Tek bir IP 20 olay ürettiğinde alarm gelir ve alarm mesajında **hangi IP olduğu yazar**.

### Hangi alana göre gruplanır?

> **Eşiği aşan davranışın öznesi kim ise ona göre gruplanır.**

| Davranış | Özne | Group by |
|---|---|---|
| Port taraması yapan | saldırgan makine | `source.ip` |
| Şifre deneyen | hedef hesap | `user.name` |
| Zararlı süreç çalıştıran | makine | `host.name` |
| Engellenmiş siteye giren | kullanıcı | `user.name` |
| Saldırıya uğrayan sunucu | hedef | `destination.ip` |

### Gruplanmayacak alanlar

`event.action`, `event.category`, `event.dataset` gibi alanlara göre gruplama.
Sorguda zaten onu filtreliyorsun; gruplayınca tek grup çıkar, gruplamamış gibi olur.

---

## 6. Eşik nasıl seçilir: tahminle değil ölçerek

Yöntem: **davranışın normalde ne kadar olduğunu ölç, eşiği tepenin üstüne koy.**

### Ölçüm sorgusu

Aşağıdaki komut, bir davranışın 5 dakikalık pencerelere nasıl dağıldığını gösterir.
`EVENT` yerine ölçmek istediğin `event.action` değerini yaz:

```bash
docker exec siem-elasticsearch curl -s -u elastic:$ELASTIC_PASSWORD "http://localhost:9200/logs-security-*/_search" -H "Content-Type: application/json" -d "{\"size\":0,\"query\":{\"match_phrase\":{\"event.action\":\"EVENT\"}},\"aggs\":{\"h\":{\"date_histogram\":{\"field\":\"@timestamp\",\"fixed_interval\":\"5m\",\"min_doc_count\":1},\"aggs\":{\"src\":{\"terms\":{\"field\":\"source.ip\",\"size\":3}}}}}}"
```

GUI'de aynı şeyi yapmak istersen: **Discover** → sorguyu yaz → üstteki histogramda
aralığı 5 dakikaya çevir → çubukların yüksekliğine bak.

### Bu labdaki ölçümler

| Davranış | Dolu 5dk pencere | En yoğun pencere | Kaynak dağılımı |
|---|---|---|---|
| `ARP Anomaly (who-has)` | **1** | **45** | tamamı `10.0.20.100` |
| `Network Service Scanning` | **1** | **60** | tamamı `196.190.43.167` |
| `Inbound Blocked Probe` | **28** | **2** | her pencerede farklı IP |
| `Unwanted DNS Request` | **21** | **4** | 2.5 saate yayılmış, tek IP baskın |

Bu tablodan üç sonuç çıkıyor:

**1. ARP Anomaly → kural yaz, eşik `>= 10`.**
45 olay tek pencerede, tek kaynaktan. Gürültü tabanı sıfır (başka hiçbir pencerede yok).
Eşiği 10'a koymak hem gerçek saldırıyı yakalar hem de payı bol bırakır.

**2. Network Service Scanning → kural yaz, eşik `>= 20`.**
Aynı şekil: 60 olay, tek pencere, tek kaynak.

**3. `Inbound Blocked Probe` → BU KURALI YAZMA.**
Aynı şekle sahip görünüyor ama tabloya bak: 28 ayrı pencereye yayılmış, en yoğunu 2.
Bu bir saldırı değil, **internetin arka plan gürültüsü**: güvenlik duvarına dışarıdan
sürekli gelen rastgele tarama. Eşik koyacak yer yok:

- Eşik `>= 2` → günde 28 kez öter, hepsi anlamsız
- Eşik `>= 10` → hiç ötmez, kural boşuna durur

Bir davranış "kötü görünüyor" diye kural yazılmaz. **Normalden ayrışabiliyorsa** yazılır.
Ayrışmıyorsa o veri kural için değil, araştırma (hunting) ve dashboard içindir.

### Özet kural

```
gürültü tabanı = normal pencerelerin en yükseği
eşik           = gürültü tabanı x 2 ...  saldırı penceresi arası bir yer

  Tabanla saldırı arasında boşluk yoksa -> KURAL YAZMA.
```

---

## 7. Alıştırma: sırayla yazılacak 6 kural

Kolaydan zora dizildi. Her biri bir önceki kavramın üstüne bir şey ekliyor.
Sırayla yaz, her birinden sonra 8. bölümdeki komutla tetikleyip ateşlediğini gör.

---

### Kural 1: Log silme (anti-forensics)

**Öğrettiği:** en yalın kural biçimi. Eşik yok, gruplama basit.

| Ayar | Değer |
|---|---|
| Name | `Anti-Forensics - Log Silme Girisimi` |
| Query | `event.action: ("Capture Log Deleted" or "ARP Cache Flush")` |
| Group over | `Top 20 values of` → `host.name` |
| Threshold | `IS ABOVE OR EQUALS` → `1` |
| Time window | `5 minutes` |
| Check every | `1 minute` |

**Neden eşik 1?** Çünkü bu davranışın normal karşılığı yok. Bir kullanıcı yakaladığı
kimlik bilgisi dosyasını silmez, yakalamaz zaten. Tek olay bile şüpheli.
**Eşiğin 1 olması "kural kötü" demek değildir**; davranışın kendisi nadirse doğru eşik 1'dir.

**MITRE:** T1070, Indicator Removal

---

### Kural 2: ARP spoofing (ağ tarafından görünüşü)

**Öğrettiği:** eşik + gruplama birlikte nasıl çalışır.

| Ayar | Değer |
|---|---|
| Name | `MITM - ARP Spoofing (asiri who-has)` |
| Query | `event.action: "ARP Anomaly (who-has)"` |
| Group over | `Top 20 values of` → `source.ip` |
| Threshold | `IS ABOVE OR EQUALS` → `10` |
| Time window | `5 minutes` |
| Check every | `1 minute` |

Eşik gerekçesi 6. bölümdeki ölçümde: tek pencerede 45, gürültü tabanı 0.

**MITRE:** T1557.002, ARP Cache Poisoning

---

### Kural 3: Port taraması

**Öğrettiği:** aynı kural şekli, farklı veri, farklı eşik. Eşiğin sorgudan değil
**veriden** geldiğini gösterir.

| Ayar | Değer |
|---|---|
| Name | `Kesif - Port Taramasi` |
| Query | `event.action: ("Network Service Scanning" or "IPS Port Scan Anomaly")` |
| Group over | `Top 20 values of` → `source.ip` |
| Threshold | `IS ABOVE OR EQUALS` → `20` |
| Time window | `5 minutes` |
| Check every | `1 minute` |

**MITRE:** T1046, Network Service Discovery

---

### Kural 4: Engellenen DNS istekleri (yavaş davranış)

**Öğrettiği:** **pencere de ölçülerek seçilir.** Şimdiye kadarki kuralların hepsi 5
dakikalıktı; bu kural 5 dakikalık pencerede **çalışmaz**.

| Ayar | Değer |
|---|---|
| Name | `DNS - Israrli Engellenen Alan Adi Istegi` |
| Query | `event.dataset: "security.dns" and event.outcome: "failure"` |
| Group over | `Top 20 values of` → `source.ip` |
| Threshold | `IS ABOVE OR EQUALS` → `10` |
| Time window | **`30 minutes`** |
| Check every | `1 minute` |
| Exclude matches from previous runs | ☐ **işaretleme** (4. bölümdeki uyarı) |

#### Neden 5 dakika değil

Bu davranışın verideki ölçümü:

```
  10.0.20.15    38 olay    07:45 -> 10:12   (2.5 saate yayilmis)
  10.0.20.22     4 olay    08:29 -> 10:15

  5  dakikalik pencerede:  en fazla 4      -> esik 5 ile HIC ATESLEMEZ
  15 dakikalik pencerede:  6  ve  2
  30 dakikalik pencerede:  12 ve  2        -> esik 10 ile TEMIZ AYRIM
  60 dakikalik pencerede:  19 ve  2
```

Port taraması 3 dakikada 60 olay üretir, **patlama**. Bu ise 2.5 saate yayılmış
20-40 olay, **ısrar**. İkisi farklı zaman ölçeğinde yaşar, aynı pencereyle yakalanmaz.

> **Kural:** pencere, aramaya çalıştığın davranışın süresinden gelir.
> Patlama davranışı → kısa pencere. Israrlı/yavaş davranış → uzun pencere.

Bu veride ne olduğuna bakarsan neden ısrar olduğu belli:
`ero-advertising.com`, `activepeoplemeet.com`, tek bir makine sürekli engellenen
reklam/malvertising alan adlarına gidiyor. Muhtemelen bir adware. Tek istek kaza,
2.5 saat boyunca tekrar eden istek yazılımdır.

**MITRE:** T1071.004, DNS

---

### Kural 5: Kaynaktan bağımsız korelasyon

**Öğrettiği:** normalizasyonun (ECS) asıl karşılığı. Bu kuralda **hiçbir ürün adı geçmiyor**.

| Ayar | Değer |
|---|---|
| Name | `Ag - Yuksek Hacimli Engelleme (kaynaktan bagimsiz)` |
| Query | `event.category: "network" and event.outcome: "failure"` |
| Group over | `Top 20 values of` → `source.ip` |
| Threshold | `IS ABOVE OR EQUALS` → `15` |
| Time window | `5 minutes` |
| Check every | `1 minute` |

Bu tek sorgu **FortiGate ve DNSense'i aynı anda** tarıyor. Yarın Suricata veya Apache
eklendiğinde bu kural **hiç değişmeden** onları da kapsayacak.

Karşılaştır, normalizasyon olmasaydı aynı kuralı şöyle yazman gerekirdi:

```
(observer.product: "FortiGate" and siem.fgt_action: "deny")
  or (observer.product: "DNSense" and siem.dnsense_action: "Blocked")
  or (observer.product: "Squid"  and siem.squid_result: "TCP_DENIED")
```

...ve her yeni ürün eklendiğinde **bütün kuralları** açıp güncellemen gerekirdi.
`mapping.yml` uğraşının somut karşılığı budur.

---

### Kural 6: Saldırı zinciri (üç kuralın birlikte okunması)

**Öğrettiği:** tek kuralın sınırı. `.es-query` **sıralı olay** (sequence) yakalayamaz,
"önce A sonra B olursa" diye yazamazsın. O yetenek EQL / Security app işidir.

Bu labdaki gerçek saldırı zinciri, 93 saniye içinde üç ayrı kaynakta görünüyor:

```
 07:40:13  PC-MERYEM    arpspoof çalıştırıldı              WINEVENT   -> Kural 2 komşusu
 07:40:00  10.0.20.100  45x ARP anomaly                    FORTIGATE  -> Kural 2 ATEŞLER
 07:40:24  PC-ZEYNEP    IP adresi çakışması                WINEVENT   -> (kurban tarafı)
 07:41:03  PC-MERYEM    kimlik bilgisi yakalandı (sniffing) WINEVENT
 07:41:41  PC-MERYEM    ARP önbelleği temizlendi           WINEVENT   -> Kural 1 ATEŞLER
 07:41:46  PC-MERYEM    yakalama logu silindi              WINEVENT   -> Kural 1 ATEŞLER
```

Pratikte yapılan: her adıma ayrı kural yazılır, alarmlar aynı `host.name` / `source.ip`
üzerinde toplanır. Analist üç alarmı yan yana görünce zinciri kendi kurar.

İstersen 7. kural olarak aracın kendisini de yakala:

| Ayar | Değer |
|---|---|
| Name | `Arac Calistirma - arpspoof` |
| Query | `event.action: "ARP Spoof Tool Execution (arpspoof)" or process.name: ("arpspoof" or "ettercap" or "bettercap")` |
| Group over | `Top 20 values of` → `host.name` |
| Threshold | `IS ABOVE OR EQUALS` → `1` |

Sorgunun ikinci yarısına dikkat: `process.name` üzerinden yazınca kural bu CSV'ye değil,
**davranışa** bağlanır. Gerçek ortamda bu kısım işe yarayan kısımdır.

---

## 8. Kuralı test etme: senaryo tekrar oynatma

### Sorun

Kibana kuralları **"şimdi"den geriye doğru kayan bir pencereye** bakar. Elindeki veri
geçmişe ait olduğu için, sorgun doğru olsa bile kural hiçbir zaman ateşlemez.

### Çözüm

`scripts/replay-scenario.ps1`, seçtiğin senaryonun olaylarını **şu ana kaydırıp**
Kafka'ya yeniden basar. Olaylar arasındaki göreli zaman farkları korunur, sadece
tamamı ileri ötelenir.

```powershell
# Hangi senaryolar var, kaç olay içeriyor
.\scripts\replay-scenario.ps1 -List

# Kafka'ya dokunmadan önce ne gideceğini gör
.\scripts\replay-scenario.ps1 -Scenario arp-spoof -DryRun

# Gerçekten gönder -> Kural 1 ve 2 yaklaşık 1 dakika içinde ateşler
.\scripts\replay-scenario.ps1 -Scenario arp-spoof

# Diğerleri
.\scripts\replay-scenario.ps1 -Scenario port-scan     # Kural 3 ve 5
.\scripts\replay-scenario.ps1 -Scenario dns-block     # Kural 4 (30 dk pencere)
.\scripts\replay-scenario.ps1 -Scenario web-attack    # Kural 5
.\scripts\replay-scenario.ps1 -Scenario noise         # gürültü tabanı (alarm ÇIKMAMALI)
```

### Test döngüsü

```
  1. Kuralı GUI'de kaydet
  2. .\scripts\replay-scenario.ps1 -Scenario <senaryo>
  3. ~60 saniye bekle (kural "check every 1 minute" ile çalışıyor)
  4. Rules ekranında kuralın yanındaki sayaç 1 olmalı
  5. Ateşlemediyse -> 11. bölüm
```

### `noise` senaryosu neden var?

Kuralın **ateşlememesi gerektiğini** de test etmen gerekir. `noise` senaryosu normal
trafiği (DNS sorguları, web gezintisi, süreç başlatma) gönderir. Buna alarm veren kural,
üretimde her gün alarm verecek kuraldır. Bu teste "negatif test" denir ve pozitif test
kadar önemlidir.

---

## 9. Kuralın çalıştığını doğrulama

### GUI'den

**Stack Management → Rules** listesinde kuralına tıkla:

- **Last response**: `Active` (alarm var) / `OK` (alarm yok) / `Error` (kural bozuk)
- **Alerts** sekmesi, hangi grup için kaç kez ateşlediği
- **History**: geçmiş çalıştırmalar

`Error` görüyorsan sebebi genelde alan adının yanlış yazılmış olmasıdır.

### Alarm mesajını görmek

`Server log` action'ı kullandıysan:

```bash
docker logs siem-kibana --tail 100 | grep -i "alert"
```

### Sorguyu Discover'da doğrulamak

Kural ateşlemiyorsa önce sorgunun kendisini test et:

**Discover** → Data view `logs-security-*` → zaman aralığını **Absolute** yap →
verinin bulunduğu aralığı seç → KQL'i yapıştır.

Discover'da sonuç geliyor ama kural ateşlemiyorsa sorun sorguda değil, **zaman
penceresindedir** (8. bölüm).

---

## 10. Bu labda kullanabileceğin alanlar

Kural yazarken kullanacağın alanlar ve gerçek değerleri.
Alan adı `keyword` tipindeyse **tam eşleşme** arar, `text` ise kelime kelime arar.

### Olay sınıflandırma (kapalı sözlük: sabit değerler)

| Alan | Bu labdaki değerler |
|---|---|
| `event.category` | `network` (1571) · `web` (404) · `process` (130) · `authentication` (65) · `intrusion_detection` (83) · `file` · `host` |
| `event.outcome` | `success` (1841) · `failure` (202) · `unknown` |
| `event.dataset` | `security.fgt` (993) · `security.dns` (661) · `security.squid` (404) · `security.winevent` (165) · `security.generic` (34) |
| `event.type` | `connection` · `access` · `start` · `info` |
| `event.kind` | `event` · `alert` |

Bunlar ECS'in **kapalı sözlükleridir**: değerleri standarttır, ürün değişse de değişmez.
Kaynaktan bağımsız kural yazmak istiyorsan bu alanları kullan.

### Kim / nerede

| Alan | Tip | Örnek |
|---|---|---|
| `source.ip` | `ip` | `10.0.20.100`, `196.190.43.167` |
| `destination.ip` | `ip` | `10.0.20.120` |
| `source.port` / `destination.port` | `long` | `443`, `22` |
| `user.name` | `keyword` | `meryem.ozkan`, `SYSTEM` |
| `host.name` | `keyword` | `PC-MERYEM`, `PC-ZEYNEP` |
| `observer.product` | `keyword` | `FGT`, `DNS`, `SQUID`, `WINEVENT` |

`ip` tipli alanlar CIDR kabul eder, bu çok kullanışlı:

```
source.ip: "10.0.20.0/24"          -> iç ağ
not source.ip: "10.0.0.0/8"        -> dışarıdan gelen
```

### Ne oldu

| Alan | Tip | Not |
|---|---|---|
| `event.action` | `keyword` | En sık kullanacağın alan. Değerleri 10. bölümün altında. |
| `process.name` / `process.executable` | `keyword` | Araç yakalamak için |
| `process.command_line` | `keyword` | Komut satırı argümanları |
| `rule.name` / `rule.id` | `keyword` | IPS/IDS imza adı |
| `url.original` / `url.domain` | `keyword` | Web trafiği |
| `dns.question.name` | `keyword` | Sorulan alan adı |
| `http.response.status_code` | `long` | Sayısal, `>` `<` çalışır |
| `siem.device_action` | `keyword` | Ürünün kendi eylem adı (`deny`, `Blocked`...) |
| `message` | `text` | Ham metin. Serbest arama için: `message: *arpspoof*` |

### `event.action`: bu labdaki tüm değerler

```
FGT       DNS Firewall (404) · Network Connection (404) · Network Service Scanning (60)
          ARP Anomaly (who-has) (45) · Inbound Blocked Probe (29) · IPS Detection (21)
          Relayed Victim Traffic (MITM) (5) · Web Attack Traffic (4) · VPN Tunnel Up/Down (4/4)
          Post-Detect Anomaly (3) · VPN Tunnel Flap Down/Reconnect (3/3)
          ARP Spoofing Success (1) · IPS Port Scan Anomaly (1) · Post-Recon Exploit Attempt (1)

DNS       DNS Lookup (640) · Unwanted DNS Request (21)

SQUID     Allowed Web Traffic (404)

WINEVENT  Process Creation (126) · Interactive Logon (17) · End-of-Day Logoff (16)
          ARP Spoof Tool Execution (arpspoof) (1) · IP Address Conflict Detected (1)
          Credential Capture (Network Sniffing) (1) · Captured Credentials Reviewed (1)
          ARP Cache Flush (1) · Capture Log Deleted (1)
```

### KQL sözdizimi hatırlatması

```
event.action: "Capture Log Deleted"              tam eşleşme (boşluk varsa TIRNAK ŞART)
event.action: "C2 Beacon (HTTPS)"                PARANTEZ varsa tırnak ŞART — yoksa sözdizimi hatası
event.action: ("A" or "B")                       çoklu değer
event.outcome: "failure" and source.ip: "10.0.20.100"
not event.dataset: "security.squid"              dışla
event.action: *                                  alan var mı (varlık kontrolü)
event.action:                                    HATALI — değer yok, KQLSyntaxError
http.response.status_code >= 400                 sayısal karşılaştırma
message: *arpspoof*                              metin içinde arama
source.ip: "10.0.20.0/24"                        CIDR
```

---

## 11. Yaygın hatalar

| Belirti | Sebep | Çözüm |
|---|---|---|
| Kural hiç ateşlemiyor | Veri pencerenin dışında | `replay-scenario.ps1` ile senaryoyu şu ana taşı |
| Kural hiç ateşlemiyor | Alan adı yanlış | Discover'da alana tıkla, tam adı kopyala |
| Aynı olay için 5 alarm | "Exclude matches from previous runs" işaretsiz | Kutuyu işaretle (4. bölüm) |
| Uzun pencereli kural hiç ateşlemiyor | "Exclude matches from previous runs" işaretli, her turda sadece yeni 1-2 olay sayılıyor | Kutunun işaretini kaldır (4. bölüm) |
| Kural doğru ama olaylar pencereye sığmıyor | Davranış pencereden yavaş | Pencereyi davranışın süresine göre büyüt (Kural 4) |
| Sürekli ateşliyor | Eşik gürültü tabanının altında | Histogramı ölç, eşiği yükselt (6. bölüm) |
| Alarm var ama kim belli değil | Group by seçilmemiş | `source.ip` / `host.name` ile grupla (5. bölüm) |
| `event.action: Capture Log Deleted` sonuç vermiyor | Boşluklu değer tırnaksız | `"Capture Log Deleted"`, tırnak koy |
| **KQLSyntaxError** `Expected AND, OR, end of input but "(" found` | Değerde parantez var, tırnak yok, `event.action: C2 Beacon (HTTPS)` | Tırnak içine al: `event.action: "C2 Beacon (HTTPS)"`. Bu labda değerlerin çoğunda parantez var (`C2 Beacon (HTTP)`, `File Encryption (Object Rename)`, `ARP Anomaly (who-has)`) |
| **KQLSyntaxError** `Expected "(", "{", value ... but ")" found`, `(event.action :)` | Alan seçilmiş ama değer yazılmamış | Değeri yaz, ya da alan var mı diye bakıyorsan `event.action: *`. Lens'te bu genelde bir metriğin **Filter by** kutusunda yarım kalan sorgudur |
| Bazı olaylar hiç yakalanmıyor | 4 dakikalık kör nokta | `time window` ≥ `check every` (4. bölüm) |
| `Error` durumu | Index deseninde `*` yok | `logs-winevent-*` gibi sonu `*` ile biten desen yaz |
| Kural sağlıklı ama hiç ateşlemiyor | Kanıt kuralın indeksinde değil | `FROM logs-security-* \| WHERE <koşul> \| STATS COUNT(*) BY data_stream.dataset` çalıştır, eksik kaynağı ekle |
| Test query 0 diyor ama Discover'da veri var | Discover'daki zaman aralığı geçmişte | Discover'ı `Last 15 minutes` yapıp tekrar bak |

---

## Kural bakımı: yazdıktan sonrası

Bir kuralı yazmak işin yarısı. Altı ay bakılmayan 22 kural, 22 kural değildir:
analistin refleksle kapattığı 5 gürültülü kural ve hiç bakılmayan 17 tanedir.

```bash
python scripts/rule-performance.py           # son 30 gün
python scripts/rule-performance.py --days 7
```

Rapor dört şeye bakar:

| Durum | Anlamı | Ne yapmalı |
|---|---|---|
| **YÜKSEK HACİM** | Günde 10'dan fazla alarm | Eşiği yükselt, analist bu kadarını inceleyemez |
| **YOĞUNLAŞMA** | Alarmların %60+'ı tek varlıktan | Genelde istisna eksikliği; o varlığı incele |
| **AZ VERİ** | 5'ten az alarm | Hüküm verme, veri birikmesini bekle |
| **ESKİ KURAL** | Silinmiş kuraldan kalan alarmlar | Temizle, oranları bozar |

Ayrıca **hiç ateşlemeyen** kurallar ayrı listelenir. Bu iki şey olabilir ve
dışarıdan aynı görünür: ya o saldırı hiç olmadı (iyi), ya kural bozuk (kötü).
Ayırt etmek için `measure-thresholds.py`.

### Yoğunlaşma neden false positive'in vekili

Gerçek FP oranı analistin kararından gelir, o karar ticket sisteminde durur.
Ama analist kararı beklemeden de tuning yapılabilir: bir kuralın alarmlarının
büyük kısmı **aynı** sunucudan/IP'den geliyorsa, o kural bir tehdit değil bir
istisna eksikliği gösteriyordur.

Yine de bu bir **işarettir, kanıt değil**. Üç olasılık var:

- o varlık gerçekten sürekli saldırı alıyor → kural doğru çalışıyor
- o varlık meşru bir istisna (yedekleme sunucusu) → kurala istisna ekle
- aynı senaryoyu tekrar tekrar oynattın → bu labda en olası

Kararı veriye değil, bağlama bakarak ver.

### Gerçek FP oranı

```bash
python scripts/rule-performance.py --fp
```

Şu an hesaplanamıyor: Black Ticket API anahtarlarının okuma scope'u yok,
okuma uçları kullanıcı oturumu istiyor. Entegrasyon tek yönlü, SIEM ticket
açabiliyor ama kararı geri okuyamıyor. Komut üç çözüm yolunu anlatır.

---

## 12. Basic lisansın sınırları

Bu lab `basic` (ücretsiz) lisansla çalışıyor. Kural yazarken karşına çıkacak sınırlar:

**Kullanılabilir action tipleri, sadece ikisi:**
- `Index`, alarmı bir Elasticsearch indeksine yazar
- `Server log`, alarmı Kibana loguna yazar

**Yok:** E-posta, Webhook, Slack, PagerDuty, Jira, ServiceNow, Teams, Opsgenie.
Bunların tamamı Gold ve üstü gerektiriyor. (Daha önce Gmail connector'ı denerken
çıkan engel buydu.)

**Yok:** Machine Learning kuralları, Indicator match (threat intel), prebuilt Elastic
detection kuralları.

**Var ve yeterli:** `Elasticsearch query` kural tipi, bu rehberdeki her şeyi yapar.

Üretimde alarmın bir yere gitmesi gerekiyorsa Basic'te yol şudur:
`Index` action ile alarmı bir indekse yaz → o indeksi harici bir script ile oku → istediğin
yere gönder. Lisans engelini aşmanın meşru yolu budur.

---

## Sonraki adım

Bu rehberdeki 6 kuralı yazdıktan sonra sırada şunlar var:

- **Dashboard**: alarmları değil, eğilimi görmek için (hangi IP en çok engelleniyor,
  saat bazında trafik yoğunluğu)
- **Kural ayarlama (tuning)**: gerçek ortamda kural yazmak işin %20'si, yanlış alarmları
  ayıklamak %80'i
- **Canlı log**: Fluent Bit ile gerçek zamanlı besleme; o zaman `replay-scenario.ps1`
  gerekmeyecek, kurallar kendiliğinden ateşleyecek

---

*İlgili dosyalar: [README.md](README.md) · [../siem-onboard/ECS-ALANLARI.md](../siem-onboard/ECS-ALANLARI.md) · [scripts/replay-scenario.ps1](scripts/replay-scenario.ps1)*
