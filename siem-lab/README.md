# Open-Source SIEM Lab

Docker Compose ile kurulmuş, modüler ve eğitim/test amaçlı açık kaynak SIEM laboratuvarı.

**Boru hattı:** `Fluent Bit → Kafka → Logstash → Elasticsearch → Kibana`

---

## İçindekiler

1. [Mimari](#1-mimari)
2. [Bileşenler, hangi tool, ne amaçla, hangi ajan adıyla](#2-bileşenler-hangi-tool-ne-amaçla-hangi-ajan-adıyla)
3. [Yapılanlar (ilerleme kaydı)](#3-yapılanlar-ilerleme-kaydı)
4. [Dizin yapısı ve önemli dosya yolları](#4-dizin-yapısı-ve-önemli-dosya-yolları)
5. [Kurulum](#5-kurulum)
6. [Stack'i başlatma / durdurma](#6-stacki-başlatma--durdurma)
7. [Sağlık kontrolü](#7-sağlık-kontrolü)
8. [Log görüntüleme](#8-log-görüntüleme)
9. [Kafka topic bilgisi](#9-kafka-topic-bilgisi)
10. [Elasticsearch doğrulama](#10-elasticsearch-doğrulama)
11. [Kibana erişimi ve Data View](#11-kibana-erişimi-ve-data-view)
12. [Fluent Bit örneği (uç noktalar için)](#12-fluent-bit-örneği-uç-noktalar-için)
13. [Uçtan uca test](#13-uçtan-uca-test)
14. [Temel tespit senaryosu (brute force)](#14-temel-tespit-senaryosu-brute-force)
    - [Kural yazma rehberi -> KURALLAR.md](KURALLAR.md)
15. [Güvenlik notları, LAB vs ÜRETİM](#15-güvenlik-notları-lab-vs-üretim)
16. [Kurulum sirasinda karsilasilan gercek hatalar](#16-kurulum-sırasında-karşılaşılan-gerçek-hatalar-ve-çözümleri)
17. [Sorun giderme](#17-sorun-giderme)
18. [Sunucu kapandıktan sonra yeniden başlatma](#18-sunucu-kapandıktan-sonra-yeniden-başlatma)

---

## 1. Mimari

```text
             Endpoints
   (Windows / Linux / Firewall / App)
                   |
                   v
             Fluent Bit
            [Collection]
      auth.log, winlog, app JSON
                   |
                   |  TCP 9092  (LAN)
                   v
                 Kafka
        [Aggregation / Buffer]
        topic: security-events
                   |
                   |  siem-kafka:29092  (Docker iç ağı)
                   v
               Logstash
          [Parse / Normalize]
        JSON -> ECS alan adları
                   |
                   |  http://siem-elasticsearch:9200
                   v
            Elasticsearch
      [Store / Index / Search]
   kaynak başına veri akışı:
   logs-fortigate-*  logs-squid-*
   logs-winevent-*   logs-dns-*
   logs-syslog-*     logs-other-*
   hepsi: logs-security-* (alias)
                   |
                   |  http://siem-elasticsearch:9200
                   v
                Kibana
       [Hunt / Visualize / Alert]
                   |
                   v
             SOC Analyst
```

### Neden bu sıralama?

```text
COLLECT  ->  STREAM  ->  NORMALIZE  ->  STORE  ->  SEARCH  ->  DETECT  ->  ALERT
Fluent Bit   Kafka       Logstash      Elastic    Elastic     Kibana     Kibana
```

Kafka'nın ortada olmasının sebebi: **üretici ile tüketiciyi birbirinden ayırmak.**
Logstash veya Elasticsearch bakıma girse bile uç noktalar log göndermeye devam eder,
olaylar Kafka'da bekler ve sistem geri geldiğinde kaldığı yerden işlenir. Log kaybı = kör nokta.

---

## 2. Bileşenler: hangi tool, ne amaçla, hangi ajan adıyla

| # | Ajan adı (rol etiketi) | Tool / İmaj | Katman | Ne işe yarıyor | Girdi | Çıktı |
|---|---|---|---|---|---|---|
| 1 | **Fluent Bit Collector** | `fluent/fluent-bit` (uç noktada, stack dışı) | Collection / Forwarding | Uç noktalardaki log dosyalarını/Windows olay günlüğünü okur, hafif biçimlendirir ve ağ üzerinden iletir. C ile yazılmış, ~1 MB RAM, ajan olarak sunucuyu yormaz. | `auth.log`, `Security` event channel, uygulama JSON'ları | Kafka `security-events` |
| 2 | **Kafka Broker** (*tampon*) | `apache/kafka:3.9.0` | Aggregation / Buffering / Event Streaming | Tüm olayların tek toplanma noktası. İki topic: `security-events` (ham) ve `security-events-ecs` (önceden normalize). Diske yazan kalıcı kuyruk olduğu için tampon görevi görür; üretici ve tüketiciyi decouple eder. KRaft modu → ZooKeeper yok. | Fluent Bit (ve her türlü producer) | Logstash |
| 3 | **Kafka Topic Initializer** | `apache/kafka:3.9.0` (one-shot) | Bootstrap | `security-events` topic'ini 3 partition / RF=1 ile oluşturur, sonra kapanır. Sürekli çalışmaz. | yok | Kafka |
| 4 | **Logstash Pipeline** | `docker.elastic.co/logstash/logstash:8.17.4` | Parsing / Normalization / Enrichment | Kafka'dan JSON tüketir, alan adlarını **ECS**'e çevirir (`src_ip → source.ip`), `event.outcome` gibi alanları türetir ve Elasticsearch'e yazar. | Kafka `security-events` | Elasticsearch data stream |
| 5 | **Elasticsearch Node** | `docker.elastic.co/elasticsearch/elasticsearch:8.17.4` | Storage / Indexing / Search | Normalize olayları saklar, indeksler ve aranabilir yapar. ILM ile yaşam döngüsünü yönetir. | Logstash | Kibana, REST API |
| 6 | **Elasticsearch Setup** | `elasticsearch:8.17.4` (one-shot) | Bootstrap | `kibana_system` parolasını ayarlar, Logstash için **kısıtlı** yazma rolü/kullanıcısı üretir, ILM policy ve index template yükler. | yok | Elasticsearch |
| 7 | **Kibana UI** | `docker.elastic.co/kibana/kibana:8.17.4` | Visualization / Hunting / Alerting | Discover ile olay avı, dashboard, ve **Alerting** ile korelasyon kurallarını çalıştırır. | Elasticsearch | SOC Analyst |

> **Not: Load Balancer / Flink / Grafana / Prometheus / HAProxy YOK.**
> Plan gereği ilk sürümde bilinçli olarak dahil edilmedi. Korelasyon şimdilik
> Elastic/Kibana yetenekleriyle yapılıyor. Tek düğümlü lab'da yük dengeleyici
> gereksiz karmaşıklık olurdu; ölçeklenirken Kafka partition sayısı ve
> Logstash replica sayısı artırılarak yatay büyüme sağlanır.

### Portlar

| Servis | Host portu | Container portu | Neden açık? |
|---|---|---|---|
| Kafka | `9092` | `9092` (EXTERNAL) | LAN'daki Fluent Bit ajanları ulaşabilsin diye, **zorunlu** |
| Kafka | yok | `29092` (INTERNAL) | Sadece Docker iç ağı (Logstash kullanır) |
| Kafka | yok | `9093` (CONTROLLER) | KRaft controller, sadece iç |
| Elasticsearch | `9200` | `9200` | Doğrulama/`curl` için. Üretimde kapatılmalı |
| Kibana | `5601` | `5601` | Tarayıcıdan erişim, **zorunlu** |
| Logstash | **yok** | `9600` | Monitoring API, dışarı açılmasına gerek yok |
| MailHog | `1025` | `1025` (SMTP) | `alert-mail.py` buraya bağlanır |
| MailHog | `8025` | `8025` (HTTP) | Gönderilen alarm maillerini tarayıcıdan okumak için |

---

### İki ingest yolu

Stack iki ayrı Kafka topic'ini dinler. Ayrım **içeriğe bakılarak değil, geldiği
topic'e göre** yapılır, `decorate_events => basic` sayesinde
`[@metadata][kafka][topic]` her olayda mevcuttur.

```text
security-events                      security-events-ecs
  ham olaylar                          zaten ECS
  (Fluent Bit, test script'leri)       (siem-onboard tool'u)
       |                                      |
       v                                      v
  NORMALIZE                              PASSTHROUGH
  BOM temizle                            json -> köke ayrıştır
  json -> evt                            siem.ingest_path = siem-onboard
  Device'a göre dallan                   (normalizasyon YOK)
  ECS'e çevir + tip düzelt
       |                                      |
       +------------------+-------------------+
                          v
              Elasticsearch  logs-security-default
```

**Neden passthrough'da normalizasyon yok:** olsaydı aynı işi iki kez yapmış
olurduk ve iki kopya zamanla birbirinden ayrışırdı. Tool zaten
[`siem-onboard/examples/*.mapping.yml`](../siem-onboard/examples/) dosyasındaki
kararları uygulamış halde gönderiyor.

**Neden içerik sniff etmiyoruz:** "şu alan var mı" diye bakmak kırılgandır,
ham bir olayda tesadüfen `user.name` bulunabilir. Topic ise üreticinin açık
beyanıdır.

Hangi olayın hangi yoldan geldiğini `siem.ingest_path` alanından görürsün;
ham yoldan gelenlerde bu alan yoktur.

| Topic | Üretici | Logstash ne yapar | `siem.ingest_path` |
|---|---|---|---|
| `security-events` | Fluent Bit, `send-test-event.ps1`, `simulate-brute-force.ps1` | ECS'e normalize eder | *(yok)* |
| `security-events-ecs` | `siem-onboard` tool'u | olduğu gibi geçirir | `siem-onboard` |

Her iki topic de `kafka-topic-init` tarafından oluşturulur; `docker compose down -v`
sonrası kendiliğinden geri gelirler.

---

## 3. Yapılanlar (ilerleme kaydı)

| Faz | İş | Durum |
|---|---|---|
| 1 | Ortam denetimi (OS, Docker, RAM/CPU/disk, port ve container çakışması) | ✅ |
| 2 | `siem-lab/` proje yapısı, `.env` + `.env.example` + `.gitignore` | ✅ |
| 3 | `docker-compose.yml`, 6 servis, özel `siem-net` ağı, healthcheck, volume, bağımlılık | ✅ |
| 4 | Kafka (KRaft, tek düğüm) + `security-events` topic (3 partition / RF=1) | ✅ |
| 5 | Logstash pipeline (Kafka input → ECS filter → ES data stream output) | ✅ |
| 6 | Elasticsearch (basic auth, `siem_writer` rolü, ILM, bileşen + kaynak template'leri) | ✅ |
| 7 | Kibana + kaynak başına Data View (`siem-fortigate`, `siem-winevent`, …) | ✅ |
| 8 | Fluent Bit örnek konfigürasyonu (uç nokta tarafı) | ✅ |
| 9 | Uçtan uca ingestion testi + ECS dönüşüm doğrulaması | ✅ |
| 10 | Brute force tespit kuralı, **tetiklendi ve doğrulandı** | ✅ |
| 11 | Bileşen bazlı doğrulama (LAG = 0, kayıpsız) | ✅ |
| 12 | Dokümantasyon (bu dosya) | ✅ |

### Faz 1: Ortam denetimi sonucu

```text
[OK]  OS            Windows 11 Pro 10.0.26200 (x64)
[OK]  CPU / RAM     16 mantıksal çekirdek | 31.8 GB (Docker VM: 15.5 GB)
[OK]  Disk          C: 286 GB boş
[OK]  Docker        CLI 29.7.2 | Compose v5.4.0 | WSL2 backend
[OK]  Portlar       9092, 9200, 9300, 5601, 5044, 2181 → hepsi boş
[OK]  Çakışma       Mevcut container / özel network / volume yok
[OK]  LAN IP        192.168.1.100  → .env içindeki SIEM_HOST
```

### Faz 11: Doğrulama sonuçları (gerçek çalıştırma)

```text
Service        Status  Port                     Input          Output         Health
-------------  ------  -----------------------  -------------  -------------  ------
Kafka          UP      9092 (LAN) / 29092 (iç)  Fluent Bit     Logstash       OK
Elasticsearch  UP      9200                     Logstash       Kibana         OK
Logstash       UP      9600 (yalnız iç ağ)      Kafka          Elasticsearch  OK
Kibana         UP      5601                     Elasticsearch  SOC Analyst    OK
```

**Veri akışı kanıtı, sadece "container ayakta" değil:**

```text
[OK] Kafka          broker unfenced, RUNNING; produce/consume round-trip başarılı
[OK] Topic          security-events  3 partition / RF=1
[OK] Kafka->LS      consumer group 'logstash-siem', 3 consumer, LAG = 0
[OK] Logstash       pipeline 'security'  in=14  filtered=14  out=14
[OK] LS->ES         data stream logs-security-default  status=GREEN
[OK] Kayıpsızlık    Kafka offset toplamı (1+14+2=17) == ES doküman sayısı (17)
[OK] Kibana         status=available, Data View oluşturuldu
[OK] Detection      alarm tetiklendi
[OK] LAN yolu       siem-net DISINDAN 192.168.1.100:9092 -> Kafka -> ES basarili
[OK] Fluent Bit     ornek config sozdizimi dogrulandi (--dry-run)
[OK] Kalicilik      down + up sonrasi 17 dokuman, Data View ve kural korundu
```

**ECS dönüşümü, gerçek indekslenmiş doküman:**

```text
hostname   "test-workstation"  ->  host.name       "test-workstation"
username   "bom-check"         ->  user.name       "bom-check"
src_ip     "10.0.0.99"         ->  source.ip       "10.0.0.99"   (ip tipinde)
action     "failure"           ->  event.action    "failure"
event_type "failed_login"      ->  event.code      "failed_login"
timestamp                      ->  @timestamp      2026-09-04T14:13:55.223Z
                    (türetilen)->  event.outcome   "failure"
                    (türetilen)->  event.category  "authentication"
```

**Tespit kuralı, gerçek alarm çıktısı:**

```text
rule.name       : SIEM Lab - Possible Brute Force (10 failed logins / 5 min / user)
alert instance  : victim-user
status          : active
reason          : Document count is 12 in the last 5m for victim-user
                  in logs-security-* index. Alert when greater than or equal to 10.
```

> Senaryoda 12 başarısız **ve** 1 başarılı giriş gönderildi.
> Kural **12** saydı, 13 değil → başarılı giriş doğru şekilde hariç tutuldu.
> Bu, kuralın yanlış pozitif üretmediğinin kanıtıdır.

### Alınan tasarım kararları

| Karar | Seçim | Gerekçe |
|---|---|---|
| Kafka koordinasyonu | **KRaft** (ZooKeeper yok) | Tek servis daha az; Kafka 3.9 ile production-ready |
| Kafka imajı | `apache/kafka` (resmî Apache) | Üçüncü parti imaj lisans/bakım riski yok |
| ES güvenliği | Basic auth **açık**, TLS **kapalı** | Gerçekçi kimlik doğrulama, sertifika karmaşası olmadan |
| Logstash ES kullanıcısı | `siem_logstash` + `siem_writer` rolü | Superuser değil, yalnızca `logs-*` üzerine yazabilir |
| İndeks stratejisi | **Kaynak başına data stream** + `logs-security-all` alias | Sorgu sadece ilgili kaynağı tarar; kaynağa özel saklama süresi verilebilir; alias sayesinde eski `logs-security-*` sorguları kırılmaz |
| Replica sayısı | `0` | Tek düğümde replica atanamaz → cluster sarı kalırdı |
| `latest` tag | Kullanılmadı | Sürümler `.env` içinde sabit: `8.17.4` / `3.9.0` |
| Sağlık kontrolü | `healthcheck` + `depends_on: service_healthy` | `sleep` yerine gerçek hazır olma kontrolü |
| Logstash kuyruğu | `persisted` + DLQ açık | Kafka birinci tampon; PQ ikinci savunma hattı |

---

## İndeks düzeni: kaynak başına ayrı indeks

Loglar tek bir indekste değil, kaynağına göre ayrı veri akışlarında durur.

| Kaynak | İndeks | Belge |
|---|---|---|
| FortiGate | `logs-fortigate-*` | trafik, engelleme, IPS, VPN |
| Squid | `logs-squid-*` | HTTP istekleri, URL |
| Windows | `logs-winevent-*` | Security log + Sysmon |
| DNS | `logs-dns-*` | sorgular, engellenen alan adları |
| Syslog | `logs-syslog-*` | sshd, sudo |
| toplama | `logs-other-*` | henüz kendi indeksi olmayan kaynaklar |

Kanonik liste: `elasticsearch/config/sources.conf`

### Neden bölündü

| | Tek indeks | Kaynak başına |
|---|---|---|
| Windows kuralı | 11.000 belgeyi tarar | 1.200 belgeyi tarar |
| Saklama süresi | hepsi aynı | kaynağa göre ayarlanabilir |
| Yetki | ya hepsi ya hiçbiri | tek kaynak açılabilir |

### Eski sorgular neden kırılmadı

Bütün akışlar `logs-security-all` alias'i altında. Elasticsearch joker
desenleri alias adlarını da çözdüğü için `logs-security-*` yazan her sorgu
aynen çalışır, 57 dashboard paneli ve ES|QL rehberindeki bütün örnekler dahil.
Alias'ın adı bu yüzden `-all` ile bitiyor.

### Yönlendirme nasıl oluyor

Logstash `event.dataset` alanına bakıp `data_stream.dataset` yazar, ES output'u
`data_stream_auto_routing => true` ile hedefi ondan belirler. Tanımadığı bir
kaynak `logs-other-*` içine düşer, sessizce kaybolmaz.

`event.dataset` **değişmedi**: belgenin içi hâlâ `security.fgt` diyor. Değişen
sadece belgenin hangi indekste durduğu.

### Kurulum ve geçiş

```bash
python scripts/split-indices.py --plan      # ne yapılacak
python scripts/split-indices.py --setup     # şablon + akış + alias + yetki
python scripts/split-indices.py --migrate   # eski veriyi taşı
python scripts/split-indices.py --verify    # sayıları karşılaştır
python scripts/split-indices.py --cutover   # eski akışı sil
```

Sıfırdan kurulumda bu adımlar gerekmez; `es-setup.sh` hepsini `docker compose
up` sırasında yapar.

### Yeni kaynak eklemek

1. `elasticsearch/config/sources.conf` → bir satır ekle
2. `logstash/pipeline/logstash.conf` → `flt-route-dataset` sözlüğüne aynı satır
3. `python scripts/split-indices.py --setup`

İkinci adım bilinçli bir tekrar: pipeline container içinde çalışır ve
`sources.conf`'u göremez.

---

## Saklama süreleri: KVKK simülasyonu

Her kaynak kendi süresinde saklanır. Süre `elasticsearch/config/sources.conf`
dosyasının 4. kolonundan gelir; oradan ILM politikasına çevrilir.

| Kaynak | Saklama | Neden |
|---|---|---|
| `logs-squid-*` | **30 gün** | URL + kullanıcı = gezinme geçmişi. En hassas veri. |
| `logs-dns-*` | **30 gün** | Sorgulanan alan adları aynı bilgiyi verir. |
| `logs-other-*` | **30 gün** | Sınıflandırılmamış veriyi uzun tutmak savunulamaz. |
| `logs-fortigate-*` | **90 gün** | IP kişisel veridir ama davranış profili çıkarmaya proxy kadar elverişli değil. |
| `logs-winevent-*` | **180 gün** | Adli iz. İhlal genelde geç fark edilir. |
| `logs-syslog-*` | **180 gün** | Aynı gerekçe. |

### Mantık

KVKK'nın iki ilkesi belirliyor: **amaçla sınırlılık** ve **veri
minimizasyonu**, kişisel veri, işlendiği amaç için gerekli olandan uzun
tutulamaz.

Proxy ve DNS logları birleştiğinde bir çalışanın hangi siteye ne zaman girdiği
çıkar; buradan sağlık, siyasi görüş, inanç gibi **özel nitelikli** veriye
ulaşılabilir. En kısa süre bu yüzden onlarda.

Kimlik doğrulama ve süreç logları daha uzun tutulur çünkü bir ihlalin geriye
dönük incelenmesi gerekir ve taşıdıkları kişisel veri daha dar: kullanıcı adı,
makine adı.

**Bu değerler lab değeridir.** Gerçek kurumda süre, kurumun kendi Kişisel Veri
Saklama ve İmha Politikasından ve tabi olduğu mevzuattan gelir, örneğin 5651
sayılı kanun kapsamındaki sağlayıcılar için trafik kayıtlarında daha uzun
süreler söz konusudur. Burada kurulan şey **mekanizma**, hukuki değerlendirme
değil.

### Silme süresi neden rollover'dan sayılır

ILM'in en çok yanlış anlaşılan detayı: `delete` fazındaki `min_age`, belgenin
yaşından değil **indeksin rollover ettiği andan** sayılır.

```
7 günde bir devreden indeks + 30 gün silme kuralı
  -> en eski belge 37 gün yaşar
```

"30 gün saklıyoruz" beyanını yanlış çıkarır. Bu yüzden:

- kısa saklamalı kaynaklarda **günlük** devir (taşma en fazla 1 gün)
- silme eşiğinden devir süresi düşülür (`30 - 1 = 29`)

Sonuç: azami belge yaşı tam olarak beyan edilen süre.

```
squid:     rollover 1d  + sil 29d   = 30 gün
fortigate: rollover 7d  + sil 83d   = 90 gün
winevent:  rollover 7d  + sil 173d  = 180 gün
```

### Komutlar

```bash
python scripts/split-indices.py --show-retention   # hangi akış kaç gün
python scripts/split-indices.py --retention        # süreleri uygula
```

Süreyi değiştirmek için `sources.conf`'taki sayıyı düzenle, sonra `--setup`
çalıştır. Şablon değişikliği **sadece yeni indeksleri** etkilediği için
`--retention` mevcut olanlara da uygular; script ayrıca ILM'in hata durumunda
takılı kalan indekslerini `retry` ile kurtarır.

### GUI'den nereden yapılır

**Stack Management → Index Lifecycle Policies**

Listede `logs-squid-ilm`, `logs-fortigate-ilm` … görünür. Bir politikaya
tıklayınca sağda özeti açılır:

```
Hot phase     Rollover: Maximum primary shard size 5gb, Maximum age 1d
Delete phase  Move data into phase when: 29d old
```

Değiştirmek için sağ alttaki **Manage → Edit policy**. Delete fazındaki
"Move data into phase when" alanı saklama süresidir.

**Stack Management → Index Management → Data Streams** ekranında hangi akışın
hangi politikaya bağlı olduğunu görürsün. Akışa tıkla → sağdaki panelde
**Index lifecycle policy** satırı.

> **GUI'de kafa karıştıran nokta:** Data Streams tablosundaki *Data retention*
> sütunu bizim akışlar için **Disabled** yazar. Bu bir hata değil, o sütun
> Elastic'in yeni **data stream lifecycle (DSL)** özelliğini gösterir, biz ise
> **ILM** kullanıyoruz. İkisi ayrı mekanizmadır ve aynı anda kullanılmaz.
> Kibana bunu panelde kendisi de söylüyor: *"This data stream and its
> associated indices are managed by ILM. To edit data retention for this data
> stream, you must edit its associated ILM policy."*

### Silmenin ne zaman gerçekleştiği

ILM sürekli çalışmaz; varsayılan olarak **10 dakikada bir** yoklar
(`indices.lifecycle.poll_interval`). Yani süresi dolan bir indeks tam o
dakikada değil, bir sonraki yoklamada silinir. Bir imha politikasında bu farkı
bilmek gerekir: beyan edilen süre bir **üst sınır** değil, yaklaşık bir eşiktir.

Test ederken hızlandırmak için:

```
PUT _cluster/settings
{ "transient": { "indices.lifecycle.poll_interval": "10s" } }
```

Bittiğinde `null` göndererek varsayılana döndür.

---

## Zenginleştirme: GeoIP ve ASN

Her `source.ip` ve `destination.ip` yazılırken coğrafya ve ağ sahibi bilgisiyle
zenginleştirilir. `45.153.34.205` artık bir sayı değil, **Amsterdam / TechTies
Inc.**

### Eklenen alanlar

```
source.geo.country_name       destination.geo.country_name
source.geo.city_name          destination.geo.city_name
source.geo.location           destination.geo.location      (geo_point)
source.as.number              destination.as.number
source.as.organization.name   destination.as.organization.name
network.direction             inbound / outbound / internal
```

`network.direction` GeoIP'ten değil, RFC1918 özel ağ aralıklarından hesaplanır
(`network_direction` işlemcisi), "geo yoksa içeridir" varsayımından daha
doğrudur.

### Nasıl çalışıyor

Zenginleştirme **Logstash'te değil, Elasticsearch ingest pipeline'ında**:

```
elasticsearch/config/ingest-pipeline-siem-enrich.json   ->  siem-enrich
```

Boru hattı `index.default_pipeline` indeks ayarı olarak bağlı. Bu tercih
bilinçli: Logstash'e yazsaydık sadece Logstash'ten gelen veri zenginleşirdi.
İndeks ayarına bağlayınca **reindex, `_update_by_query` ve elle yazılan
belgeler de** aynı işlemden geçiyor, ve Logstash config'i hiç değişmiyor.

Veritabanları Elastic'in servisinden 3 günde bir çekilir
(`ingest.geoip.downloader.enabled`). Dışarıya çıkan tek bağlantı budur;
kapatırsan geo alanları hiç dolmaz.

### Komutlar

```bash
python scripts/split-indices.py --enrich           # mevcut veriye uygula
python scripts/split-indices.py --show-enrichment  # çalışıyor mu
```

`--enrich` üç iş yapar: yeni alanların eşlemesini yaşayan indekslere ekler,
`default_pipeline` ayarını yazar, mevcut belgeleri `_update_by_query` ile
yeniden işler.

### Neye yaradı

**Impossible travel kuralı yeniden yazıldı.** Eskiden `rule.name` metninde
"VPN" arayıp *farklı IP sayısına* bakıyordu, İstanbul ofisinden Ankara
ofisine geçen kullanıcı yanlış alarm üretirdi. Şimdi *farklı ülke sayısına*
bakıyor:

```json
"cardinality": [{ "field": "source.geo.country_iso_code", "value": 2 }]
```

Ölçüm: `exec.ceo` 3 IP / **2 ülke** (TR, DE) → tetikler. Diğer VPN
kullanıcıları tek ülke → tetiklemez.

**Dört yeni panel:** dışarıdan gelen trafik (ülke + sağlayıcı), dışa giden
hedefler, trafik yönü zaman serisi, yurt dışından giriş denemeleri.

### Bir tuzak: `geo_point` eşlemesi

`geo.location` alanı **açıkça** `geo_point` olarak eşlenmeli. Eşlenmezse
dinamik eşleme onu `{lat: float, lon: float}` nesnesi yapar; sorgular hata
vermez ama harita panelleri ve mesafe sorguları çalışmaz. Alan tipi sonradan
değiştirilemediği için düzeltmenin tek yolu veriyi yeniden yazmaktır.

Bu labda tam olarak bu oldu: eşleme güncellemesi `data_stream.dataset`
çakışması yüzünden reddedildi (tek alanın reddi tüm isteği reddettirir),
dinamik eşleme devreye girdi ve altı akışın da `location` alanı nesne olarak
oluştu. `--enrich` artık bunu kendisi tespit edip akışları yeniden kuruyor,
veri her adımda sayılarak korunuyor.

---

## Zamanlanmış görevler: sistemi canlı tutan üç iş

Lab'ın "gerçek SIEM gibi" davranması bu üç Windows görevine bağlı. Hiçbiri
otomatik kurulmaz; bir kez elle kurulur.

| Görev | Sıklık | Ne yapar |
|---|---|---|
| `SIEM_LiveFeed` | dakikada 1 | O dakikaya denk gelen olayları Kafka'ya basar |
| `SIEM_AlertForwarder` | 2 dakikada 1 | Elastic alarmlarını Black Ticket'a aktarır |
| `SIEM_KeycloakFeed` | 2 dakikada 1 | Keycloak kimlik olaylarını Kafka'ya basar |
| `SIEM_PlatformFeed` | 2 dakikada 1 | SIEM'in kendi konteyner loglarını Kafka'ya basar |
| `SIEM_WafFeed` | 2 dakikada 1 | ModSecurity denetim kayıtlarını Kafka'ya basar |
| `SIEM_AlertMail` | 5 dakikada 1 | Yüksek şiddetli alarmları özet e-posta olarak gönderir |

Her biri `scripts/siem-*.cmd` sarmalayıcısını çalıştırır; sarmalayıcı çıktıyı
kendi log dosyasına yazar.

### Kurulum

```bash
schtasks /Create /TN "SIEM_AlertForwarder" /TR "<PROJE_DIZINI>\siem-lab\scripts\siem-alert-forwarder.cmd" /SC MINUTE /MO 2 /F
```

```bash
schtasks /Create /TN "SIEM_AlertMail" /TR "<PROJE_DIZINI>\siem-lab\scripts\siem-alert-mail.cmd" /SC MINUTE /MO 5 /F
```

### Durum ve kontrol

```powershell
Get-ScheduledTask -TaskName "SIEM_*" | ForEach-Object { $i = $_ | Get-ScheduledTaskInfo; "{0,-22} {1,-10} son:{2} sonuc:{3}" -f $_.TaskName, $_.State, $i.LastRunTime, $i.LastTaskResult }
```

`sonuc: 0` başarı demektir. Kapatıp açmak:

```powershell
Disable-ScheduledTask -TaskName "SIEM_LiveFeed"
Enable-ScheduledTask  -TaskName "SIEM_LiveFeed"
```

### Alarm aktarımı neden çekme (pull) yöntemiyle

Basic lisansta Kibana'nın Webhook connector'ı yok, Gold istiyor. Kibana
alarmı dışarı **itemiyor**. Bu yüzden `alert-forwarder.py` alarm indeksini
checkpoint'ten itibaren okuyup ticket API'sine POST ediyor.

Tekrar çalışması zararsız: Black Ticket `(source, externalId)` çiftinde
tekilliği kendisi sağlıyor. Görev iki kez çalışsa da, checkpoint dosyası
kaybolsa da kopya ticket açılmaz. Bu yüzden gecikmiş alarmları toplu göndermek
güvenlidir:

```bash
python scripts/alert-forwarder.py --status      # checkpoint nerede
python scripts/alert-forwarder.py --dry-run     # ne gidecek
python scripts/alert-forwarder.py --since 24h   # checkpoint'i yok say
```

### Alarm e-postası: Gold olmadan

Aynı lisans duvarı e-posta için de var. Kibana'ya sorduk, cevabı net:

| Konnektör | Gereken lisans | Basic'te |
|---|---|---|
| Index | basic | açık |
| Server log | basic | açık |
| Email | gold | **kapalı** |
| Webhook | gold | **kapalı** |

Ama Gold'un sattığı şey mail göndermek değil, **Kibana'nın senin yerine
göndermesi**. Alarm verisi zaten Basic'te alarm indeksinde duruyor.
`alert-mail.py` oradan okuyup `smtplib` ile gönderiyor, Python'un standart
kütüphanesi, ek bağımlılık yok, lisans maliyeti sıfır.

```
.alerts-security.alerts-*  ──┬──> alert-forwarder.py ──> Black Ticket
                             └──> alert-mail.py      ──> SMTP ──> MailHog
```

**MailHog** laba özel bir SMTP tuzağı: gönderilen mail dışarı çıkmaz, bellekte
tutulur ve <http://localhost:8025> adresinde okunur. Gerçek posta kutusu,
gerçek parola, gerçek alıcı yok. Üretime geçerken değişen tek şey `.env`'deki
`SMTP_HOST`/`SMTP_PORT`; kod aynen kalır.

```bash
python scripts/alert-mail.py --test        # SMTP yolunu dene
python scripts/alert-mail.py --dry-run     # ne gidecekti
python scripts/alert-mail.py --since 7d    # checkpoint'i yok say
python scripts/alert-mail.py --status
```

#### İki tasarım kararı: ikisi de alarm yorgunluğu için

**Şiddet eşiği.** Ticket **her** alarma açılır; mail sadece `high` ve üstü için
gider (`ALERT_MAIL_MIN_SEVERITY`). Her şeye mail atmak, kimsenin maile
bakmamasıyla biter.

**Özet.** Bir çalıştırmada 99 alarm varsa 99 mail değil, **bir** mail gider;
kural bazında gruplanır, kritikler üste alınır, 25 satırdan sonrası *"+74 alarm
daha"* diye kısalır. 99 ayrı mail insanları filtre yazmaya iter, ve o filtre
bir gün gerçek olanı da yutar.

Ölçülen sonuç: 7 günlük birikim, 21 kural, tek mail, 24 KB.

#### Ticket aktarımından bir farkı var

`alert-forwarder.py` tekrar çalışsa zararsızdır; Black Ticket tekilliği kendisi
sağlar. **E-postada böyle bir koruma yoktur.** Checkpoint dosyası silinirse ya
da `--since` verilirse aynı alarmlar tekrar maillenir. Tek koruma
`var/state/.alert-mail-state.json`.

### Sessiz durma belirtisi

Görev devre dışıysa hiçbir hata görmezsin, alarmlar Kibana'da birikir, ticket
sistemine hiç düşmez. Kontrol noktası:

```bash
python scripts/alert-forwarder.py --status
```

`son calisma` saati eskiyse görev çalışmıyor demektir. Aynı mantık log akışı
için de geçerli: **SIEM Performans - EPS** dashboard'undaki *"Son log (dk
önce)"* paneli büyüyorsa `SIEM_LiveFeed` durmuştur.

---

## Keycloak: kimlik sağlayıcı (IdP)

OIDC/OAuth2 sağlayıcı. Labdaki tek **gerçek** kimlik doğrulama kaynağı:
sentetik üretilmiş değil, gerçekten giriş yapılınca oluşan olaylar.

```
Kullanıcı ──login──> Keycloak ──OIDC──> Black Ticket
                        │
                        └── Admin API ──> keycloak-feed.py ──> Kafka ──> logs-keycloak-*
```

### Neden Kibana buna bağlanmıyor

Elasticsearch'ün OIDC realm'i **Platinum** lisans istiyor. Basic'te denendi:

```
POST /_security/oidc/prepare
-> "current license is non-compliant for [oidc]"
```

Bu yüzden Kibana native kimlik doğrulamada kalıyor; Keycloak'ın müşterisi
Black Ticket oluyor (şemasında `IdentityProvider.OIDC` ve `OidcService` zaten var).

### Elastic'e yapılan girişler nerede loglanıyor

Test edildi, tahmin değil:

| Ne | Loglanıyor mu | Nerede |
|---|---|---|
| Kibana arayüzünden başarısız giriş | ✅ | Kibana konteyner stdout, kullanıcı adıyla |
| ES API'ye doğrudan kimlik hatası (curl, script, API key) | ❌ | **Hiçbir yerde**: 3 deneme, 0 satır |
| Elastic denetim logu | ❌ | Platinum; dosya hiç oluşmuyor |

> **Bilinen kör nokta.** Basic'te ES API'sine doğrudan erişim izlenemiyor.
> Biri `elastic` parolasıyla curl atıp tüm veriyi çekse iz kalmaz. Gerçek
> kurumda çözümü ya Platinum (audit logging) ya da ES'in önüne her isteği
> loglayan bir ters vekil koymaktır.

### Kurulum

```bash
docker compose up -d keycloak
python scripts/keycloak-setup.py          # realm, olay kaydı, istemciler, kullanıcılar
python scripts/keycloak-setup.py --show   # durum
python scripts/keycloak-feed.py --dry-run # ne gidecek
python scripts/keycloak-feed.py           # Kafka'ya bas
```

`keycloak-setup.py` **olay kaydını açar**: bu adım atlanamaz. Keycloak'ta
olay kaydı varsayılan olarak kapalıdır ve kapalıyken API boş dizi döner:
hata değil, sessizce boş. Entegrasyon "çalışıyor" görünür ama SIEM'e hiçbir
şey akmaz.

### Toplanan olaylar

| Tür | ECS kategorisi | Örnek |
|---|---|---|
| Kullanıcı | `authentication` | `LOGIN`, `LOGIN_ERROR`, `LOGOUT`, `UPDATE_PASSWORD`, `USER_DISABLED_BY_TEMPORARY_LOCKOUT` |
| Yönetim | `iam` | `CREATE_USER`, `UPDATE_REALM`, `CREATE_CLIENT_ROLE_MAPPING` |

İkincisi SOC için daha değerlidir: rol verme, istemci sırrı değiştirme,
kullanıcı silme. Bir saldırgan içeri girdikten sonra kalıcılık için tam da
bunları yapar. `adminEventsDetailsEnabled` açık olduğu için değişikliğin
gövdesi de kaydediliyor, "kim neyi neye çevirdi" sorusunun cevabı orada.

### Kimlik doğrulama kuralları güncellendi

Yeni bir kimlik kaynağı eklemek tek başına yetmez: **kural onu taramıyorsa
kör noktadır.** Ölçüldü, `brute-force-authentication` ve `password-spraying`
Keycloak olaylarını eşliyordu ama indeks listesinde yoktu. Eklendi ve gerçek
veriyle doğrulandı:

```
svc_backup'a 12 başarısız giriş  ->  Possible Brute Force        (13 olay)
4 hesaba 1'er deneme             ->  Password Spraying           (21 olay)
```

İkisi de Black Ticket'ta ticket açtı.

### Yetkilendirme

Olayları çeken kimlik `siem-log-reader` servis hesabıdır, yönetici parolası
kullanılmaz. Rolleri: `view-events`, `view-realm`, `view-users`. Sırrı
`.env`'de (`KEYCLOAK_CLIENT_SECRET`), kurulumda üretilir.

Yönetici parolası da `.env`'de üretilir; arayüz `http://localhost:8080/admin`.

---

## Platform logları: SIEM kendini izliyor

Bir SIEM herkesi izler ama kendisini izlemez. Kibana'ya kim giriş denedi,
Elasticsearch ne zaman hata verdi, Logstash boru hattı ne zaman koptu,
bunların hiçbiri SIEM'e girmiyordu. Artık giriyor: `logs-platform-*`.

```
docker logs (5 konteyner) ──> platform-feed.py ──> Kafka ──> logs-platform-*
```

### Neden Elastic'in kendi denetim logu kullanılmıyor

`xpack.security.audit` **Platinum** lisans istiyor; Basic'te dosya bile
oluşmuyor. Konteyner stdout'u elimizdeki tek kaynak.

### Neden hepsi basılmıyor

Kibana saatte ~1.900 satır yazıyor ve bunun **~1.870'i kendi kurallarımızın
"çalışıyorum / bittim" kaydı**, günde ~45 bin satır gürültü.

Bu kayıtlar **kaybolmuyor**: Kibana onları zaten `.kibana-event-log-*`
indeksinde yapılı halde tutuyor (ölçüldü: saatte 4.669 kayıt,
`event.provider: securitySolution.ruleExecution`). Yani stdout kopyasını
düşürmek veri kaybı değil, tekrar temizliği.

| | |
|---|---|
| **Tutulan** | WARN / ERROR / FATAL, her logger |
| **Tutulan** | güvenlik ve kimlik doğrulama loggerları, INFO olsa bile |
| **Düşen** | `securitySolution.ruleExecution` → `.kibana-event-log-*` içinde var |
| **Düşen** | `org.keycloak.events` → `logs-keycloak-*` içinde var |

Sonuç: 3.599 satır okundu, 2.950'si elendi, 60'ı gönderildi.

> Toplama anında filtrelemek, düşürdüğünü sonradan sorgulayamamak demektir.
> Buradaki gerekçe "az yer kaplasın" değil, **aynı veri başka bir indekste
> daha iyi biçimde duruyor** olması. Filtre değiştirilirse bu gerekçe de
> gözden geçirilmeli.

### Yeni kural: SIEM konsoluna brute force

```
event.code: "KIBANA_LOGIN_FAILED"     eşik: 5 deneme / 15 dk / kullanıcı
```

Gürültü tabanı ölçüldü: **günde 0**. Kimse normalde SIEM konsoluna başarısız
giriş yapmaz, o yüzden birkaç deneme bile anlamlıdır. SIEM, her soruşturmanın
kanıtını tutan yerdir, oraya giren hem her şeyi okur hem de izini siler.

Gerçek veriyle doğrulandı: 7 başarısız giriş → alarm (`high`, `soc_analist`).

### Kör nokta: açıkça yazıyorum

Bu kaynak sadece **Kibana arayüzünden** yapılan girişleri görür.

| Ne | Loglanıyor mu |
|---|---|
| Kibana arayüzünden başarısız giriş | ✅ `logs-platform-*` |
| ES API'ye doğrudan kimlik hatası (curl, script, API key) | ❌ **hiçbir yerde** |

Biri `elastic` parolasıyla 9200 portuna curl atıp tüm veriyi çekse iz kalmaz.
Kapatmanın iki yolu var: Platinum lisans (audit logging) ya da Elasticsearch'ün
önüne her isteği loglayan bir ters vekil.

### Komutlar

```bash
python scripts/platform-feed.py --dry-run
python scripts/platform-feed.py --since 2h
python scripts/platform-feed.py --status
```

---

## Yedekleme ve geri yükleme

12 bin belge, 23 kural, 65 panel ve altı aylık saklama politikası vardı ama tek
bir yedek yoktu. Kurallar ve dashboard'lar kod olduğu için geri gelir; **veri
gelmez.**

```bash
python scripts/backup.py --setup                  # depo + katmanlar + ilk yedek
python scripts/backup.py --policies               # dosyaları ES ile eşitle
python scripts/backup.py --enable  siem-haftalik  # katmanı aç
python scripts/backup.py --disable siem-haftalik  # katmanı kapat
python scripts/backup.py --drill                  # GERİ YÜKLEME TATBİKATI
python scripts/backup.py --status
python scripts/backup.py --list
```

Depo `siem-yedek`, `fs` tipi, ayrı `siem-es-snapshots` volume'ünde. Politika
tanımları kod: `elasticsearch/config/slm/*.json`.

### Katmanlı saklama: "full / differential / incremental" ES'te ne demek

Elasticsearch'te full ve artımlı diye **iki ayrı snapshot türü yoktur.** Her
snapshot zaten artımlıdır: depoda olmayan segmentleri yükler, olanlara referans
verir. İlk snapshot "full" görünür, çünkü depo boştu.

Klasik şemanın ES'teki karşılığı **saklama katmanıdır** (GFS, dede/baba/oğul):

| Politika | Katman | Takvim | Saklama | Kapsam |
|---|---|---|---|---|
| `siem-gunluk` | incremental | her gece 01:30 | 7 gün | hepsi |
| `siem-haftalik` | differential | Pazar 02:30 | 35 gün | squid/dns/other hariç |
| `siem-aylik` | full | ayın 1'i 03:30 | 365 gün | squid/dns/other hariç |

Üçü de aynı depoya yazar, segmentler paylaşılır. Aralarındaki tek fark hangi
kurtarma noktasının **ne kadar yaşadığı**. Teyp rotasyonunun diskteki karşılığı.

Bunun bir sonucu var: bir snapshot'ı silmek yer açmayabilir. Sadece başka
hiçbir snapshot'ın referans vermediği segmentler serbest kalır. 12 ay saklanan
aylık yedek, o günün segmentlerini 12 ay boyunca diskte tutar.

### Yedek, saklama politikasını sessizce delebilir

squid, dns ve other **30 gün** saklanıyor. 35 veya 365 gün yaşayan bir yedek
onları taşısaydı, ILM'in 30. günde sildiği gezinme geçmişi yedekte yaşamaya
devam ederdi. Silme yükümlülüğü kâğıtta yerine gelmiş, fiilen gelmemiş olurdu.

Bu yüzden haftalık ve aylık katmanlar bu üç kaynağı dışlar:

```json
"indices": ["logs-*", "-logs-squid-*", "-logs-dns-*", "-logs-other-*",
            ".kibana*", ".alerts-security.alerts-default*"]
```

Ölçülmüş sonuç, haftalık katman bir kez çalıştırılıp içeriği denetlendi:

```
siem-gunluk    31 indeks   dns, fortigate, keycloak, other, platform, squid, syslog, winevent
siem-haftalik  26 indeks   fortigate, keycloak, platform, syslog, waf, winevent
               KVKK: temiz -- squid/dns/other yok
```

Kendine sorman gereken soru şu: *veri saklama süreni yedeklerin de biliyor mu?*

### Politika bazlı "disable" diye bir şey yok

SLM politikasına `"enabled": false` göndermek **HTTP 200 döner ve alan sessizce
yutulur.** Kayıtta yer almaz. Küme genelindeki `slm.lifecycle.enabled` ise
hepsini birden durdurur; tek bir katmanı kapatmaya yaramaz.

Bu yüzden burada kapalı olmak **ES'e kayıtlı olmamak** demek. Politika dosyada
kod olarak durur, `--enable` ile kaydedilir, `--disable` ile ES'ten silinir.
Bayrağa güvenmekten sağlam, çünkü kayıtlı olmayan bir politika tetiklenemez.

Haftalık ve aylık katmanlar şu an **kapalı**: tanımlı, doğrulanmış, beklemede.

### Tatbikat neden ayrı bir komut

"Yedek alıyorum" bir şey kanıtlamaz. Kanıtlayan şey geri yüklemeyi **denemiş**
olmaktır. `--drill` en son yedekten bir indeksi başka bir adla geri yükler,
belge sayısını orijinaliyle karşılaştırır, süreyi ölçer ve test indeksini siler.
Üretim verisine dokunmaz.

```
kaynak        : .ds-logs-squid-default-2026.09.07-000001
tür           : DONMUŞ -- birebir karşılaştırılabilir
canlıdaki     : 2840 belge
geri yüklenen : 2840 belge
süre          : 0.2 saniye
SONUÇ: BAŞARILI -- 2840 belgenin tamamı geri geldi (birebir)
```

Sayı tutmazsa test indeksi **silinmez**, incelenebilir kalır.

### Neden donmuş indeks seçiliyor

İlk sürüm en büyük indeksi seçiyordu ve o genellikle **aktif yazma indeksi**
oluyordu. Yedek alındıktan sonra oraya belge akmaya devam ettiği için canlı sayı
büyümüştü ve tatbikat her seferinde "uyuşmuyor" diyordu:

```
beklenen 6551, gelen 6540
```

Yedek kusursuzdu; karşılaştırma yanlıştı. Bunun asıl zararı yanlış alarm değil:
**her çalıştırmada uyuşmazlık veren bir kontrol, gerçek bir bozulmayı gürültünün
içinde saklar.** Bir süre sonra kimse bakmaz.

Düzeltme, rollover olmuş bir destek indeksi tercih etmek. Yazma durduğu için
belge sayısı sabittir, karşılaştırma birebirdir. Donmuş indeks yoksa tatbikat
yine çalışır ama sonuç *"birebir doğrulanamadı"* olarak işaretlenir, ve yedeğin
canlıdan **büyük** çıkması hâlâ başarısızlık sayılır, çünkü onu ingest açıklamaz.

### Kurcalanamazlık: dürüst sınır

Snapshot'lar salt okunur **değildir**. Depoya erişebilen biri onları silebilir.
Gerçek kurcalanamazlık (WORM) depolama katmanında çözülür: S3 Object Lock, salt
okunur mount, ayrı kimlikle erişilen bir depo. Bu lab tek makinede olduğu için
o katman yok.

**Snapshot veri kaybına karşı korur, kötü niyetli silmeye karşı değil.** Bu
ayrımı bilmek, "yedeğimiz var" demekten daha değerli.

### Üç tuzak: üçü de bu labda yaşandı

**1. `path.repo` statik ayardır.** Çalışan kümeye API ile eklenemez, konteynerin
başlangıcında tanımlı olmalı. Bu yüzden `docker-compose.yml`'de.

**2. Volume root'a ait oluşur, ES uid 1000 ile çalışır.** İlk kurulumda depo
kaydı `access_denied` ile düşer. Script bunu tanıyıp komutu yazdırır:

```bash
docker run --rm -v siem-es-snapshots:/v alpine chown -R 1000:0 /v
```

**3. Politikayı silmek, ürettiği yedekleri öksüz bırakır.** SLM saklama görevi
yalnızca **kayıtlı** politikaların yedeklerini temizler. Bir katmanı `--disable`
ile kapatırsanız geride kalan yedekleri artık hiçbir şey silmez; süresiz durur
ve segmentlerini diskte tutmaya devam ederler. Kapatmadan önce `--list` ile
bakın, gerekmiyorsa elle silin. Bu labda haftalık katman doğrulandıktan sonra
test yedeği bilerek silindi.

---

## WAF: nginx + ModSecurity + OWASP CRS

Labdaki **tek gerçek saldırı kaynağı**. Diğerlerinde olaylar sentetik
üretilmişti; burada istek gerçekten geliyor, 931 CRS kuralı gerçekten
değerlendiriyor, gerçekten engelliyor. `rule.name` de uydurma değil, CRS'in
kendi kural adı.

```
istemci ──> WAF (siem-waf:8090) ──> webapp
              │
              └── JSON audit ──> waf-feed.py ──> Kafka ──> logs-waf-*
```

Arka uç host'a port açmıyor: dışarıdan tek giriş WAF üzerinden.

### Doğrulama

```
GET /                        -> 200   geçti
GET /index.html              -> 200   geçti
GET /?test=1                 -> 200   geçti
GET /?q=<script>             -> 403   ENGELLENDİ   XSS        puan 15
GET /?id=1' OR '1'='1        -> 403   ENGELLENDİ   SQLi       puan 5
GET /?f=../../etc/passwd     -> 403   ENGELLENDİ   RCE/LFI    puan 16
```

Normal trafik geçiyor, saldırı kanaryaları engelleniyor. Bu ayrım WAF'ın
çalıştığının kanıtıdır, sadece "kuruldu" demek yetmez.

### Ruleset tuning

Ayarlar `waf/tuning.conf` dosyasında. **CRS kural dosyaları düzenlenmez**,
güncellemede değişiklik kaybolur. CRS bunun için `REQUEST-900-...` adını
ayırmıştır; kurallardan (901+) önce yüklenir.

| Ayar | Değer | Anlamı |
|---|---|---|
| Paranoya seviyesi | 1 | En az yanlış pozitif. Üretimde de 1'den başlanır. |
| Anomali eşiği | 5 (in) / 4 (out) | Tek kritik eşleşme engellemeye yeter |

**Anomali puanı mantığı:** CRS her eşleşen kurala puan verir, toplam eşiği
geçince engeller. Tek bir kural tek başına engellemez, bu, yanlış pozitifi
azaltan bilinçli bir tasarım. Ölçülen puanlar: SQLi 5, XSS 15, RCE 16-30.

**Yanlış pozitifte kural kapatılmaz**, o URL/parametre için istisna yazılır:

```
SecRule REQUEST_URI "@beginsWith /api/rapor"   "id:900100,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:sorgu"
```

Kuralı tamamen kapatmak, o saldırı türüne karşı korumayı **bütün uygulama
için** kaldırmak demektir. Şablon `waf/tuning.conf` içinde duruyor.

### `MODSEC_RULE_ENGINE` neden açıkça yazılı

`DetectionOnly` yazılırsa WAF saldırıyı **görür, loglar ama engellemez**,
dışarıdan çalışıyor görünür. Keycloak'ın kapalı olay kaydıyla aynı tür sessiz
boşluk. Yeni bir uygulamada bilinçli olarak önce `DetectionOnly` ile izlenir,
yanlış pozitifler temizlenince `On`'a alınır.

### Ne loglanıyor, ne loglanmıyor

`MODSEC_AUDIT_ENGINE=RelevantOnly` → sadece 4xx/5xx (404 hariç). Yani bu kaynak
**geçen trafiği göstermez, güvenlik olayını gösterir.** "Kaç istek geldi"
sorusunun cevabı nginx erişim logunda.

### Kurallar

| Kural | Ne yapar |
|---|---|
| `waf-multi-vector-probe` | **Yeni.** Tek kaynak 3+ farklı saldırı sınıfı deniyorsa → tarama/araç |
| `web-attack-ips-signature` | `logs-waf-*` kapsama eklendi, FortiGate IPS ile aynı kural iki kaynağı da tarıyor |

`ddos-volumetric-flood` da WAF olaylarını eşliyordu ama **eklemedim**: WAF
engellemesi hacimsel saldırı değil. Ölçüp karar verdim.

**Doğrulandı:** 11 istek / 3 saldırı türü tek kaynaktan → alarm (`high`) →
Black Ticket ticket `e1898825`.

### Dashboard

**WAF - Web Uygulama Güvenliği**, 9 panel. İki soruyu ayrı tutuyor:

- **Güvenlik**: kim saldırıyor, neyi deniyor, engellendi mi
- **Tuning**: hangi kural çok tetikleniyor, gerçekten saldırı mı yakalıyor

İkincisi WAF işinin büyük kısmı. Kural setini kurmak bir günlük iş; yanlış
pozitifleri ayıklamak sürekli.

### Saldırı senaryoları: kendi korpusumuzla

`waf-attack.py` iki kaynaktan çalışır. `--demo` elle yazılmış 15 senaryoyu
gönderir (hızlı duman testi). Argümansız çalışınca **873 payload'luk gerçek bir
web-saldırı korpusunu** WAF'a sürer. Korpus laba kopyalandı
(`waf/payloads.csv`); asıl dosya salt-okunur dizinde durmaya devam ediyor,
`--file` ile başka bir CSV verilebilir. Hedef sabit `localhost:8090`, script
localhost dışına çevrilemez.

```bash
python scripts/waf-attack.py --demo             # 15 senaryo
python scripts/waf-attack.py                    # tüm korpus (873)
python scripts/waf-attack.py --category SSRF    # tek sınıf
python scripts/waf-attack.py --list-categories
```

Çıktı bir **kapsam raporu**: kategori kategori kaç istek engellendi. %82 genel
engelleme; ilginç olan geri kalanı, WAF'ın kör noktaları:

| Sınıf | Engelleme | Not |
|---|---|---|
| XSS, SQLi, LFI, XXE | %99–100 | CRS'in güçlü olduğu yer |
| Command Injection | %84 | çoğu yakalanıyor, uzun zincirler kaçıyor |
| SSRF, HTTP Header Inj. | %50–55 | paranoia level 1'in bilinen zayıflığı |
| NoSQL Injection | %23 | CRS bu sınıfta ince kalıyor |
| Mimikatz | %5 | **web saldırısı değil**: Windows aracı; WAF'ta karşılığı yok |

Bu tablo SIEM'de **görünmez**: WAF yalnızca engellediğini loglar
(`RelevantOnly`), geçeni değil. "Neyi kaçırdım" sorusunun cevabı bu tooldan ve
web sunucusu erişim logundan gelir, SIEM'den değil. Kör noktayı görmek için
saldırıyı ölçmek gerekiyor.

Bir ayrıntı: `waf.attack_type` alanı korpusun etiketini değil, **CRS'in kendi
sınıflandırmasını** taşır. Korpustaki "Reverse Shell", "Linux Recon" ve "Command
Injection" payload'ları SIEM'de tek başlık altında toplanır: `Remote Code
Execution`. SIEM, payload'un ne diye etiketlendiğini değil, WAF'ın ne sonuca
vardığını gösterir.

**Uçtan uca doğrulandı:** 873 istek → 718 engellendi → 608 denetim kaydı →
`logs-waf-*` (747 belge). Hepsi tek kaynaktan (172.18.0.1) ve 7 farklı saldırı
sınıfından geldiği için iki kural birden tetiklendi: `waf-multi-vector-probe` ve
`web-attack-ips-signature`. Anomali puanı 5–65, ortalama 13.

### Komutlar

```bash
python scripts/waf-feed.py --dry-run
python scripts/waf-feed.py --status
curl -s -o /dev/null -w "%{http_code}
" "http://localhost:8090/"
```

---

## 4. Dizin yapısı ve önemli dosya yolları

Tek kural: **kaynak versiyonlanır, üretilen versiyonlanmaz.** Bir dosyayı tek
komutla geri üretebiliyorsan depoya girmez.

```text
siem-lab/
├── docker-compose.yml                       # 10 servisin tamamı
├── .env / .env.example                      # GİZLİ değerler / paylaşılabilir şablon
├── .gitignore                               # neyin kaynak neyin çıktı olduğunun kaydı
├── README.md, KURALLAR.md                   # bu dosya + kural kataloğu
│
├── elasticsearch/config/                    # 6 dosya
│   ├── sources.conf                         # KAYNAK KAYIT DEFTERİ — indeks + saklama
│   ├── es-setup.sh                          # bootstrap: kullanıcı, rol, ILM, template
│   ├── ingest-pipeline-siem-enrich.json     # GeoIP + ASN zenginleştirme
│   ├── component-template-*.json            # ortak ECS eşlemeleri / shard ayarları
│   └── slm/{gunluk,haftalik,aylik}.json     # yedek katmanları, kod olarak
│
├── logstash/                                # pipelines.yml + logstash.conf
├── fluent-bit/                              # uç nokta ajanı örneği
├── kafka/config/                            # (env değişkenleriyle yapılandırılır)
│
├── detection/                    25 kural   # tespit kuralları, JSON olarak
├── rbac/                                    # ROLLER.md + roles/ (6 rol)
├── dashboards/                    7 pano    # 70 panel + exported/ (NDJSON)
├── waf/                                     # tuning.conf + payloads.csv (873 payload)
│
├── scripts/                      16 py, 8 ps1, 7 cmd
│   ├── *-feed.py                            # kaynak → ECS → Kafka besleyiciler
│   ├── alert-forwarder.py / alert-mail.py   # alarm → ticket / alarm → e-posta
│   ├── build-dashboards.py                  # panoları üretir, doğrular, yükler
│   ├── split-indices.py                     # indeks platformu: şablon, ILM, saklama
│   ├── backup.py                            # snapshot katmanları + geri yükleme tatbikatı
│   ├── waf-attack.py                        # WAF kapsam ölçümü
│   └── siem-*.cmd                           # zamanlanmış görev sarmalayıcıları
│
├── tools/                         3 ps1     # tek seferlik veri hazırlık betikleri
│
├── var/                                     # ÜRETİLEN — .gitignore'da
│   ├── state/                    6 dosya    # besleyici checkpoint'leri
│   └── log/                      7 dosya    # zamanlanmış görev çıktıları
│
├── daily-logs/ attack-logs/                 # ÜRETİLEN log verisi (~20 MB)
└── all_logs.csv, all_logs_shifted_*.jsonl   # ham veri girdisi (~4 MB)
```

### `var/` neden ayrı

Checkpoint dosyaları ve çalışma logları önce `dashboards/` altında duruyordu.
İlk besleyici oraya yazmıştı çünkü klasör zaten vardı; sonraki beşi onu
kopyaladı. Sonunda `dashboards/` üç işi birden yapar oldu: pano tanımları,
checkpoint'ler ve loglar. Altıncı state dosyası ise `daily-logs/` altına
düşmüştü, yani iki ayrı gelenek.

`var/` tek bir ayrımı görünür kılıyor: **kaynak mı, çalışırken mi oluştu.**

Checkpoint'i versiyonlamak ayrıca zararlıdır: depoyu klonlayan kişi *başkasının*
ilerleme noktasını devralır ve aradaki olaylar hiç işlenmez.

---

## 5. Kurulum

### Gereksinimler

- Docker Desktop (WSL2 backend) veya Docker Engine + Compose v2
- En az **8 GB** Docker'a ayrılmış RAM (bu lab ~6 GB kullanır)
- ~10 GB boş disk

### Adımlar

```bash
cd siem-lab
```

`.env` dosyasını açın ve **`SIEM_HOST`** değerini kendi makinenizin LAN IP'si ile
değiştirin (Fluent Bit ajanları bu adrese bağlanacak):

```bash
SIEM_HOST=192.168.1.100
```

> `.env` içindeki parolalar kurulum sırasında rastgele üretildi.
> Sıfırdan kuruyorsanız `.env.example` dosyasını `.env` olarak kopyalayıp
> `CHANGE_ME_*` alanlarını kendi güçlü değerlerinizle doldurun.
> `KIBANA_*_KEY` değerleri **en az 32 karakter** olmalıdır.

---

## 6. Stack'i başlatma / durdurma

> Makine yeniden başladıktan sonra ne yapmanız gerektiği için bkz.
> [Bölüm 18, Sunucu kapandıktan sonra yeniden başlatma](#18-sunucu-kapandıktan-sonra-yeniden-başlatma).

**Tüm stack'i başlat:**

```bash
docker compose up -d
```

**Plan'daki artımlı sırayla başlat (önerilen, hata ayıklaması kolay):**

```bash
docker compose up -d kafka
```

```bash
docker compose up -d elasticsearch
```

```bash
docker compose up -d logstash kibana
```

**Durum:**

```bash
docker compose ps
```

**Durdur (veriyi koru):**

```bash
docker compose stop
```

**Kaldır (container'ları sil, volume'ler kalır):**

```bash
docker compose down
```

**Her şeyi sil (⚠️ tüm loglar gider):**

```bash
docker compose down -v
```

---

## 7. Sağlık kontrolü

**Otomatik (tüm katmanları veri akışıyla birlikte doğrular):**

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\health-check.ps1
```

Linux/macOS için:

```bash
./scripts/health-check.sh
```

**Manuel: container healthcheck durumları:**

```bash
docker compose ps --format "table {{.Name}}\t{{.Service}}\t{{.Status}}"
```

> **Önemli:** "container ayakta" başarı demek DEĞİLDİR. Başarı,
> bir olayın boru hattının tamamını geçip Kibana'da aranabilir olmasıdır.

---

## 8. Log görüntüleme

```bash
docker compose logs -f
```

```bash
docker compose logs -f logstash
```

```bash
docker compose logs --tail=100 elasticsearch
```

```bash
docker compose logs kafka-topic-init
```

```bash
docker compose logs es-setup
```

---

## 9. Kafka topic bilgisi

**Topic listesi:**

```bash
docker exec siem-kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server siem-kafka:29092 --list
```

**Topic detayı:**

```bash
docker exec siem-kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server siem-kafka:29092 --describe --topic security-events
```

**Topic'e kaç olay yazıldı (offset):**

```bash
docker exec siem-kafka /opt/kafka/bin/kafka-get-offsets.sh --bootstrap-server siem-kafka:29092 --topic security-events
```

**Logstash ne kadar geride (LAG)? en kritik metrik:**

```bash
docker exec siem-kafka /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server siem-kafka:29092 --describe --group logstash-siem
```

`LAG` sürekli büyüyorsa Logstash olayları yetiştiremiyordur.

**Topic'i canlı izle (ham veri):**

```bash
docker exec -it siem-kafka /opt/kafka/bin/kafka-console-consumer.sh --bootstrap-server siem-kafka:29092 --topic security-events --from-beginning --max-messages 10
```

---

## 10. Elasticsearch doğrulama

`.env` içindeki `ELASTIC_PASSWORD` değerini kullanın.

**Cluster sağlığı:**

```bash
curl -u elastic:PAROLA http://localhost:9200/_cluster/health?pretty
```

**Data stream var mı:**

```bash
curl -u elastic:PAROLA "http://localhost:9200/_data_stream/logs-security-*?pretty"
```

**Kaç olay indekslendi:**

```bash
curl -u elastic:PAROLA "http://localhost:9200/logs-security-*/_count?pretty"
```

**Son 3 olayı gör (ECS alanları doğru mu?):**

```bash
curl -u elastic:PAROLA "http://localhost:9200/logs-security-*/_search?size=3&sort=@timestamp:desc&pretty"
```

**Alan eşlemesi doğru mu (`source.ip` gerçekten `ip` tipinde mi?):**

```bash
curl -u elastic:PAROLA "http://localhost:9200/logs-security-*/_mapping/field/source.ip?pretty"
```

---

## 11. Kibana erişimi ve Data View

**Adres:** <http://localhost:5601>
**Kullanıcı:** `elastic`
**Parola:** `.env` → `ELASTIC_PASSWORD`

### Data View oluşturma (otomatik)

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\create-data-view.ps1
```

### Data View oluşturma (elle)

1. Kibana → ☰ → **Stack Management** → **Data Views**
2. **Create data view**
3. `Name`: `SIEM - Security Events`
4. `Index pattern`: `logs-security-*`
5. `Timestamp field`: `@timestamp`
6. **Save data view to Kibana**

Ardından ☰ → **Discover** → sol üstten bu data view'ı seçin.
Zaman aralığını **Last 15 minutes** yapın.

---

## 12. Fluent Bit örneği (uç noktalar için)

> ⚠️ **Fluent Bit bu Compose stack'inin parçası DEĞİLDİR.**
> Log üreten her makineye (Windows istemci, Linux sunucu, firewall...) ayrı kurulur.
> Bu proje hiçbir cihaza otomatik Fluent Bit kurmaz.

Örnek konfigürasyon: [`fluent-bit/fluent-bit.conf`](fluent-bit/fluent-bit.conf)

**Zorunlu değişiklik**: `[OUTPUT]` bloğundaki `SIEM_HOST` yazan yeri
SIEM lab'i barındıran makinenin IP/DNS adıyla değiştirin:

```ini
[OUTPUT]
    Name     kafka
    Match    security.*
    Brokers  192.168.1.100:9092      # <-- SIEM_HOST buraya
    Topics   security-events
    Format   json
```

### Kurulum (uç noktada)

- Linux: <https://docs.fluentbit.io/manual/installation/linux>
- Windows: <https://docs.fluentbit.io/manual/installation/windows>

Konfigürasyonu kopyalayıp servisi başlatın:

```bash
fluent-bit -c /etc/fluent-bit/fluent-bit.conf
```

### Konfigürasyonu göndermeden önce doğrulayın

Fluent Bit'i uç noktaya kurmadan önce config'in sözdizimini Docker ile test edebilirsiniz
(hiçbir şey göndermez, sadece parse eder):

```bash
docker run --rm -v "${PWD}/fluent-bit:/cfg:ro" fluent/fluent-bit:3.2.10 /fluent-bit/bin/fluent-bit --dry-run -c /cfg/fluent-bit.conf
```

Beklenen çıktı: `configuration test is successful`

### Bağlantı ön kontrolü

Uç noktadan SIEM host'un 9092 portuna erişilebildiğini doğrulayın:

```bash
nc -zv 192.168.1.100 9092
```

Windows uç noktadan:

```powershell
Test-NetConnection 192.168.1.100 -Port 9092
```

> **Kafka `advertised.listeners` tuzağı:** Kafka istemciye "bana şu adresten bağlan"
> der. Bu yüzden `.env` içindeki `SIEM_HOST` **uç noktanın erişebildiği** bir adres
> olmalıdır. `localhost` yazarsanız uzak ajanlar kendi kendilerine bağlanmaya çalışır.

---

## 13. Uçtan uca test

Hiçbir bileşen atlanmaz: `Producer → Kafka → Logstash → Elasticsearch → Kibana`

**1) Sentetik olayı gönder:**

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\send-test-event.ps1
```

Gönderilen olay:

```json
{
  "timestamp": "2026-09-04T12:00:00Z",
  "hostname": "test-workstation",
  "username": "test-user",
  "src_ip": "192.168.1.50",
  "event_type": "failed_login",
  "action": "failure"
}
```

**2) Kafka'ya ulaştı mı:**

```bash
docker exec siem-kafka /opt/kafka/bin/kafka-get-offsets.sh --bootstrap-server siem-kafka:29092 --topic security-events
```

**3) Logstash işledi mi:**

```bash
docker exec siem-logstash curl -s http://localhost:9600/_node/stats/pipelines/security
```

**4) Elasticsearch'e yazıldı mı:**

```bash
curl -u elastic:PAROLA "http://localhost:9200/logs-security-*/_search?size=1&sort=@timestamp:desc&pretty"
```

**5) Beklenen ECS dönüşümü:**

| Ham alan | ECS alanı | Örnek değer |
|---|---|---|
| `hostname` | `host.name` | `test-workstation` |
| `username` | `user.name` | `test-user` |
| `src_ip` | `source.ip` | `192.168.1.50` |
| `dst_ip` | `destination.ip` | yok |
| `action` | `event.action` | `failure` |
| `event_type` | `event.code` | `failed_login` |
| `timestamp` | `@timestamp` | `2026-09-04T12:00:00.000Z` |
| *(türetilen)* | `event.outcome` | `failure` |
| *(türetilen)* | `event.category` | `authentication` |

**6) Kibana'da gör:** Discover → `SIEM - Security Events` → son 15 dakika.

---

## 14. Temel tespit senaryosu (brute force)

> **Kendi kurallarini yazmak icin:** [KURALLAR.md](KURALLAR.md), GUI'de adim adim kural
> olusturma, esik secme yontemi, bu labdaki veriye gore yazilmis 7 alistirma kurali ve
> kuralin gercekten atesledigini gormek icin senaryo tekrar oynatma.
>
> ```powershell
> .\scripts\replay-scenario.ps1 -List                # senaryolari listele
> .\scripts\replay-scenario.ps1 -Scenario arp-spoof  # olaylari SU ANA tasi ve gonder
> ```

Asagidaki brute force senaryosu hazir gelen ornektir; KURALLAR.md ise kuralin
kendisini yazmayi ogretir.

```text
Aynı kullanıcı
   +
10 başarısız giriş olayı
   +
5 dakika içinde
   =
Possible Brute Force   (MITRE ATT&CK T1110)
```

**Kuralı yükle:**

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\create-detection-rule.ps1
```

**Senaryoyu tetikle (12 başarısız + 1 başarılı giriş üretir):**

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\simulate-brute-force.ps1
```

**Alarmı gör:** Kibana → ☰ → **Stack Management** → **Rules** →
*SIEM Lab - Possible Brute Force*

Kural mantığı ([`detection/brute-force-rule.json`](detection/brute-force-rule.json)):

- **Sorgu:** `event.category: authentication AND event.outcome: failure`
- **Gruplama:** `user.name` (top 20)
- **Pencere:** 5 dakika
- **Eşik:** `>= 10`
- **Çalışma sıklığı:** 1 dakika

> Başarılı giriş olayı bilinçli olarak gönderilir, kural onu **saymamalıdır**.
> Bu, kuralın yanlış pozitif üretmediğinin kontrol testidir.

---

### Bildirim (Actions): lisans sınırı

Kural şu an `Actions: No actions` ile çalışıyor: tetikleniyor, alarm Kibana'da
görünüyor, ama hiçbir yere bildirim gitmiyor. Bu bilinçli bir tercih değil,
**lisans sınırı**: Kibana'da bildirim connector'larının çoğu Basic'te kapalıdır:

```text
Connector tipi   Basic'te   Gerekli lisans
.index           AÇIK       basic
.server-log      AÇIK       basic
.email           kapalı     gold
.webhook         kapalı     gold
.slack           kapalı     gold
```

Kontrol etmek için:

```bash
curl -s -u elastic:PAROLA http://localhost:5601/api/actions/connector_types | grep -o '"id":"[^"]*","name":"[^"]*","enabled":[a-z]*'
```

**Bildirim eklemek isterseniz üç seçenek var:**

| Yol | Ne değişir | Bedeli |
|---|---|---|
| `POST /_license/start_trial` | 30 gün Platinum → Email/Webhook/Slack açılır | Trial bir cluster'da **yalnızca bir kez** başlatılabilir; süresi dolunca connector'lar sessizce durur |
| `.index` connector | Alarmlar ayrı bir indekse yazılır, dashboard'lanabilir | Harici bildirim yok |
| Harici bildirici servis | `.alerts-stack.alerts-default` indeksi izlenip SMTP/webhook ile gönderilir | Konfigürasyon yerine özel kod |

> Gmail kullanacaksanız: Kibana'nın **Email** connector'ı gerekir (Webhook değil,
> Gmail'in HTTP endpoint'i yoktur). Gmail 2FA açık olmadan App Password vermez ve
> normal hesap parolası SMTP'de çalışmaz.

---

## 15. Güvenlik notları: LAB vs ÜRETİM

Bu lab'da bilinçli olarak basitleştirilen noktalar ve üretimde ne yapılması gerektiği:

| Konu | Bu lab'da | Üretimde olması gereken |
|---|---|---|
| **Elasticsearch TLS** | Kapalı (düz HTTP) | Sertifika ile HTTPS + transport TLS zorunlu |
| **Kimlik doğrulama** | Açık (basic auth) ✅ | Açık + SSO/OIDC, API key rotasyonu |
| **Kafka güvenliği** | `PLAINTEXT`, kimlik doğrulama yok | `SASL_SSL` + ACL; her ajan için ayrı kimlik |
| **Kafka portu** | LAN'a açık (9092) | Yalnızca ajan subnet'ine izin veren firewall kuralı |
| **ES portu 9200** | Host'a açık | Kapalı; sadece Kibana ve Logstash erişir |
| **Parolalar** | `.env` dosyasında | Secret manager (Vault, Docker/K8s secrets) |
| **Küme boyutu** | Tek düğüm ES + tek broker | ES ≥3 düğüm, Kafka ≥3 broker |
| **Replica** | `0` | `≥1` (veri kaybı koruması) |
| **Yedekleme** | Yok | Snapshot deposu + GFS katmanları + geri yükleme tatbikatı |
| **Logstash yetkisi** | `siem_writer` rolü ✅ | Aynı yaklaşım; ek olarak alan/doküman seviyesi güvenlik |
| **Log bütünlüğü** | Yok | İmzalı/WORM arşiv (adli delil zinciri) |

**Bu lab'ı doğrudan internete açmayın.** `SIEM_HOST` yerel ağ adresi olmalıdır.

---

## 16. Kurulum sırasında karşılaşılan gerçek hatalar ve çözümleri

Bu bölüm, lab'ı kurarken **fiilen karşılaşılan** dört hatayı ve kök nedenlerini kaydeder.
Aynı hataları tekrar yaşarsanız çözüm burada.

### 16.1 Kafka açılmıyor: `advertised.listeners cannot use the nonroutable meta-address 0.0.0.0`

**Belirti:** `siem-kafka` sürekli yeniden başlıyor, `RestartCount` artıyor, broker hiç açılmıyor.

**Kök neden:** KRaft kombine modda (`process.roles=broker,controller`) Kafka 3.9,
**controller** listener'ını da "advertised" kabul eder. `CONTROLLER://0.0.0.0:9093`
routable olmadığı için config doğrulaması reddeder. Hata `StorageTool` (format)
aşamasında, broker daha açılmadan atılır, bu yüzden log'da broker satırı hiç görünmez.

**Çözüm:** Controller'ı container'ın kendi hostname'ine bağlayın:

```text
KAFKA_LISTENERS: INTERNAL://0.0.0.0:29092,EXTERNAL://0.0.0.0:9092,CONTROLLER://siem-kafka:9093
```

INTERNAL/EXTERNAL `0.0.0.0`'da kalabilir, çünkü `advertised.listeners` içinde
onlar için açıkça routable adres veriliyor.

### 16.2 `Could not find or load main class kafka.tools.GetOffsetShell`

**Kök neden:** Kafka 3.9'da araç sınıfları `kafka.tools.*` → `org.apache.kafka.tools.*`
paketine taşındı ve `kafka-get-offsets.sh` sarmalayıcı script'i eklendi.

**Çözüm: eski komut yerine:**

```bash
docker exec siem-kafka /opt/kafka/bin/kafka-get-offsets.sh --bootstrap-server siem-kafka:29092 --topic security-events
```

### 16.3 `message` alanının başında `ï»¿` (BOM) çöp karakteri

**Kök neden:** Windows PowerShell 5.1, native bir programa (`docker exec -i`) pipe
ederken çıktının başına U+FEFF **byte order mark** koyar. JSON ayrıştırıcı bunu tolere
etti ama `message` ve `event.original` alanlarında çöp karakter olarak kaldı.

**İki katmanlı çözüm uygulandı:**

**1) Kaynakta**: üretici script'lerde çıktı kodlaması BOM'suz UTF-8'e sabitlendi:

```powershell
$OutputEncoding           = New-Object System.Text.UTF8Encoding $false
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
```

**2) Pipeline'da savunma amaçlı**: Logstash `message` ve `event.original` alanlarından
baştaki BOM'u temizler. Windows uç noktalarından gelen loglarda bu yaygın olduğu için
kaynak düzeltilse bile bu koruma kalmalıdır.

> ⚠️ Logstash config'inde bu iş için `\x{FEFF}` **yazmayın**: JRuby/Onigmo
> `RegexpError: invalid hex escape` verir ve **pipeline tamamen çöker**
> (`Pipeline terminated`, olay işlenmez). Doğru sözdizimi `\uFEFF`'tir.

### 16.4 Git Bash'te `docker exec` yolları bozuluyor

**Belirti:**

```text
exec: "C:/Program Files/Git/opt/kafka/bin/kafka-topics.sh": no such file or directory
```

**Kök neden:** MSYS2/Git Bash, `/` ile başlayan argümanları otomatik olarak Windows
yollarına çevirir; `/opt/kafka/...` container yolu host yoluna dönüşür.

**Çözüm:** Git Bash kullanıyorsanız yol dönüşümünü kapatın:

```bash
export MSYS_NO_PATHCONV=1
```

PowerShell veya CMD'de bu sorun oluşmaz, README'deki komutlar PowerShell'de
olduğu gibi çalışır.

---

## 17. Sorun giderme

### Elasticsearch başlamıyor / sürekli yeniden başlıyor

```bash
docker compose logs elasticsearch | tail -50
```

- `max virtual memory areas vm.max_map_count [65530] is too low` →
  Docker Desktop (WSL2) için:

  ```bash
  wsl -d docker-desktop sysctl -w vm.max_map_count=262144
  ```

- `bootstrap check failure ... memory locking` → `docker-compose.yml` içindeki
  `bootstrap.memory_lock` değerini `"false"` yapın.
- Yeterli RAM yoksa `.env` içinde `ES_JAVA_OPTS=-Xms1g -Xmx1g` yapın.

### Kafka `Cluster ID mismatch` hatası

Volume'da eski bir cluster kimliği kalmış demektir:

```bash
docker compose down
```

```bash
docker volume rm siem-kafka-data
```

⚠️ Bu, Kafka'daki tamponlanmış olayları siler. Yalnızca lab'da yapın.

### Fluent Bit bağlanamıyor / uzaktan olay gelmiyor

1. `.env` içindeki `SIEM_HOST` doğru LAN IP mi?
2. Windows Firewall 9092 portuna izin veriyor mu?
3. Kafka'nın ne duyurduğunu kontrol edin:

   ```bash
   docker exec siem-kafka /opt/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server siem-kafka:29092
   ```

4. `SIEM_HOST` değiştiyse Kafka'yı yeniden yaratın:

   ```bash
   docker compose up -d --force-recreate kafka
   ```

### Kafka'ya veri geliyor ama Elasticsearch'te yok

```bash
docker compose logs -f logstash
```

- `_siem_invalid_json` etiketi → gönderilen veri geçerli JSON değil.
- ES 403/401 → `es-setup` başarısız olmuş olabilir:

  ```bash
  docker compose logs es-setup
  ```

  ```bash
  docker compose up es-setup
  ```

- Consumer LAG büyüyor → `pipelines.yml` içinde `pipeline.workers` artırın.
- Reddedilen olaylar DLQ'ya düşer:

  ```bash
  docker exec siem-logstash ls -la /usr/share/logstash/data/dead_letter_queue/security
  ```

### Kibana "Kibana server is not ready yet"

```bash
docker compose logs kibana | tail -30
```

- `authentication failure` → `kibana_system` parolası uyuşmuyor:

  ```bash
  docker compose up es-setup
  ```

  ```bash
  docker compose restart kibana
  ```

- Kibana ilk açılışta 1–2 dakika sürebilir; sabırlı olun.

### Discover'da olay görünmüyor

1. Zaman aralığı doğru mu? (**Last 15 minutes** deneyin)
2. Data View `logs-security-*` ve time field `@timestamp` mi?
3. Veri gerçekten var mı:

   ```bash
   curl -u elastic:PAROLA "http://localhost:9200/logs-security-*/_count?pretty"
   ```

### Port zaten kullanımda

```bash
netstat -ano | findstr ":9092 :9200 :5601"
```

Çakışma varsa `.env` içindeki `KAFKA_EXTERNAL_PORT` / `ES_PORT` / `KIBANA_PORT`
değerlerini değiştirin.

### Her şeyi sıfırdan kur

```bash
docker compose down -v
```

```bash
docker compose up -d
```

---

## 18. Sunucu kapandıktan sonra yeniden başlatma

Makine yeniden başladı, Docker Desktop kapandı ya da motor kendini yeniden
başlattı, SIEM nasıl geri gelir?

### 18.1 Kısa cevap: `docker compose up -d`

Servisler `restart: unless-stopped` politikasıyla tanımlı, ama **buna güvenmeyin.**
Bu lab'da fiilen yaşandı: Docker Desktop motoru yeniden başladı, container'lar
`SIGTERM` ile temiz kapandı, daemon geri geldi, ve container'lar **kendiliğinden
ayağa kalkmadı**:

```text
$ docker ps -a --filter name=siem
siem-kafka           Exited (143)   <- SIGTERM, temiz kapanis
siem-elasticsearch   Exited (143)
siem-logstash        Exited (0)
siem-kibana          Exited (0)

$ docker info --format "Running={{.ContainersRunning}} Stopped={{.ContainersStopped}}"
Running=0 Stopped=6          <- daemon AYAKTA, container'lar YOK
```

Sebebi: Docker Desktop kapanırken container'ları `stop` eder. Docker bunu
"kullanıcı bilerek durdurdu" olarak kaydeder ve `unless-stopped` politikası,
adının söylediği gibi, durdurulmuş container'ı yeniden başlatmaz.

Dolayısıyla yeniden başlatma sonrası **tek güvenilir adım** budur:

```bash
cd <PROJE_DIZINI>/siem-lab
```

```bash
docker compose up -d
```

Bu komut zararsızdır: zaten çalışan servislere dokunmaz, yalnızca eksik olanları
kaldırır. Emin değilseniz çekinmeden çalıştırın.

### 18.2 Önce Docker Desktop ayakta mı?

```bash
docker info --format 'ServerVersion={{.ServerVersion}} Running={{.ContainersRunning}}'
```

`failed to connect to the docker API` hatası alıyorsanız Docker Desktop kapalıdır.
Başlatın (bu makinedeki kurulum yolu):

```powershell
Start-Process 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
```

WSL2 motoru açılırken **30-90 saniye** sürer. Yukarıdaki `docker info` komutu
sürüm numarası dönene kadar bekleyin, sonra [18.1](#181-kısa-cevap-docker-compose-up--d)
adımına geçin.

> Docker Desktop bu makinede Windows oturum açılışına kayıtlı
> (`HKCU\...\CurrentVersion\Run` → `Docker Desktop`), yani yeniden başlatma
> sonrası genelde kendisi açılır. Yine de container'ları siz kaldırmalısınız.

### 18.3 Başlatma sırası: elle yönetmeye gerek yok

Compose bağımlılıkları kendisi çözer, `sleep` beklemesi gerekmez:

```text
kafka (healthy)          -> kafka-topic-init (exit 0) -.
elasticsearch (healthy)  -> es-setup         (exit 0) -+-> logstash
                                                       '-> kibana
```

`kafka-topic-init` ve `es-setup` her açılışta yeniden çalışır; ikisi de
**idempotent**tir: var olan topic'e, kullanıcıya veya template'e dokunmazlar.

Bir şeyler ters giderse Plan'daki artımlı sırayla açıp her adımı ayrı doğrulayın:

```bash
docker compose up -d kafka
```

```bash
docker compose up -d elasticsearch
```

```bash
docker compose up -d logstash kibana
```

### 18.4 Hazır olduğunu doğrulama

Kibana en yavaş açılan servistir (1-2 dk). Durumu görmek için:

```bash
docker compose ps
```

Beklemeyi otomatikleştirmek isterseniz (PowerShell):

```powershell
while ((docker inspect -f '{{.State.Health.Status}}' siem-kibana) -ne 'healthy') { Start-Sleep 5 }
```

Dördü de `(healthy)` olduktan sonra **veri akışını** doğrulayın, container
durumuna bakmak yetmez:

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\health-check.ps1
```

Beklenen özet:

```text
Service       Status Port                    Input         Output        Health
------------- ------ ----------------------- ------------- ------------- ------
Kafka         UP     9092 (LAN) / 29092 (ic) Fluent Bit    Logstash      OK
Elasticsearch UP     9200                    Logstash      Kibana        OK
Logstash      UP     9600 (sadece ic ag)     Kafka         Elasticsearch OK
Kibana        UP     5601                    Elasticsearch SOC Analyst   OK
```

Boru hattının uçtan uca çalıştığından emin olmak için bir test olayı gönderin:

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\send-test-event.ps1
```

### 18.5 Veriler kayboldu mu? Hayır.

Tüm kalıcı veri named volume'lerde durur; `stop`, `down` ve makine yeniden
başlatması bunlara dokunmaz. Yukarıdaki beklenmedik kapanmadan **sonra** ölçüldü:

```text
ES doküman sayısı  : 33   (kapanmadan önce de 33)
Kafka consumer LAG : 0    (offset'ler korundu)
Data View + kural  : korundu
```

| Volume | İçerik |
|---|---|
| `siem-es-data` | İndekslenmiş olaylar, index template, ILM, kullanıcı/roller |
| `siem-kafka-data` | Topic'ler, tamponlanmış olaylar, consumer offset'leri |
| `siem-kibana-data` | Data View'lar, alerting kuralları, dashboard'lar |
| `siem-logstash-data` | Persisted queue + dead letter queue |

```bash
docker volume ls --filter name=siem
```

Logstash yeniden başladığında Kafka consumer offset'inden devam eder; kapalıyken
gelen olaylar Kafka'da beklemiş olur ve sırayla işlenir. **Kayıp olmaz**,
Kafka'nın tampon olmasının sebebi tam olarak budur.

Veriyi **yalnızca** şu komut siler:

```bash
docker compose down -v
```

### 18.6 ⚠️ IP değiştiyse: Kafka `advertised.listeners` düzeltmesi

Yeniden başlatma sonrası **sessizce** bozulan tek şey budur: Kibana ve yerel
testler çalışmaya devam eder, ama **LAN'daki Fluent Bit ajanları log gönderemez.**

Sebebi: makine DHCP ile IP alıyorsa yeniden başlatma sonrası IP değişebilir.
Kafka ise `.env` içindeki `SIEM_HOST` değerini istemcilere "bana buradan bağlan"
diye duyurur. Değer eskiyse uzak ajanlar var olmayan bir adrese bağlanır.

Makinenin güncel IP'si:

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.PrefixOrigin -eq 'Dhcp' -and $_.IPAddress -notlike '169.254.*' } | Select-Object IPAddress, InterfaceAlias
```

`.env` içindeki değer:

```powershell
Select-String -Path .env -Pattern '^SIEM_HOST='
```

Farklıysa `.env` dosyasındaki `SIEM_HOST` satırını yeni IP ile güncelleyin, sonra
**yalnızca Kafka'yı** yeniden yaratın, diğer servislere dokunulmaz, veri kaybı olmaz:

```bash
docker compose up -d --force-recreate kafka
```

Doğrulayın:

```bash
docker exec siem-kafka /opt/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server siem-kafka:29092
```

> Kalıcı çözüm: router'da bu makineye **DHCP rezervasyonu** tanımlayın ya da
> `SIEM_HOST` değerine IP yerine bir DNS adı yazın.

### 18.7 Yeniden başlatma sonrası tipik durumlar

| Belirti | Sebep | Ne yapmalı |
|---|---|---|
| Container'lar yok, daemon ayakta | Docker Desktop kapanırken `stop` etti; `unless-stopped` geri getirmez | `docker compose up -d` |
| `Kibana server is not ready yet` | Kibana Elasticsearch'ten önce hazır oldu | 1-2 dk bekleyin; geçmezse `docker compose restart kibana` |
| Cluster **yellow**, ama `logs-security-*` green | Kibana'da Security uygulaması açılınca oluşan `.lists-default`, `.items-default`, `.asset-criticality` indeksleri `replicas:1` ile yaratılır; tek düğümde replica atanamaz | Zararsızdır, veri akışını etkilemez. Green isterseniz: `PUT /.lists-default,.items-default,.asset-criticality*/_settings` → `{"index.number_of_replicas":0}` |
| Elasticsearch açılmıyor, `vm.max_map_count` | WSL2 çekirdek parametresi sıfırlandı | `wsl -d docker-desktop sysctl -w vm.max_map_count=262144` |
| Consumer LAG yüksek | Logstash kapalıyken olay birikmiş | Normaldir, kendiliğinden düşer. Düşmüyorsa `docker compose logs -f logstash` |
| Uzak ajanlardan log gelmiyor | `SIEM_HOST` eskimiş **veya** Windows Firewall 9092'yi kapatmış | Önce [18.6](#186--ip-değiştiyse-kafka-advertisedlisteners-düzeltmesi), sonra `Test-NetConnection <IP> -Port 9092` |
| Kafka `Cluster ID mismatch` | `.env` içindeki `KAFKA_CLUSTER_ID` volume'dakiyle uyuşmuyor | Değeri değiştirmeyin; değiştirdiyseniz eskiye döndürün, bkz. [Bölüm 17](#17-sorun-giderme) |

### 18.8 Özet: kopyala/yapıştır

```bash
cd <PROJE_DIZINI>/siem-lab
```

```bash
docker compose up -d
```

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\health-check.ps1
```

Kibana: <http://localhost:5601>, kullanıcı `elastic`, parola `.env` içindeki
`ELASTIC_PASSWORD`. Discover'da veri görmüyorsanız zaman aralığını genişletin
(varsayılan **Last 15 minutes**).

---

## Lisans / Kapsam

Bu laboratuvar **eğitim ve test** amaçlıdır. Üretim ortamında kullanmadan önce
[Bölüm 15](#15-güvenlik-notları-lab-vs-üretim) tablosundaki maddelerin tamamı
ele alınmalıdır.
