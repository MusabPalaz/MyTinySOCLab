# MyTinySOCLab

**Türkçe** | [English](README.en.md)

**Açık kaynak araçlarla kurulmuş küçük bir SOC laboratuvarı**

Bu repo, tek bir bilgisayarda sıfırdan kurduğum ve uçtan uca çalışan bir
güvenlik izleme laboratuvarının hikâyesi. Bir Security Operations Center'ın
(SOC) arkasında neler döndüğünü kendi ellerimle kurarak öğrenmek istedim:
loglar nereden gelir, nasıl tek bir formata normalize edilir, bir saldırı nasıl
yakalanır, alert doğru kişiye nasıl ulaşır?

Altyapıda kullandığım her araç açık kaynak. Ticari bir lisansa hiç ihtiyaç
duymadım.

![SOC Overview dashboard](docs/img/soc-overview.png)

## Bu laboratuvarda neler var?

| | |
|---|---|
| Search ve storage | Elasticsearch 8.17 ve Kibana |
| Log pipeline | Apache Kafka, Logstash, Fluent Bit |
| Log source | 9 ayrı kaynak, her biri kendi index'inde |
| Detection | 25 detection rule, 42 MITRE ATT&CK technique, 11 tactic |
| Dashboard | 7 dashboard, toplam 70 panel |
| Identity | Keycloak ile Single Sign-On (SSO) ve 6 RBAC rolü |
| WAF | nginx, ModSecurity ve OWASP Core Rule Set |
| Case management | [BlackTicket](https://github.com/MusabPalaz/BlackTicket) (kendi ürünüm) entegrasyonu ve digest e-posta |
| Log generation | BlackEngine (kendi ürünüm) ile sentetik loglar ve saldırı senaryoları |

Bir şeyi kurmakla yetinmedim, her adımda **ölçtüm**. Bu belgede gördüğün her
sayı sistemden çekildi.

## Laboratuvardaki kendi araçlarım

Laboratuvarın iki ucunda kendi geliştirdiğim iki araç çalışıyor: biri logları
üretiyor, diğeri alert'leri case'e dönüştürüyor.

**[BlackTicket](https://github.com/MusabPalaz/BlackTicket)** bir SOC case
management ve IOC correlation platformu. Analist üzerinde çalıştığı olayları
case olarak kaydediyor. Girilen her observable (IP, hash, domain, e-posta) tek
bir kez tutuluyor ve aynı indicator başka bir case'te göründüğü anda iki case
otomatik olarak birbirine bağlanıyor. Tasarım hedefi, TheHive'ın işe yarayan
çekirdeğini kurulum ve kullanım yükü olmadan sunmak. Bu laboratuvarda SIEM'in
ürettiği her alert BlackTicket'ın Alert Queue'suna düşüyor, analist case'i
oradan açıyor. Analistler BlackTicket'a Keycloak üzerinden SSO ile giriş
yapıyor. Nasıl çalıştığını aşağıda,
[Alert'ten case'e](#alertten-casee-blackticketta-inceleme) bölümünde ekran
görüntüleriyle gösterdim.

**BlackEngine** gerçekçi sentetik loglar ve saldırı senaryoları üreten log
motorum. FortiGate, Windows ve Sysmon, Linux, DNS ve Squid logları onun
çıktısı. Her saldırı senaryosu, hangi event'in saldırıya ait olduğunu gösteren
bir ground truth kaydıyla birlikte geliyor. Bu sayede bir detection rule'un
neyi yakaladığını ve neyi kaçırdığını tahmin etmek yerine ölçebildim.

## Başta koyduğumuz hedefler

Kuruluma başlamadan önce kendime şu soruları sordum ve her birini bir hedefe
dönüştürdüm:

1. **Logları güvenle toplamak.** Bir sunucu yeniden başlasa bile hiçbir log
   kaybolmasın.
2. **Her şeyi ortak bir dile çevirmek.** Firewall, Windows ve DNS logları
   aynı field adlarıyla konuşsun.
3. **Kaynakları birbirinden ayırmak.** Her log türü kendi index'inde dursun,
   kendi retention süresiyle saklansın.
4. **Logları anlamlı hale getirmek.** Bir IP adresinin hangi ülkeden ve hangi
   şirketten geldiğini göreyim.
5. **Saldırıları yakalamak.** Gerçek saldırı tekniklerini tanıyan detection
   rule'lar yazayım.
6. **Olan biteni görmek.** Bir analistin ilk bakışta durumu anlayacağı
   dashboard'lar kurayım.
7. **Alert'i doğru kişiye ulaştırmak.** Alert bir ekranda unutulmasın; case
   açılsın, e-posta gitsin.
8. **Kimin neyi göreceğini belirlemek.** Herkes her şeyi görmesin.
9. **Web uygulamasını korumak.** Önüne gerçek bir WAF koyayım ve ne kadar iyi
   koruduğunu ölçeyim.
10. **Kaybetmemek.** Düzenli backup alayım ve restore edebildiğimi
    kanıtlayayım.

## Mimari

Bir log, kaynağından çıkıp analistin ekranına ulaşana kadar şu yolu izliyor:

![MyTinySOCLab mimarisi](docs/img/architecture.png)

Diyagramın kaynağı [docs/architecture.drawio](docs/architecture.drawio)
dosyasında. draw.io ile açıp düzenleyebilirsin.

**Neden araya Kafka koydum?** Logstash'i doğrudan beslemek de mümkündü. Ama
Logstash bakım için kapandığında gelen loglar kaybolurdu. Kafka bir buffer,
yani bir bekleme salonu gibi çalışıyor: loglar orada sırasını bekliyor,
Logstash geri gelince kaldığı yerden devam ediyor.

## Hedef hedef neler yaptık?

### 1. Logları güvenle toplamak

Bütün loglar önce Kafka'ya yazılıyor. Logstash onları oradan okuyup işliyor.
Logstash'in kendi içinde de iki güvence var: diske yazılan bir persisted queue
ve işlenemeyen logların düştüğü bir dead letter queue (DLQ). Böylece hatalı bir
log bile kaybolmuyor, sonradan incelenebiliyor.

### 2. Her şeyi ortak bir dile çevirmek

FortiGate'in "srcip" dediğine Windows başka, DNS sunucusu başka bir ad veriyor.
Bunların hepsini Elastic Common Schema'ya (ECS) normalize ettim. Artık bir IP
adresini aramak için kaynağın formatını bilmen gerekmiyor: `source.ip` her
yerde aynı anlama geliyor.

### 3. Kaynakları birbirinden ayırmak

Splunk kullananlar `index="fortigate"` yazmaya alışkındır. Ben de aynı düzeni
kurdum. Başta bütün loglar tek bir yerde duruyordu; sonra her kaynağı kendi
data stream'ine taşıdım.

![Kaynak başına ayrılmış data stream'ler](docs/img/data-streams.png)

Yeni bir log source eklemek tek bir dosyaya bir satır yazmakla başlıyor:
`elasticsearch/config/sources.conf`. Geri kalan her şeyi (index template, ILM
policy, yetkiler) bir script bu dosyadan üretiyor. Eski query'ler bozulmasın
diye hepsini kapsayan bir alias da bıraktım.

**Kaynağa göre retention.** Her log aynı hassasiyette değil. KVKK mantığıyla
retention sürelerini ayırdım:

| Retention | Kaynak | Neden? |
|---|---|---|
| 30 gün | Squid, DNS | Browsing history, en hassas kişisel veri |
| 90 gün | FortiGate, WAF, platform | Security event'leri |
| 180 gün | Windows, Linux, Keycloak | Forensic inceleme için gereken izler |

### 4. Logları anlamlı hale getirmek

Bir IP adresi tek başına çok şey söylemez. Elasticsearch'e girmeden önce her
log şu bilgilerle enrich ediliyor:

* **GeoIP:** Adres hangi ülkeden, hangi şehirden geliyor?
* **ASN:** Adres hangi şirkete ait? Bir hosting firmasından gelen trafik,
  residential bir bağlantıdan gelenden farklı değerlendirilir.
* **Network direction:** Trafik inbound mu, outbound mu?

### 5. Saldırıları yakalamak

25 detection rule yazdım. Birlikte MITRE ATT&CK çerçevesinde 42 technique ve
11 tactic kapsıyorlar. Birkaç örnek:

* LSASS Memory Dump (Credential Access)
* Ransomware: Shadow Copy Deletion
* Brute Force ve Password Spraying
* DNS Tunneling ile Data Exfiltration
* Multi-Vector Web Attack (tek kaynaktan birden çok saldırı türü)

![Detection rule'lar](docs/img/detection-rules.png)

Her rule sadece bir query'den ibaret değil. İçinde alert'i alan analist için
küçük bir triage rehberi var: hangi query'leri çalıştırmalı, hangi durumlar
false positive olabilir, alert true positive ise sıradaki adım ne? Böylece
alert'i ilk gören kişi kimseye sormadan ilerleyebiliyor.

![Alerts ekranı](docs/img/alerts.png)

Rule threshold'larını tahminle değil, ölçerek belirledim. Normal trafiğin ne
ürettiğini görmeden "dakikada 5" yazmak, rule'un noise'a boğulmasıyla biter.
BlackEngine'in ground truth kayıtları burada çok işime yaradı: bir rule
tetiklendiğinde gerçekten saldırıyı mı yoksa normal trafiği mi yakaladığını
görebildim.

### 6. Olan biteni görmek

**Search.** Her şeyin başı search. Kibana'da iki dille arıyorum. KQL,
dokümanları filtreleyip tek tek incelemek için birebir:

![KQL ile failed login'leri aramak](docs/img/search-kql.png)

ES|QL ise bir query dili gibi çalışıyor. Filtreleyip, gruplayıp, sayıp tek
seferde bir tablo üretebiliyorsun. Aşağıdaki query, failed login'leri source
IP'ye göre gruplayıp her adresin kaç farklı hesabı denediğini gösteriyor.
Password spraying'i yakalayan detection rule'un mantığı da tam olarak bu:

```
FROM logs-*
| WHERE event.category == "authentication" AND event.outcome == "failure"
| STATS deneme = COUNT(*), hesap = COUNT_DISTINCT(user.name) BY source.ip
| SORT deneme DESC
```

![ES|QL ile gruplanmış search](docs/img/search-esql.png)

Sık kullandığım query'leri [docs/ESQL-CheatSheet.md](docs/ESQL-CheatSheet.md)
dosyasında topladım.

**Dashboard'lar.** Yedi dashboard kurdum, toplam 70 panel. Hepsi ES|QL ile
yazıldı ve koddan üretiliyor. Bir script her panelin query'sini
Elasticsearch'te gerçekten çalıştırıp doğruluyor, böylece boş kalan bir panel
gözden kaçmıyor.

| Dashboard | Ne anlatıyor? |
|---|---|
| SOC Overview | Alert'ler, severity dağılımı, en çok alert alan host'lar |
| Network Traffic | Bloklanan trafik, port scan adayları, top talker'lar |
| Authentication | Failed login'ler, password spraying adayları |
| SIEM Performance (EPS) | Saniyede kaç event işleniyor, feed'ler canlı mı? |
| Network Flow | Trafik hacmi, protokoller, konuşan IP çiftleri |
| Ingest Health | Hangi kaynak ne zaman son log gönderdi? |
| WAF | Bloklanan saldırılar ve rule tuning |

![Authentication dashboard](docs/img/authentication.png)

![Network Traffic dashboard](docs/img/network.png)

**EPS neden önemli?** Events per second bir SIEM'in nabzıdır. Lisans sizing'i
ona göre yapılır, ve feed'lerden biri durduğunda ilk orada fark edilir.

![EPS dashboard](docs/img/eps.png)

![Network Flow dashboard](docs/img/flow.png)

### 7. Alert'i doğru kişiye ulaştırmak

Bir alert ekranda kalırsa işe yaramaz. İki yol kurdum:

* **BlackTicket:** Her alert otomatik olarak BlackTicket'ın Alert Queue'suna
  düşüyor. MITRE etiketleri ve ilgili IP, host ve kullanıcı bilgileri de
  birlikte taşınıyor. Aynı alert iki kez gelse bile kuyruğa ikinci kez
  girmiyor (deduplication).
* **E-posta:** High ve critical severity alert'ler bir digest e-postayla
  gidiyor.

E-postada iki karar verdim. Birincisi, sadece high severity alert'ler mail
olarak gidiyor; her şeye mail atmak alert fatigue'e, yani kimsenin maile
bakmamasına yol açar. İkincisi, aynı anda 99 alert gelirse 99 ayrı mail değil,
rule'lara göre gruplanmış tek bir digest gidiyor.

![Digest alert e-postası](docs/img/mailhog-digest.png)

Laboratuvarda gerçek bir posta kutusu kullanmadım. MailHog adlı bir araç
gönderilen her maili yakalayıp tarayıcıda gösteriyor, hiçbir mail dışarı
çıkmıyor.

**Lisans notu.** Kibana'nın hazır e-posta ve webhook connector'ları ücretli
lisans istiyor. Ama alert verisi ücretsiz lisansta da erişilebilir durumda.
Ben alert'leri kendim okuyup gönderdim. Sonuç aynı, sadece işi Kibana yerine
küçük bir Python scripti yapıyor.

#### Alert'ten case'e: BlackTicket'ta inceleme

Elastic'in ürettiği her alert BlackTicket'ın Alert Queue ekranına düşüyor.
Analist her alert için üç yoldan birini seçiyor: yeni bir case açmak (Open
case), alert'i mevcut bir case'e eklemek (Merge) ya da yok saymak (Ignore).

![BlackTicket Alert Queue](docs/img/blackticket-alerts.png)

Aşağıdakiler Elastic alert'lerinden açılmış case'ler. Her biri, onu üreten
detection rule'un adını taşıyor:

![Elastic alert'lerinden açılmış case'ler](docs/img/blackticket-cases.png)

Bir case'in nasıl incelendiğini Password Spraying case'i üzerinden adım adım
göstereyim.

**Overview.** Case açılırken alert'in özeti otomatik olarak geliyor:
threshold'u aşan source IP, event sayısı, risk skoru ve Kibana'daki alert'e
giden bağlantı. MITRE eşlemesi (T1110 Brute Force ve T1110.003 Password
Spraying) de Elastic'ten taşınıyor.

![Case overview](docs/img/blackticket-case-overview.png)

**Tasks.** Case'e uyan IR playbook'u task olarak ekleniyor. Her task analiste
bir soru soruyor: hangi loglar incelendi, alert true positive mi false
positive mi, başka hangi host ya da hesaplar etkilendi? Analistin cevapları,
kimin ne zaman yazdığıyla birlikte task'ın altında duruyor.

![Playbook task'ları](docs/img/blackticket-case-tasks.png)

**Observables.** Case'teki IP'ler ve kullanıcı adları observable olarak
tutuluyor. `185.220.101.4` adresinin 4 farklı case'te görüldüğü burada hemen
fark ediliyor ve BlackTicket bu case'leri otomatik olarak birbirine bağlıyor.
Bir mail header'ını ya da bir SIEM satırını yapıştırmak da yetiyor;
indicator'lar defanged yazılmış olsalar bile otomatik ayıklanıyor.

![Observables](docs/img/blackticket-case-observables.png)

**Attack Map.** Bu case ve bağlantılı case'ler MITRE ATT&CK kill chain
üzerinde birlikte görünüyor. Saldırının hangi aşamaya kadar ilerlediği ve
sırada hangi tekniklerin gelebileceği tek ekranda.

![Attack Map](docs/img/blackticket-attack-map.png)

**Timeline.** Case üzerinde yapılan her şey sırayla kaydediliyor: case'in
açılması, task'ların eklenmesi, atama, bağlanan case'ler ve verilen cevaplar.

![Timeline](docs/img/blackticket-timeline.png)

**Case yazmak.** Her case bir alert'ten doğmak zorunda değil; analist bir
olayı elle de kaydedebiliyor. Aşağıdaki formu örnek bilgilerle doldurdum: WAF'ın
yakaladığı çok yönlü bir tarama. Açıklamaya bir IP yazıldığı anda sağdaki Case
Radar devreye giriyor ve bu adresin Password Spraying case'inde zaten
görüldüğünü, case daha açılmadan "possible duplicate" olarak haber veriyor.
Böylece analist aynı olay için ikinci bir case açmadan önce uyarılmış oluyor.

![Yeni case formu ve Case Radar](docs/img/blackticket-new-case.png)

### 8. Kimin neyi göreceğini belirlemek

**Single Sign-On.** Keycloak'ı Identity Provider (IdP) olarak kurdum.
BlackTicket'a kullanıcılar Keycloak üzerinden giriş yapıyor. Keycloak'ın kendi
login ve admin event'leri de SIEM'e akıyor, yani kimin ne zaman oturum açtığı
izlenebiliyor.

![Keycloak login ekranı](docs/img/keycloak-sso.png)

**RBAC.** Bir SOC'taki gerçek ayrımı taklit eden altı rol tanımladım:

| Rol | Kim için? |
|---|---|
| `soc_l1` | Alert'i ilk karşılayan Tier 1 analist |
| `soc_l2` | Deep dive yapan Tier 2 analist |
| `soc_l3` | Threat hunter ve detection engineer |
| `siem_admin` | Platform admin |
| `soc_manager` | SOC manager, raporlar ve dashboard'lar |
| `kvkk_denetim` | Auditor, sadece retention ve access log'lar |

![RBAC rolleri](docs/img/roles.png)

Her rolün neyi neden görebildiği `siem-lab/rbac/ROLLER.md` dosyasında yazılı.
Rollerin gerçekten doğru çalıştığını otomatik bir test kontrol ediyor: her rol
için geçici bir API key üretip izinli ve izinsiz işlemleri tek tek deniyor.

### 9. Web uygulamasını korumak

Bir web uygulamasının önüne gerçek bir WAF yerleştirdim: nginx, ModSecurity 3
ve OWASP Core Rule Set. WAF bir reverse proxy olarak önde duruyor; uygulama
dışarıya kapalı, tek giriş kapısı WAF.

```mermaid
flowchart LR
    C["Request"] --> W{"ModSecurity<br/>anomaly score"}
    W -->|"score 5'in altında"| B["Web uygulaması"]
    W -->|"score 5 ve üstü"| X["403, request bloklandı"]
    W -.->|"audit log"| F["SIEM'e aktarılır"]
```

WAF her request'i tek bir rule'a göre değil, anomaly scoring ile
değerlendiriyor. Şüpheli her işaret score ekliyor, toplam threshold'u geçince
request bloklanıyor. Böylece tek bir tuhaf karakter meşru bir kullanıcıyı
bloklamıyor.

![WAF dashboard](docs/img/waf.png)

**Ne kadar iyi koruyor?** Bunu tahmin etmek yerine ölçtüm. 873 gerçek web
attack payload'ını WAF'a gönderdim ve sonucu kategori kategori çıkardım:

| Attack type | Block rate |
|---|---|
| XSS, SQL Injection, LFI, XXE | %99 ile %100 arası |
| Command Injection | %84 |
| SSRF, HTTP Header Injection | %50 ile %55 arası |
| NoSQL Injection | %23 |
| **Genel** | **%82** |

Bu tablo bana WAF tuning'inin nereye odaklanması gerektiğini gösteriyor.
Tuning, OWASP CRS'in bu iş için ayırdığı exclusion dosyasında tutuluyor; rule
dosyalarına dokunulmuyor, böylece CRS güncellemesinde hiçbir ayar kaybolmuyor.

Detection tarafında da bir rule var: tek bir kaynak kısa sürede üç ya da daha
fazla farklı saldırı türü deniyorsa bu bir scanner'dır ve alert üretir.

### 10. Kaybetmemek

Backup'ları üç tier'da planladım. Klasik GFS (Grandfather, Father, Son)
düzeninin Elasticsearch'teki karşılığı bu:

| Tier | Ne zaman? | Retention |
|---|---|---|
| Daily | Her gece 01:30 | 7 gün |
| Weekly | Pazar 02:30 | 35 gün |
| Monthly | Ayın 1'i 03:30 | 365 gün |

Burada güzel bir detay öğrendim: Elasticsearch'te "full backup" ve
"incremental backup" diye iki ayrı tür yok. Her snapshot zaten incremental
çalışıyor ve sadece yeni veriyi yazıyor. Tier'lar arasındaki tek fark, her
recovery point'in ne kadar yaşadığı.

**Backup, retention'ı delmesin.** Squid ve DNS logları 30 gün saklanıyor. Bir
yıl yaşayan bir snapshot onları taşısaydı, 30. günde silinmesi gereken
browsing history snapshot'ta bir yıl daha yaşardı. Bu yüzden uzun tier'lar bu
kaynakları backup'a almıyor.

**Restore drill.** "Backup alıyorum" demek bir şey kanıtlamaz. Bir script
snapshot'tan bir index'i başka bir adla restore edip doküman sayısını
karşılaştırıyor:

```
kaynak        : .ds-logs-squid-default-2026.09.07-000001
canlıdaki     : 2840 belge
geri yüklenen : 2840 belge
süre          : 0.2 saniye
SONUÇ: BAŞARILI
```

## Her şey kod olarak duruyor

Elle kurulmuş, kaybolunca geri getirilemeyecek hiçbir ayar bırakmamaya
çalıştım (Infrastructure as Code). Her şey bir dosyada duruyor ve tek komutla
yeniden kurulabiliyor:

| Ne? | Nerede? |
|---|---|
| Log source listesi ve retention | `siem-lab/elasticsearch/config/sources.conf` |
| Detection rule'lar | `siem-lab/detection/` |
| Dashboard'lar | `siem-lab/scripts/build-dashboards.py` üretiyor |
| RBAC rolleri | `siem-lab/rbac/roles/` |
| Snapshot policy'leri | `siem-lab/elasticsearch/config/slm/` |
| WAF tuning | `siem-lab/waf/tuning.conf` |
| Bütün servisler | `siem-lab/docker-compose.yml` |

## Yol boyunca öğrendiklerimiz

Bunlar kurulum sırasında gerçekten karşılaştığım ve ölçerek çözdüğüm durumlar.
Hepsinin ortak noktası, hata vermeden sessizce yanlış çalışmaları.

* **Yetkisiz bir query hata vermez, boş döner.** Yetkisi olmayan bir kullanıcı
  wildcard'lı bir query çalıştırdığında "izniniz yok" yerine sıfır sonuç alır.
  Yani "veri yok" ile "iznin yok" aynı görünür. RBAC testlerimi bu yüzden tam
  index adlarıyla yazdım.
* **Ölçüm aracı da yanılabilir.** WAF testimde bazı request'ler hiç
  gönderilemiyordu ama rapor bunları "WAF kaçırdı" diye sayıyordu.
  Gönderilemeyen request'i ayrı saymaya başlayınca sonuç değişti.
* **Her seferinde kırmızı yanan kontrol, gerçek sorunu gizler.** Restore drill
  başta hâlâ yazılan bir write index'i seçiyordu. Snapshot'tan sonra gelen yeni
  loglar yüzünden her seferinde "uyuşmuyor" diyordu. Artık rollover olmuş bir
  index seçiyor ve karşılaştırma birebir.
* **Retention sayacı logun yaşından değil, rollover'dan başlar.** 30 günlük
  retention isteniyorsa ILM policy'ye 30 gün yazmak yetmiyor.
* **Bazı ayarlar sessizce yok sayılır.** Bir snapshot policy'ye
  `enabled: false` gönderdiğimde Elasticsearch hata vermedi ama flag'i de
  kaydetmedi. Kapalı bir policy'yi bu yüzden hiç kaydetmeyerek kapatıyorum.
* **Scheduled task'lar sessizce durabilir.** Bilgisayar uykuya geçince bazı
  task'lar disable oluyordu ve hiçbir yerde hata görünmüyordu. Her feed'in son
  çalışma saatini gösteren bir status komutu ekledim.

## Hızlı başlangıç

Docker Desktop yüklü bir Windows makinesinde:

```bash
cd siem-lab
cp .env.example .env          # içindeki CHANGEME değerlerini doldur
docker compose up -d          # bütün servisler ayağa kalkar
python scripts/split-indices.py --setup    # index'ler, retention ve yetkiler
python scripts/import-roles.py             # 6 RBAC rolü
powershell -File scripts/import-rules.ps1  # 25 detection rule
python scripts/build-dashboards.py --load  # dashboard'lar Kibana'ya yüklenir
python scripts/waf-attack.py --demo        # WAF'a örnek request'ler gönderir
python scripts/waf-feed.py                 # WAF audit log'ları SIEM'e akar
```

Sonra tarayıcıdan aç:

| Adres | Ne var? |
|---|---|
| http://localhost:5601 | Kibana |
| http://localhost:8025 | MailHog, gönderilen alert e-postaları |
| http://localhost:8080 | Keycloak |
| http://localhost:8090 | WAF arkasındaki örnek web uygulaması |

Kurulumun bütün ayrıntıları `siem-lab/README.md` dosyasında.

## Dizin yapısı

```
siem-lab/
├── docker-compose.yml        bütün servisler
├── .env.example              config şablonu
├── README.md                 ayrıntılı kurulum ve işletim rehberi
├── KURALLAR.md               detection rule kataloğu
├── elasticsearch/config/     template'ler, enrichment, snapshot policy'leri
├── logstash/                 ECS normalization pipeline'ı
├── fluent-bit/               endpoint agent örneği
├── detection/                25 detection rule
├── dashboards/               7 dashboard
├── rbac/                     RBAC rolleri ve açıklamaları
├── waf/                      WAF tuning ve attack payload'ları
├── scripts/                  feed'ler, alert forwarding, backup
└── tools/                    veri hazırlık yardımcıları
docs/
├── architecture.drawio       mimari diyagramın kaynağı
├── ESQL-CheatSheet.md        ES|QL cheat sheet
├── Elastic_ESQL_SOC_Rehberi.md
└── img/                      bu sayfadaki ekran görüntüleri
```

## Teşekkürler ve kaynaklar

* WAF testlerinde kullandığım attack payload'larının büyük kısmını
  [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
  projesinden derledim (MIT lisansı).
* [OWASP Core Rule Set](https://coreruleset.org/) ve
  [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity)
* [Elastic Stack](https://www.elastic.co/), [Apache Kafka](https://kafka.apache.org/),
  [Keycloak](https://www.keycloak.org/), [MailHog](https://github.com/mailhog/MailHog)
* [MITRE ATT&CK](https://attack.mitre.org/)

## Lisans

MIT lisansıyla yayımladım. Ayrıntılar [LICENSE](LICENSE) dosyasında.

Bu laboratuvarı öğrenmek için kurdum. İçindeki loglar sentetik, adresler ve
kullanıcılar uydurmadır.
