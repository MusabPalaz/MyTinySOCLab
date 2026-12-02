# MyTinySOCLab

**Açık kaynak araçlarla kurulmuş küçük bir SOC laboratuvarı**

Bu repo, tek bir bilgisayarda sıfırdan kurduğum ve uçtan uca çalışan bir
güvenlik izleme laboratuvarının hikâyesi. Bir güvenlik operasyon merkezinin
(SOC) arkasında neler döndüğünü kendi ellerimle kurarak öğrenmek istedim:
loglar nereden gelir, nasıl tek bir dile çevrilir, bir saldırı nasıl yakalanır,
alarm doğru kişiye nasıl ulaşır?

Altyapıda kullandığım her araç açık kaynak. Ticari bir lisansa hiç ihtiyaç duymadım.

![SOC genel bakış panosu](docs/img/soc-overview.png)

## Bu laboratuvarda neler var?

| | |
|---|---|
| Arama ve depolama | Elasticsearch 8.17 ve Kibana |
| Log taşıma | Apache Kafka, Logstash, Fluent Bit |
| Log kaynağı | 9 ayrı kaynak, her biri kendi index'inde |
| Tespit | 25 kural, 42 MITRE ATT&CK tekniği, 11 taktik |
| Görselleştirme | 7 pano, toplam 70 panel |
| Kimlik | Keycloak ile tek oturum açma (SSO) ve 6 rol |
| Web güvenliği | nginx, ModSecurity ve OWASP Core Rule Set |
| Vaka yönetimi | BlackTicket entegrasyonu ve özet e-posta |
| Log üretimi | BlackEngine ile sentetik loglar ve saldırı senaryoları |

Bir şeyi kurmakla yetinmedim, her adımda **ölçtüm**. Bu belgede gördüğün her
sayı sistemden çekildi.

## Laboratuvardaki kendi araçlarım

Laboratuvarın iki ucunda kendi geliştirdiğim iki araç çalışıyor: biri logları
üretiyor, diğeri alarmları vakaya dönüştürüyor.

**[BlackTicket](https://github.com/MusabPalaz/BlackTicket)** bir SOC vaka ve
IOC korelasyon platformu. Analist üzerinde çalıştığı olayları vaka olarak
kaydediyor. Girilen her gözlemlenebilir (IP, hash, alan adı, e-posta) tek bir
kez tutuluyor ve aynı gösterge başka bir vakada göründüğü anda iki vaka
otomatik olarak birbirine bağlanıyor. Tasarım hedefi, TheHive'ın işe yarayan
çekirdeğini kurulum ve kullanım yükü olmadan sunmak. Bu laboratuvarda SIEM'in
ürettiği her alarm BlackTicket'a vaka olarak düşüyor, analistler de Keycloak
üzerinden tek oturumla giriş yapıyor.

**BlackEngine** gerçekçi sentetik loglar ve saldırı senaryoları üreten log
motorum. FortiGate, Windows ve Sysmon, Linux, DNS ve Squid logları onun
çıktısı. Her saldırı senaryosu, hangi olayın saldırıya ait olduğunu gösteren
bir doğruluk kaydıyla (ground truth) birlikte geliyor. Bu sayede bir kuralın
neyi yakaladığını ve neyi kaçırdığını tahmin etmek yerine ölçebildim.

## Başta koyduğumuz hedefler

Kuruluma başlamadan önce kendime şu soruları sordum ve her birini bir hedefe
dönüştürdüm:

1. **Logları güvenle toplamak.** Bir sunucu yeniden başlasa bile hiçbir log
   kaybolmasın.
2. **Her şeyi ortak bir dile çevirmek.** Güvenlik duvarı, Windows ve DNS
   logları aynı alan adlarıyla konuşsun.
3. **Kaynakları birbirinden ayırmak.** Her log türü kendi index'inde dursun,
   kendi kurallarıyla saklansın.
4. **Logları anlamlı hale getirmek.** Bir IP adresinin hangi ülkeden ve hangi
   şirketten geldiğini göreyim.
5. **Saldırıları yakalamak.** Gerçek saldırı tekniklerini tanıyan kurallar
   yazayım.
6. **Olan biteni görmek.** Bir analistin ilk bakışta durumu anlayacağı panolar
   kurayım.
7. **Alarmı doğru kişiye ulaştırmak.** Alarm bir ekranda unutulmasın; vaka
   açılsın, e-posta gitsin.
8. **Kimin neyi göreceğini belirlemek.** Herkes her şeyi görmesin.
9. **Web uygulamasını korumak.** Önüne gerçek bir WAF koyayım ve ne kadar iyi
   koruduğunu ölçeyim.
10. **Kaybetmemek.** Düzenli yedek alayım ve geri dönebildiğimi kanıtlayayım.

## Mimari

Bir log, kaynağından çıkıp analistin ekranına ulaşana kadar şu yolu izliyor:

![MyTinySOCLab mimarisi](docs/img/architecture.png)

Diyagramın kaynağı [docs/architecture.drawio](docs/architecture.drawio)
dosyasında. draw.io ile açıp düzenleyebilirsin.

**Neden araya Kafka koydum?** Logstash'i doğrudan beslemek de mümkündü. Ama
Logstash bakım için kapandığında gelen loglar kaybolurdu. Kafka bir bekleme
salonu gibi çalışıyor: loglar orada sırasını bekliyor, Logstash geri gelince
kaldığı yerden devam ediyor.

## Hedef hedef neler yaptık?

### 1. Logları güvenle toplamak

Bütün loglar önce Kafka'ya yazılıyor. Logstash onları oradan okuyup işliyor.
Logstash'in kendi içinde de iki güvence var: diske yazılan bir kuyruk
(persisted queue) ve işlenemeyen logların düştüğü ayrı bir kutu (dead letter
queue). Böylece hatalı bir log bile kaybolmuyor, sonradan incelenebiliyor.

### 2. Her şeyi ortak bir dile çevirmek

FortiGate'in "srcip" dediğine Windows başka, DNS sunucusu başka bir ad veriyor.
Bunların hepsini Elastic Common Schema (ECS) adlı ortak bir şemaya çevirdim.
Artık bir IP adresini aramak için kaynağın dilini bilmen gerekmiyor:
`source.ip` her yerde aynı anlama geliyor.

### 3. Kaynakları birbirinden ayırmak

Splunk kullananlar `index="fortigate"` yazmaya alışkındır. Ben de aynı düzeni
kurdum. Başta bütün loglar tek bir yerde duruyordu; sonra her kaynağı kendi
data stream'ine taşıdım.

![Kaynak başına ayrılmış data stream'ler](docs/img/data-streams.png)

Yeni bir kaynak eklemek tek bir dosyaya bir satır yazmakla başlıyor:
`elasticsearch/config/sources.conf`. Geri kalan her şeyi (index şablonu, saklama
politikası, yetkiler) bir script bu dosyadan üretiyor. Eski sorgular bozulmasın
diye hepsini kapsayan bir takma ad (alias) da bıraktım.

**Kaynağa göre saklama süresi.** Her log aynı hassasiyette değil. Kişisel veri
koruma mantığıyla süreleri ayırdım:

| Süre | Kaynak | Neden? |
|---|---|---|
| 30 gün | Squid, DNS | Gezinme geçmişi, en hassas kişisel veri |
| 90 gün | FortiGate, WAF, platform | Güvenlik olayları |
| 180 gün | Windows, Linux, Keycloak | Adli inceleme için gereken izler |

### 4. Logları anlamlı hale getirmek

Bir IP adresi tek başına çok şey söylemez. Elasticsearch'e girmeden önce her
loga şunları ekliyorum:

* **GeoIP:** Adres hangi ülkeden, hangi şehirden geliyor?
* **ASN:** Adres hangi şirkete ait? Bir barındırma firmasından gelen trafik,
  bir ev bağlantısından gelenden farklı değerlendirilir.
* **Yön:** Trafik içeriden dışarıya mı gidiyor, dışarıdan içeriye mi geliyor?

### 5. Saldırıları yakalamak

25 tespit kuralı yazdım. Birlikte MITRE ATT&CK çerçevesinde 42 tekniği ve 11
taktiği kapsıyorlar. Birkaç örnek:

* LSASS belleğinin dökülmesi (parola çalma girişimi)
* Fidye yazılımlarının yedek kopyaları silmesi
* Kaba kuvvet ve parola püskürtme saldırıları
* DNS tünelleme ile veri kaçırma
* Bir kaynaktan gelen çok yönlü web saldırısı

![Tespit kuralları](docs/img/detection-rules.png)

Her kural sadece bir sorgudan ibaret değil. İçinde alarmı alan analist için
küçük bir rehber var: hangi sorguları çalıştırmalı, hangi durumlar yanlış alarm
olabilir, alarm doğruysa sıradaki adım ne? Böylece alarmı ilk gören kişi kimseye
sormadan ilerleyebiliyor.

![Alarmlar ekranı](docs/img/alerts.png)

Kuralların eşiklerini tahminle değil, ölçerek belirledim. Normal trafiğin ne
ürettiğini görmeden "dakikada 5" yazmak, kuralın gürültüye boğulmasıyla biter.
BlackEngine'in doğruluk kayıtları burada çok işime yaradı: bir kural tetiklendiğinde
gerçekten saldırıyı mı yoksa normal trafiği mi yakaladığını görebildim.

### 6. Olan biteni görmek

**Arama.** Her şeyin başı arama. Kibana'da iki dille arıyorum. KQL, belgeleri
filtreleyip tek tek incelemek için birebir:

![KQL ile başarısız girişleri aramak](docs/img/search-kql.png)

ES|QL ise bir sorgu dili gibi çalışıyor. Filtreleyip, gruplayıp, sayıp tek
seferde bir tablo üretebiliyorsun. Aşağıdaki sorgu, başarısız girişleri kaynak
IP'ye göre gruplayıp her adresin kaç farklı hesabı denediğini gösteriyor.
Parola püskürtme saldırısını yakalayan kuralın mantığı da tam olarak bu:

```
FROM logs-*
| WHERE event.category == "authentication" AND event.outcome == "failure"
| STATS deneme = COUNT(*), hesap = COUNT_DISTINCT(user.name) BY source.ip
| SORT deneme DESC
```

![ES|QL ile gruplanmış arama](docs/img/search-esql.png)

Sık kullandığım sorguları [docs/ESQL-CheatSheet.md](docs/ESQL-CheatSheet.md)
dosyasında topladım.

**Panolar.** Yedi pano kurdum, toplam 70 panel. Hepsi ES|QL ile yazıldı ve
koddan üretiliyor. Bir script her panelin sorgusunu Elasticsearch'te gerçekten
çalıştırıp doğruluyor, böylece boş kalan bir panel gözden kaçmıyor.

| Pano | Ne anlatıyor? |
|---|---|
| SOC Genel Bakış | Alarmlar, şiddet dağılımı, en çok alarm alan makineler |
| Ağ Trafiği | Engellenen trafik, tarama adayları, en çok veri gönderenler |
| Kimlik Doğrulama | Başarısız girişler, parola püskürtme adayları |
| SIEM Performansı (EPS) | Saniyede kaç olay işleniyor, beslemeler canlı mı? |
| Ağ Akışı (Flow) | Trafik hacmi, protokoller, konuşan çiftler |
| Log Sağlığı | Hangi kaynak ne zaman son log gönderdi? |
| WAF | Engellenen saldırılar ve kural ayarı |

![Kimlik doğrulama panosu](docs/img/authentication.png)

![Ağ trafiği panosu](docs/img/network.png)

**EPS neden önemli?** Saniyedeki olay sayısı (events per second) bir SIEM'in
nabzıdır. Lisans boyutlandırması ona göre yapılır, ve beslemelerden biri
durduğunda ilk orada fark edilir.

![EPS panosu](docs/img/eps.png)

![Ağ akışı panosu](docs/img/flow.png)

### 7. Alarmı doğru kişiye ulaştırmak

Bir alarm ekranda kalırsa işe yaramaz. İki yol kurdum:

* **BlackTicket:** Her alarm otomatik olarak BlackTicket'a vaka olarak düşüyor.
  MITRE etiketleri ve ilgili IP, makine ve kullanıcı bilgileri de birlikte
  taşınıyor. Aynı alarm iki kez gelse bile ikinci bir vaka açılmıyor.
* **E-posta:** Yüksek ve kritik alarmlar özet bir e-postayla gidiyor.

E-postada iki karar verdim. Birincisi, sadece yüksek önemdeki alarmlar mail
olarak gidiyor; her şeye mail atmak, kimsenin maile bakmamasıyla biter.
İkincisi, aynı anda 99 alarm gelirse 99 ayrı mail değil, kurallara göre
gruplanmış tek bir özet gidiyor.

![Özet alarm e-postası](docs/img/mailhog-digest.png)

Laboratuvarda gerçek bir posta kutusu kullanmadım. MailHog adlı bir araç
gönderilen her maili yakalayıp tarayıcıda gösteriyor, hiçbir mail dışarı
çıkmıyor.

**Lisans notu.** Kibana'nın hazır e-posta ve webhook bağlayıcıları ücretli
lisans istiyor. Ama alarm verisi ücretsiz lisansta da erişilebilir durumda.
Ben alarmları kendim okuyup gönderdim. Sonuç aynı, sadece işi Kibana yerine
küçük bir Python scripti yapıyor.

### 8. Kimin neyi göreceğini belirlemek

**Tek oturum açma.** Keycloak'ı kimlik sağlayıcı olarak kurdum. BlackTicket'a
kullanıcılar Keycloak üzerinden giriş yapıyor. Keycloak'ın kendi giriş ve
yönetim olayları da SIEM'e akıyor, yani kimin ne zaman oturum açtığı
izlenebiliyor.

![Keycloak giriş ekranı](docs/img/keycloak-sso.png)

**Roller.** Bir SOC'taki gerçek ayrımı taklit eden altı rol tanımladım:

| Rol | Kim için? |
|---|---|
| `soc_l1` | İlk alarmı karşılayan analist |
| `soc_l2` | Derinlemesine inceleme yapan analist |
| `soc_l3` | Tehdit avcısı ve kural yazarı |
| `siem_admin` | Platformu yöneten kişi |
| `soc_manager` | Ekip yöneticisi, raporlar ve panolar |
| `kvkk_denetim` | Denetçi, sadece saklama ve erişim kayıtları |

![Roller](docs/img/roles.png)

Her rolün neyi neden görebildiği `siem-lab/rbac/ROLLER.md` dosyasında yazılı.
Rollerin gerçekten doğru çalıştığını otomatik bir test kontrol ediyor: her rol
için geçici bir anahtar üretip izinli ve izinsiz işlemleri tek tek deniyor.

### 9. Web uygulamasını korumak

Bir web uygulamasının önüne gerçek bir WAF yerleştirdim: nginx, ModSecurity 3
ve OWASP Core Rule Set. Uygulama dışarıya kapalı, tek giriş kapısı WAF.

```mermaid
flowchart LR
    C["İstek"] --> W{"ModSecurity<br/>anomali puanı"}
    W -->|"puan 5'in altında"| B["Web uygulaması"]
    W -->|"puan 5 ve üstü"| X["403, istek engellendi"]
    W -.->|"denetim kaydı"| F["SIEM'e aktarılır"]
```

WAF her isteği tek bir kurala göre değil, bir puanlama sistemiyle
değerlendiriyor. Şüpheli her işaret puan ekliyor, toplam eşiği geçince istek
engelleniyor. Böylece tek bir tuhaf karakter meşru bir kullanıcıyı engellemiyor.

![WAF panosu](docs/img/waf.png)

**Ne kadar iyi koruyor?** Bunu tahmin etmek yerine ölçtüm. 873 gerçek web
saldırısı örneğini WAF'a gönderdim ve sonucu kategori kategori çıkardım:

| Saldırı türü | Engellenme oranı |
|---|---|
| XSS, SQL Injection, LFI, XXE | %99 ile %100 arası |
| Command Injection | %84 |
| SSRF, HTTP Header Injection | %50 ile %55 arası |
| NoSQL Injection | %23 |
| **Genel** | **%82** |

Bu tablo bana WAF ayarının nereye odaklanması gerektiğini gösteriyor. Ayarlar,
OWASP CRS'in bu iş için ayırdığı dosyada tutuluyor; kural dosyalarına
dokunulmuyor, böylece güncellemede hiçbir ayar kaybolmuyor.

Tespit tarafında da bir kural var: tek bir kaynak kısa sürede üç ya da daha
fazla farklı saldırı türü deniyorsa bu bir tarama aracıdır ve alarm üretir.

### 10. Kaybetmemek

Yedekleri üç katmanda planladım. Klasik "dede, baba, oğul" düzeninin
Elasticsearch'teki karşılığı bu:

| Katman | Ne zaman? | Ne kadar saklanır? |
|---|---|---|
| Günlük | Her gece 01:30 | 7 gün |
| Haftalık | Pazar 02:30 | 35 gün |
| Aylık | Ayın 1'i 03:30 | 365 gün |

Burada güzel bir detay öğrendim: Elasticsearch'te "tam yedek" ve "artımlı
yedek" diye iki ayrı tür yok. Her snapshot zaten artımlı çalışıyor ve sadece
yeni veriyi yazıyor. Katmanlar arasındaki tek fark, her kurtarma noktasının ne
kadar yaşadığı.

**Yedek, saklama süresini delmesin.** Squid ve DNS logları 30 gün saklanıyor.
Bir yıl yaşayan bir yedek onları taşısaydı, 30. günde silinmesi gereken gezinme
geçmişi yedekte bir yıl daha yaşardı. Bu yüzden uzun katmanlar bu kaynakları
yedeğe almıyor.

**Geri yükleme tatbikatı.** "Yedek alıyorum" demek bir şey kanıtlamaz. Bir
script yedekten bir index'i başka bir adla geri yükleyip belge sayısını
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
çalıştım. Her şey bir dosyada duruyor ve tek komutla yeniden kurulabiliyor:

| Ne? | Nerede? |
|---|---|
| Kaynak listesi ve saklama süreleri | `siem-lab/elasticsearch/config/sources.conf` |
| Tespit kuralları | `siem-lab/detection/` |
| Panolar | `siem-lab/scripts/build-dashboards.py` üretiyor |
| Roller | `siem-lab/rbac/roles/` |
| Yedek politikaları | `siem-lab/elasticsearch/config/slm/` |
| WAF ayarları | `siem-lab/waf/tuning.conf` |
| Bütün servisler | `siem-lab/docker-compose.yml` |

## Yol boyunca öğrendiklerimiz

Bunlar kurulum sırasında gerçekten karşılaştığım ve ölçerek çözdüğüm durumlar.
Hepsinin ortak noktası, hata vermeden sessizce yanlış çalışmaları.

* **Yetkisiz bir sorgu hata vermez, boş döner.** Yetkisi olmayan bir kullanıcı
  joker karakterli bir sorgu yaptığında "izniniz yok" yerine sıfır sonuç alır.
  Yani "veri yok" ile "iznin yok" aynı görünür. Rol testlerimi bu yüzden tam
  index adlarıyla yazdım.
* **Ölçüm aracı da yanılabilir.** WAF testimde bazı istekler hiç
  gönderilemiyordu ama rapor bunları "WAF kaçırdı" diye sayıyordu.
  Gönderilemeyen isteği ayrı saymaya başlayınca sonuç değişti.
* **Her seferinde kırmızı yanan kontrol, gerçek sorunu gizler.** Yedek
  tatbikatı başta canlı yazılan bir index'i seçiyordu. Yedekten sonra gelen
  yeni loglar yüzünden her seferinde "uyuşmuyor" diyordu. Artık yazımı bitmiş
  bir index seçiyor ve karşılaştırma birebir.
* **Saklama sayacı logun yaşından değil, index'in kapanışından başlar.**
  30 günlük saklama isteniyorsa politikaya 30 gün yazmak yetmiyor.
* **Bazı ayarlar sessizce yok sayılır.** Bir yedek politikasına "kapalı" bayrağı
  gönderdiğimde Elasticsearch hata vermedi ama bayrağı da kaydetmedi. Kapalı
  bir politikayı bu yüzden hiç kaydetmeyerek kapatıyorum.
* **Zamanlanmış görevler sessizce durabilir.** Bilgisayar uykuya geçince bazı
  görevler devre dışı kalıyordu ve hiçbir yerde hata görünmüyordu. Her
  besleyicinin "son çalışma" saatini gösteren bir durum komutu ekledim.

## Hızlı başlangıç

Docker Desktop yüklü bir Windows makinesinde:

```bash
cd siem-lab
cp .env.example .env          # içindeki CHANGEME değerlerini doldur
docker compose up -d          # bütün servisler ayağa kalkar
python scripts/split-indices.py --setup    # index'ler, saklama ve yetkiler
python scripts/import-roles.py             # 6 rol
powershell -File scripts/import-rules.ps1  # 25 tespit kuralı
python scripts/build-dashboards.py --load  # panolar Kibana'ya yüklenir
python scripts/waf-attack.py --demo        # WAF'a örnek istekler gönderir
python scripts/waf-feed.py                 # WAF kayıtları SIEM'e akar
```

Sonra tarayıcıdan aç:

| Adres | Ne var? |
|---|---|
| http://localhost:5601 | Kibana |
| http://localhost:8025 | MailHog, gönderilen alarm e-postaları |
| http://localhost:8080 | Keycloak |
| http://localhost:8090 | WAF arkasındaki örnek web uygulaması |

Kurulumun bütün ayrıntıları `siem-lab/README.md` dosyasında.

## Dizin yapısı

```
siem-lab/
├── docker-compose.yml        bütün servisler
├── .env.example              ayar şablonu
├── README.md                 ayrıntılı kurulum ve işletim rehberi
├── KURALLAR.md               tespit kurallarının kataloğu
├── elasticsearch/config/     şablonlar, zenginleştirme, yedek politikaları
├── logstash/                 ECS dönüşüm hattı
├── fluent-bit/               uç nokta ajanı örneği
├── detection/                25 tespit kuralı
├── dashboards/               7 pano
├── rbac/                     roller ve açıklamaları
├── waf/                      WAF ayarı ve saldırı örnekleri
├── scripts/                  besleyiciler, alarm aktarımı, yedekleme
└── tools/                    veri hazırlık yardımcıları
docs/
├── architecture.drawio       mimari diyagramın kaynağı
├── ESQL-CheatSheet.md        ES|QL hızlı başvuru notları
├── Elastic_ESQL_SOC_Rehberi.md
└── img/                      bu sayfadaki ekran görüntüleri
```

## Teşekkürler ve kaynaklar

* WAF testlerinde kullandığım saldırı örneklerinin büyük kısmını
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
