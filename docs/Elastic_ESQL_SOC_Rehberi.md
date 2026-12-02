# Elastic ES|QL — SOC Analist Rehberi

**L1 triage · L2 inceleme · L3 tehdit avcılığı ve kural geliştirme**

Sürüm: 1.4 · Güncelleme: 7 Eylül 2026 · Hedef: **Elasticsearch / Kibana 8.17.4**

Kaynak: [`splunk_CheatSheat.txt`](splunk_CheatSheat.txt). Tekrarlayan SPL denemeleri tekilleştirildi; Windows, FortiGate, DNS, HTTP, PowerShell, Exchange, VPN, EDR, Squid ve envanter senaryoları korundu. Hatalı gruplamalar düzeltildi ve yeni av sorguları eklendi. Eski vaka bağlantıları sorgu değildir; yeni rehbere taşınmadı.

> Bu rehberde bir eşleşme **inceleme adayıdır**. Brute force, veri sızıntısı, DGA veya hesap ele geçirilmesi kararı; ham olay, varlık bağlamı ve başka bir kanıtla desteklenir. Sayısal eşikler başlangıç değerleridir.

## İçindekiler

- [1. Başlangıç ve kullanım kuralları](#baslangic)
- [2. Gerçek ortam ve alan eşleştirmeleri](#alanlar)
- [3. SPL → ES|QL kısa sözlük](#sozluk)
- [4. L1 — Envanter, veri sağlığı ve pivot](#l1)
- [5. Windows kimlik doğrulama](#auth)
- [6. Süreç, PowerShell ve uç nokta avları](#process)
- [7. FortiGate ve ağ trafiği](#network)
- [8. DNS](#dns)
- [9. HTTP ve Squid proxy](#web)
- [10. VPN](#vpn)
- [11. Exchange ve EDR entegrasyon şablonları](#integrations)
- [12. L3 — Baseline, zenginleştirme ve korelasyon](#l3)
- [13. İleri seviye tehdit avları (AD, kalıcılık, yanal ilerleme, C2, web)](#advanced-hunts)
- [14. Alarm geliştirme ve vaka devri](#operasyon)
- [15. Hata çözümü ve doğrulama](#dogrulama)
- [16. Kaynak SPL kapsamı ve başvuru kaynakları](#kaynaklar)

<a id="baslangic"></a>
## 1. Başlangıç ve kullanım kuralları

### Nasıl çalıştırılır?

1. Kibana **Discover → ES|QL** ekranını aç. Kod blokları KQL/Lucene arama kutusuna yapıştırılmaz.
2. Önce **Q01–Q04** ile sürümü, veri kümelerini, son olay zamanını ve alan doluluğunu kontrol et.
3. Sorguyu kopyala. `analyst.example`, `HOST-EXAMPLE`, `192.0.2.10` ve `example.com` gibi örnek değerleri olayındaki değerlerle değiştir. Bunlar gerçek IOC değildir.
4. Zaman seçicisini sorgu aralığıyla uyumlu yap. Discover zaman filtresi sorguyu ayrıca daraltabilir. API çağrısında Discover zaman seçicisi yoktur.
5. Özet satırından ham olaylara dön. Vaka kaydına sorguyu, mutlak zaman aralığını ve belge kimliklerini ekle.

**Zaman:** Sorgular çoğunlukla son 24 saati kullanır. Geçmiş vaka için alt ve üst sınırı birlikte değiştir:

```text
| WHERE @timestamp >= TO_DATETIME("2026-09-06T00:00:00Z")
    AND @timestamp < TO_DATETIME("2026-09-07T00:00:00Z")
```

`Z` UTC'dir. İstanbul 03:00, bu örnekte UTC 00:00'a karşılık gelir. Lab tekrar oynatmalarında `@timestamp` ile ham kaydın tarihi farklı olabilir; `siem.original_timestamp` ve `event.original` ile kontrol et. Vaka zaman çizelgesinde hangi saati kullandığını belirt. Geçmiş zamanı sorgularken hem filtreyi hem `DATE_TRUNC`/baseline hesaplarının kullandığı alanı aynı zaman alanına taşı.

### Sorgu etiketleri

| Etiket | Anlamı |
|---|---|
| **LAB** | Mevcut `logs-security-*` alanlarıyla çalıştırılabilen sorgu. Sonucun boş olması tespitin doğrulandığı anlamına gelmez. |
| **HAM** | Labın `event.original` biçiminden sorgu sırasında alan çıkarır. Farklı ham formatta desen uyarlanmalıdır. |
| **VERİ** | Söz dizimi uygundur; anlamlı sonuç için belirtilen alanın ayrıca dolması gerekir. |
| **ŞABLON** | Mevcut labda olmayan entegrasyon veya hazırlanmış enrich policy gerekir. Koşullar sağlanmadan kopyala-çalıştır değildir. |

L1: kaynak/zaman/kullanıcı/varlık doğrulama ve kanıt toplama. L2: kapsam genişletme, alternatif açıklamaları eleme ve olay ilişkilendirme. L3: normal davranış profili, tespit tasarımı, veri kalitesi ve kalıcı iyileştirme.

### Sonuçları doğru okumak

- `COUNT(*)` olay satırlarını; `COUNT(user.name)` dolu kullanıcı değerlerini sayar. Çok değerli alanlarda değer sayısı belge sayısını aşabilir.
- `COUNT_DISTINCT` yaklaşık sayımdır; eşik sınırındaki vakalarda ham olayları kontrol et.
- `STATS` sonrasında sadece gruplama alanları ve üretilen kolonlar kalır. Komut satırı, kimlik veya zamanı kullanacaksan bunları koru ya da yeniden pivot yap.
- `SORT` olmadan satır sırası güvenilir değildir. `LIMIT` özetlemeden önce konursa hesaplama örneklem üzerinde yapılır.
- Sondaki `LIMIT 100` dönen satır/grup sayısını sınırlar; önceki `STATS`ın taradığı olay sayısını 100'e indirmez. 8.17 varsayılan sonuç sınırı 1.000, varsayılan üst sınır 10.000'dir; kapsamlı dışa aktarım yöntemi değildir.
- Tek belgede eksik alan `null` olabilir. Seçilen indekslerin hiçbirinde tanımlı olmayan alan ise `Unknown column` hatasıdır. `COALESCE` tanımsız kolon hatasını çözmez.
- `field != "x"` null değerleri dahil etmez. Gerekiyorsa `field IS NULL OR field != "x"` kullan. `TO_LOWER` ile küçük harfe çevrilmiş karşılaştırmalar tercih edilir.

Sınırlar: [Elastic 8.17 ES|QL limitations](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-limitations.html). Sayım ayrıntıları: [8.17 functions and operators](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-functions-operators.html).

### Bir sorguya alan nasıl eklenir?

Sorguların altındaki **Açıklama** neyi araştırdığını, **Ek alanlarla ne görebilirsin?** ise hangi alanla hangi ayrıntıya ulaşabileceğini anlatır. Ek alan önerileri ilgili kaynak, mapping ve doluluk doğrulandıktan sonra uygulanır; tek bir indekste farklı ürünlerin alanları bulunması, her ürünün hepsini ürettiği anlamına gelmez.

| İhtiyaç | Alanı nereye eklemelisin? | Sonuca etkisi |
|---|---|---|
| Ham olayın kullanıcısını görmek | STATS olmayan sorguda `KEEP`e `user.name` | Olay sayısını değiştirmeden kolon ekler. Alan daha önce DROP/KEEP ile atılmışsa önce onu koru. |
| Mevcut grubun kullanıcı örneklerini görmek | `STATS`a `sample_users = TOP(user.name, 5, "asc")` | Grupları bölmeden en fazla beş sıralı değer ekler; tekrar içerebilir, en sık beş kullanıcı listesi değildir. |
| Grupta kaç farklı kullanıcı olduğunu görmek | `STATS`a `user_count = COUNT_DISTINCT(user.name)` | Mevcut gruba yaklaşık kullanıcı çeşitliliği ekler. |
| Her kullanıcı için ayrı toplam görmek | `STATS ... BY` listesine `user.name` | Satır sayısını ve eşik kapsamını değiştirir; toplam artık her kullanıcı için ayrıdır. |
| Tek kullanıcının olaylarını incelemek | STATS öncesine `WHERE user.name == "analyst.example"` | Hesaplamaya giren olayları daraltır; bütün grubun toplamı artık ölçülmez. |
| Ham URL, UA veya logon türünü göstermek | Önce `GROK`/`DISSECT`, sonra `KEEP` ya da aggregate | Önce türetilmiş kolon oluşturulur. Q46'daki `raw_user_agent`, Q45'e yalnızca ismi yazılarak eklenemez. |
| Başka kaynaktan hostname getirmek | Ayrı zaman/IP eşleştirmesi veya doğrulanmış zenginleştirme | KEEP veya BY başka indeksten veri getirmez; DHCP/VPN/NAT zaman bağlamı gerekir. |

**Örnek — Q45'te kullanıcıyı görmek:** Kullanıcı alanı doluysa STATS satırına `sample_users = TOP(user.name, 5, "asc")` eklemek aynı indirme grubunda görülen hesapları gösterir. `BY` listesine `user.name` eklemek ise her hesap için ayrı indirme sayısı üretir. Native logda kullanıcı `-` ise kimlik yoktur; bu değeri gerçek kullanıcı sayma. Squid'e `host.name` eklemek IP'nin ait olduğu bilgisayarın adını getirmez.

`STATS` sonrasında yalnızca üretilen kolonlar ve BY anahtarları kaldığından ek alanların yeri önemlidir. Önce alanın hangi aşamada mevcut olduğunu, sonra eklemenin gruplamayı değiştirip değiştirmediğini kontrol et. [Elastic 8.17 STATS ve KEEP](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-commands.html).

<a id="alanlar"></a>
## 2. Gerçek ortam ve alan eşleştirmeleri

### Bu projede doğrulanan yapı

`siem-lab/.env` ve çalışan kümenin API'si **8.17.4** bildirdi. Veri akışı `logs-security-default`; sorgu deseni `logs-security-*`. 7 Eylül 2026 kontrolünde 161 alan/nesne tanımı görüldü. Aşağıdaki kümeler son 24 saat içinde veri döndürdü:

| Kaynak | Mevcut CSV hattı | Profil hattı kullanılırsa |
|---|---|---|
| Windows / Sysmon | `security.winevent` | `windows.security` |
| FortiGate | `security.fgt` | `fortinet.fortigate` |
| DNSense | `security.dns` | `dnsense.query` |
| Squid | `security.squid` | `squid.access` |
| Genel syslog | `security.syslog` | Kaynağa göre değişir |

Örnekler uygun yerde iki veri kümesini birlikte kapsar. Elastic Agent entegrasyonunda adlar farklı olabilir; Q02 ile gerçek `event.dataset` değerini bulup filtreyi değiştir. Aynı olay iki hattan aktarılıyorsa sayılar iki katına çıkabilir; kanonik kaynağı seç.

**Canlı doluluk kontrolü:** Windows olaylarında `process.executable` dolu, `process.name` boştu. `event.provider`, `url.path` ve `dns.question.registered_domain` kontrol edilen kümelerde boştu. Bu yüzden Windows/süreç sorguları executable alanını kullanır; HTTP/VPN örnekleri gerektiğinde ham kaydı ayrıştırır. Mapping tanımı veri üretildiğini kanıtlamaz.

### Kaynağa göre hangi alanı beklemelisin?

Aşağıdaki tablo bu projenin ham formatları ve eşlemeleri için kullanım rehberidir. **Alan kaynağı** ile **indekste alanın bulunması** ayrı kontrollerdir: CSV zarfı veya collector tarafından eklenen bir kolon, cihazın o bilgiyi kendisinin ölçtüğünü göstermez.

| Kaynak | Uygun inceleme alanları | Koşullu alanlar / eklememen gereken varsayımlar |
|---|---|---|
| Windows Security / Sysmon | `event.code`, `host.name`, olaya göre `user.name`, `process.executable`, `process.command_line` | Her Event ID IP veya süreç bilgisi taşımaz. Giriş hesabı/işlemi yapan özne ayrımı gerekir; logon türü ve hedef hesap ayrı ayrıştırma isteyebilir. |
| FortiGate trafik / IPS | `source.ip`, `destination.ip`, `destination.port`, `siem.device_action`, `network.application`, byte sayaçları | `user.name` yalnızca kimliği ilişkilendirilmiş trafikte; `rule.name` imza olayında anlamlıdır. Firewall/collector adı istemci hostname'i değildir; dosya yolu ve süreç ağacı burada beklenmez. |
| DNSense / ağ DNS | `source.ip`, `dns.question.name`, `dns.response_code`, varsa `dns.resolved_ip` | Kullanıcı bilgisi DNS ürününün kimlik eşlemesine bağlıdır. Endpoint hostname/PID/process bu ağ kaydından çıkmaz. Sysmon DNS'in Q27'deki alan kapsamı farklıdır. |
| **Squid access.log** | `source.ip`, HTTP metodu/durumu, URL, varsa kullanıcı, peer/yanıt bilgileri; bu labda ek UA/referrer | **Bu labdaki native satır istemci hostname'i vermez; Squid sorgularına `host.name` / `host.hostname` ekleme.** Kullanıcı boş/`-` olabilir. URL'deki hostname erişilen web hedefidir. `process.*`, Windows Event ID ve oturum türü başka kaynaktan gerekir. |
| FortiGate VPN | `user.name`, uzak istemci IP'si, atanan tünel IP'si, VPN eylemi | Uzak IP ile tünel IP'si farklı rollerdedir. Cihaz hostname'i veya bağımsız GeoIP, yalnızca bu ham VPN örneğinden varsayılmaz. |
| Exchange tracking | Gönderen, alıcı, konu, mesaj ID, teslim aşaması | Entegrasyon şablonudur. Host/IP çoğu zaman mail sunucusunu/hop'u gösterir; alıcının bilgisayarı veya mesajı açması anlamına gelmez. |
| CrowdStrike / SentinelOne | Kaynağın türüne göre host, kullanıcı, süreç, detection alanları | Entegrasyon şablonudur; her EDR olayı süreç ağacı, site veya hash taşımaz. Envanter kaydıyla detection kaydının alanları aynı değildir. |

**Squid'de üç farklı isim:** `source.ip` isteği yapan istemciyi; Q47'deki `raw_host` ve Q50'deki `raw_domain` web hedefini gösterir. Dışarıdan eklenmiş `host.name`, collector/proxy adı veya başka bir metadata olabilir; istemci bilgisayar adı olarak kullanılmadan kaynağı doğrulanmalıdır. İstemci hostname'i gerekiyorsa olay zamanındaki DHCP/endpoint envanteriyle IP'yi eşleştir. Native biçim ve özelleştirilebilir alanlar: [Squid LogFormat](https://wiki.squid-cache.org/Features/LogFormat).

### SPL alanlarının karşılığı

| SPL alanı | ES\|QL / ECS alanı | Dikkat |
|---|---|---|
| `index` | `FROM logs-security-*`; `_index` metadata | `_index`, data stream'in arka indeksidir; ürün için dataset daha uygundur. |
| `sourcetype` | `event.dataset` | Birebir otomatik isim dönüşümü yoktur. |
| `source` | `event.provider`, `log.file.path` veya dataset | Splunk kaynağı ile ağın `source.ip` alanı farklıdır. |
| `_time` | `@timestamp` | Lab orijinal zaman alanını ayrıca kontrol et. |
| `host`, `hostname{}` | `host.name`, `host.hostname` | Yalnızca kaynağın doğruladığı host için. Squid istemci hostname'i değildir; güvenlik cihazının adı için `observer.name` gerekebilir. |
| `user`, `suser` | `user.name` | Windows özne/hedef kullanıcı ayrımı olay tipine bağlıdır. |
| `targetuser` | `user.target.name` veya ham hedef alanı | Mevcut CSV hattında ayrı normalize hedef alanı yoktur. |
| `EventCode`, `eventcode` | `event.code` | Bu ortamda keyword: `"4625"`. |
| `Logon_Type`, `logon_type` | `siem.logon_type` / `winlog.event_data.LogonType` | Profil ve Agent alanları farklıdır; mevcut CSV için Q12. |
| `src`, `src_ip`, `srcip` | `source.ip` | `ip` türü; `TO_IP`/`CIDR_MATCH` kullan. |
| `dest`, `dest_ip`, `dstip` | `destination.ip` | Windows hedef makinesi bazen `host.name` olur. |
| `dest_port`, `dstport` | `destination.port` | Sayısal: `445`. |
| `sentbyte`, `bytes_out` | `source.bytes` | Kaynaktan hedefe; otomatik olarak internete çıkış değildir. |
| `rcvdbyte`, `bytes_in` | `destination.bytes` | Hedeften kaynağa. |
| `app` | `network.application` | İçerik sınıfı `siem.app_category` olabilir. |
| `action` | `event.action`, `event.outcome`, `siem.device_action` | Ayrı anlamlar; aşağıdaki nota bak. |
| `query`, `query{}` | `dns.question.name` | Query adı; alanın çok değerliliğini kontrol et. |
| `reply_code` | `dns.response_code` | Örneğin `NXDOMAIN`; yazım/büyük harf normalize edilmeli. |
| `uri_path` | `url.path` | Labda ham Squid URL'sinden türetilebilir. |
| `uri`, `url` | `url.original` | Sadece host gerekiyorsa URL'yi ayrıştır. |
| `status` | `http.response.status_code` | `>= 400`, wildcard yerine sayısal karşılaştırma. |
| `http_user_agent` | `user_agent.original` / `siem.user_agent` | Mevcut CSV hattında ham son alandan çıkarılır. |
| `request_method_to_server` | `http.request.method` | Örneğin GET, POST, CONNECT. |
| `http_content_type` | `http.response.mime_type` / `siem.http_content_type` | Entegrasyon gerekir. |
| `process_name` | `process.name` / `process.executable` | Labda tam executable yolunu kullan. |
| `parent_process_name` | `process.parent.name` / `process.parent.executable` | Aynı doluluk kontrolü geçerli. |
| `CommandLine` | `process.command_line` | Komut argümanları toplanmıyorsa av kapsamı eksiktir. |
| `assignip`, `assignedip`, `tunelip` | `siem.vpn_tunnel_ip` veya ham `tunnelip` | Yazım ve anlam kaynağa göre değişir. |
| `Country` | `source.geo.country_iso_code` / `country_name` | GeoIP zenginleştirme gerekir; `TR` ile `Turkey` karıştırılmaz. |
| `sender`, `recipient`, `message_subject` | `email.from.address`, `email.to.address`, `email.subject` | Labda henüz olmayan e-posta entegrasyonu. |
| `siteName` | Entegrasyonun doğrulanan site alanı | ECS standardıymış gibi `siteName` varsayılmaz. |

**FortiGate için kritik ayrım:** `siem.device_action="deny"` cihazın trafik kararını, `event.outcome="failure"` normalize sonucu, `event.action` ise labdaki olay açıklamasını tutar. `event.outcome="failure"` tek başına başarısız VPN oturumu demek değildir. Profilde bazı VPN eylemleri `unknown` kalabilir; Q51–Q52 ham eylemi kullanır.

`source.bytes` yönü için [ECS Source Fields](https://www.elastic.co/guide/en/ecs/8.17/ecs-source.html); yerel eşlemeler için [`logstash.conf`](siem-lab/logstash/pipeline/logstash.conf), [`profil dizini`](siem-onboard/siem_onboard/profiles) ve [`ECS-ALANLARI.md`](siem-onboard/ECS-ALANLARI.md).

<a id="sozluk"></a>
## 3. SPL → ES|QL kısa sözlük

| SPL | ES\|QL 8.17 yaklaşımı |
|---|---|
| `index=...` | `FROM ...` |
| `search field=value`, `where ...` | `WHERE field == "value"` |
| `table a b` | `KEEP a, b` |
| `fields - a` | `DROP a` |
| `rename a as b` | `RENAME a AS b` |
| `stats count by a` | `STATS event_count = COUNT(*) BY a` |
| `dc(a)`, `distinct_count(a)` | `COUNT_DISTINCT(a)` |
| `values(a)` | 8.17'de `VALUES(a)` teknik önizlemedir. Bu rehber sınırlı örnekler için `TOP(a, 5, "asc")` kullanır; bunlar benzersiz veya en sık değerler değildir. |
| `top a`, `rare a` | `STATS ... BY a` → sayıya göre `SORT ... DESC/ASC` → `LIMIT` |
| `head 1` | Amaç en yeniyse `SORT @timestamp DESC` → `LIMIT 1` |
| `dedup host` | Tekil anahtar: `STATS BY host.name`. En yeni tam satır için Q07'deki uyarıyı oku. |
| `bin _time span=5m` | `EVAL time_bucket = DATE_TRUNC(5 minutes, @timestamp)`; sonra `BY time_bucket, ...` |
| `eval x=if(...)` | `EVAL x = CASE(condition, true_value, false_value)` |
| `count(eval(...))` | `SUM(CASE(condition, 1, 0))` veya filtreli aggregate |
| `lower`, `len`, `round` | `TO_LOWER`, `LENGTH`, `ROUND` |
| `split`, `mvindex` | `SPLIT`, `MV_SLICE(..., 0, 0)`; indeks sırasının anlamını doğrula. |
| `match`, `like("%x%")` | `RLIKE`, `LIKE "*x*"`; aynı regex motoru değildir. |
| `cidrmatch` | `CIDR_MATCH(source.ip, "10.0.0.0/8")` |
| `tstats` / hızlandırılmış data model | ECS alanları üzerinde `FROM` + `STATS`; Splunk veri modeli/hızlandırması taşınmaz. |
| `lookup` | Önceden hazırlanmış policy ile `ENRICH`; Q62–Q63. |
| `iplocation` | Ingest GeoIP veya önceden üretilmiş ülke/konum alanları. |
| `outputlookup` | ES\|QL 8.17 sorgusunun içinde yazma karşılığı yok; ayrı bakım işi gerekir. |
| `eventstats` | Ayrı özet/baseline ve enrich ya da Q58'deki iki aşamalı aggregate. |
| `streamstats`, `transaction` | Oturum/sıra mantığını yeniden tasarla. Q16 ve Q64 kapsam sınırlarını açıklar. |

Bu hedef sürümde `LOOKUP JOIN`, `INLINE STATS`, `DEDUP`, `LAG` veya `ROW_NUMBER` komutlarının varlığına dayanılmadı. Sonraki sürüm örneklerini 8.17'ye doğrudan yapıştırma. Sözdizimi: [Elastic 8.17 commands](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-commands.html).

<a id="l1"></a>
## 4. L1 — Envanter, veri sağlığı ve pivot

### Q01 — Çalışan sürümü öğren [L1 · LAB]

```esql
SHOW INFO
| LIMIT 1
```

**Açıklama:** Bağlandığın Elasticsearch sunucusunun sürümünü, derleme tarihini ve build hash bilgisini gösterir. Rehberdeki komutların çalışacağı sürümü doğrulamak ve farklı kümeler arasındaki sürüm farkını görmek için kullanılır.

**Ek alanlarla ne görebilirsin?** `SHOW INFO` yalnızca sunucu bilgisi döndürür; `user.name`, IP veya log alanı eklenmez. Olay alanlarını görmek için Q02/Q03 ile `FROM` sorgusuna geç.

**Kullanım:** Sürüm farklıysa rehberdeki davranışları yeniden doğrula. İstemci sürümü tek başına sunucu sürümünü kanıtlamaz.

### Q02 — İndeks, dataset, ürün ve host envanteri [L1 · LAB]

```esql
FROM logs-security-* METADATA _index
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| STATS event_count = COUNT(*), host_count = COUNT_DISTINCT(host.name), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY _index, event.dataset, observer.product
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** Her indeks, veri kümesi ve ürün için olay hacmini, görülen host sayısını ve ilk/son kayıt zamanını özetler. Hangi kaynağın veri gönderdiğini ve inceleyeceğin veri kümesinin adını bulmanı sağlar; host sayısı yalnızca doğrulanmış host alanı olan kaynaklarda anlamlıdır.

**Ek alanlarla ne görebilirsin?** `STATS`a `user_count = COUNT_DISTINCT(user.name)` eklemek bilinen hesap sayısını, `source_ip_count = COUNT_DISTINCT(source.ip)` eklemek kaynak IP çeşitliliğini gösterir. `host.name` ile envanteri Windows/EDR gibi uygun kaynaklarda daralt; Squid istemci envanteri için `source.ip` kullan.

**Çıktı:** Hangi kaynağın ne kadar veri gönderdiği. `_index` rollover ile değişebilir. Sessiz kaynak tespiti için beklenen kaynak envanteriyle karşılaştır; hiç log göndermeyen ürün burada satır üretmez. Sadece host listesi için aynı aralıkta `STATS BY event.dataset, host.name` kullan.

### Q03 — En son olaylar ve ham kanıt [L1 · LAB]

```esql
FROM logs-security-* METADATA _index, _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| SORT @timestamp DESC, _id ASC
| KEEP @timestamp, siem.original_timestamp, _index, _id, event.dataset, event.code, event.action, user.name, host.name, source.ip, destination.ip, event.original
| LIMIT 20
```

**Açıklama:** Seçilen zaman aralığındaki en yeni 20 olayı, belge kimliği ve cihazın ham kaydıyla birlikte gösterir. Bir alarmın gerçekten neye dayandığını, normalize alanların ham içerikle uyumunu ve olayın tarihini kontrol etmek için başlangıç sorgusudur.

**Ek alanlarla ne görebilirsin?** `KEEP`e `destination.port` ekleyerek hedef servisi, Windows süreç kayıtlarında `process.executable` ve `process.command_line` ekleyerek çalıştırılan komutu görebilirsin. Kaynak filtresini önce daralt; bütün kayıtların kullanıcı veya uç nokta hostname bilgisi taşımasını bekleme.

**Kontrol:** Yanlış zaman, JSON zarfı yerine cihazın ham kaydı, boş kullanıcı/IP ve yinelenen olay. Tek olay için `LIMIT 1` kullan. Zaman çizelgesindeki eşit zamanları `_id` ile sıralamak gerçek alt milisaniye olay sırasını kanıtlamaz.

### Q04 — Alan doluluk oranları [L1/L3 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| STATS event_count = COUNT(*), events_with_user = SUM(CASE(user.name IS NOT NULL, 1, 0)), events_with_source_ip = SUM(CASE(source.ip IS NOT NULL, 1, 0)), events_with_command_line = SUM(CASE(process.command_line IS NOT NULL, 1, 0)), events_with_url_path = SUM(CASE(url.path IS NOT NULL, 1, 0)), events_with_registered_domain = SUM(CASE(dns.question.registered_domain IS NOT NULL, 1, 0)) BY event.dataset
| EVAL user_coverage_pct = ROUND(100.0 * events_with_user / event_count, 1), source_ip_coverage_pct = ROUND(100.0 * events_with_source_ip / event_count, 1)
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** Veri kümesi bazında kullanıcı, IP, komut satırı, URL yolu ve kayıtlı DNS domaini alanlarının kaç olayda dolu olduğunu ölçer. Bir sorgunun boş dönmesinin eşleşme yokluğundan mı, gereken alanın üretilmemesinden mi kaynaklandığını ayırmaya yardımcı olur.

**Ek alanlarla ne görebilirsin?** `STATS`a `events_with_destination_port = SUM(CASE(destination.port IS NOT NULL, 1, 0))` veya `events_with_hash = SUM(CASE(process.hash.sha256 IS NOT NULL, 1, 0))` ekleyebilirsin. Port doluluğunu firewall, hash doluluğunu süreç verisinde yorumla; kaynağın üretmediği alanı eksik log hatası sayma.

**Yorum:** Her kaynak her alanı üretmez. DNS'te komut satırının boş olması beklenebilir; süreç oluşturma olayında boş olması kapsam sorunudur. Sıfır dolulukla çalışan bir kuralı aktif koruma sayma.

### Q05 — Bir IP'nin bütün kaynaklardaki zaman çizelgesi [L1/L2 · LAB]

```esql
FROM logs-security-* METADATA _index, _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE source.ip == TO_IP("192.0.2.10") OR destination.ip == TO_IP("192.0.2.10") OR host.ip == TO_IP("192.0.2.10") OR dns.resolved_ip == TO_IP("192.0.2.10")
| SORT @timestamp ASC
| KEEP @timestamp, _index, _id, event.dataset, host.name, user.name, source.ip, destination.ip, destination.port, event.action, event.outcome, dns.question.name
| LIMIT 500
```

**Açıklama:** Bir IP adresinin kaynak, hedef, host IP veya DNS cevabı olarak geçtiği olayları tek zaman çizelgesinde toplar. Örneğin şüpheli bir bağlantının DNS sorgusunu, proxy erişimini ve uç nokta olayını aynı zaman aralığında aramak için kullanılır.

**Ek alanlarla ne görebilirsin?** `KEEP`e firewall için `siem.device_action` ve `network.application`, proxy için `http.response.status_code` ekleyerek cihaz kararını ve uygulama yanıtını görebilirsin. `host.name` yalnızca ilgili kaynağın doğruladığı makineyi gösterir; Squid istemcisini IP ve zaman üzerinden ayrı endpoint/DHCP kaydıyla eşleştir.

**Pivot:** IP'nin istemci, hedef, DNS cevabı veya NAT çıkışı oluşunu ayır. Host-IP eşlemesini olay anındaki DHCP/VPN kaydıyla doğrula. Tüm kaynaklarda aynı IP, aynı kişi demek değildir.

### Q06 — Kullanıcının faaliyetleri [L1/L2 · LAB]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE TO_LOWER(user.name) == "analyst.example"
| SORT @timestamp ASC
| KEEP @timestamp, _id, event.dataset, user.name, user.domain, host.name, source.ip, destination.ip, event.code, event.action, event.outcome, process.executable
| LIMIT 500
```

**Açıklama:** Belirli bir kullanıcı adıyla ilişkilendirilmiş giriş, süreç ve ağ olaylarını zaman sırasıyla gösterir. Hesabın hangi sistemlerde ve hangi saatlerde etkin olduğunu, alarm öncesi ve sonrasında ne yaptığını araştırmak için kullanılır.

**Ek alanlarla ne görebilirsin?** `KEEP`e Windows için `process.command_line`, firewall için `siem.device_action`, proxy için `http.request.method` ekleyebilirsin. `user.id` gerçekten doluysa hesap ayrımına yardımcı olur; kullanıcı adı olmayan DNS/proxy olayları bu sorguda görünmez.

**Kontrol:** `DOMAIN\\user`, UPN ve kısa kullanıcı adı farklı anahtarlar olabilir. `user.domain`/kimlik ID'siyle ayır. Windows hesap yönetiminde `user.name` işlemi yapan özne olabilir; hedef kullanıcı için ham kaydı aç.

### Q07 — Bir hesabın oturum açtığı hostlar / dedup karşılığı [L1 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4624" AND TO_LOWER(user.name) == "analyst.example"
| STATS login_count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), source_count = COUNT_DISTINCT(source.ip) BY host.name, user.name
| SORT last_seen DESC
| LIMIT 100
```

**Açıklama:** Seçilen hesabın başarılı Windows girişlerini hedef host bazında özetler; giriş sayısını, ilk/son zamanı ve kaynak çeşitliliğini verir. Özellikle servis hesabının beklenen makinelerin dışına çıkıp çıkmadığını kontrol etmeyi kolaylaştırır.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_ip_values = TOP(source.ip, 5, "asc")` eklemek kaynak örneklerini gösterir. `BY`a `source.ip` eklersen her host/kaynak çifti ayrı satır olur; `user.domain` eklemek ise aynı adlı domain hesaplarını ayırır.

**SPL karşılığı:** Belirli servis hesabı, `table`, `dedup host`. Bu özet bir host için tek satır üretir. `MAX(@timestamp)` ile `MAX(source.ip)` birleştirilirse IP son olayın IP'si olmayabilir. En yeni tam olay gerekiyorsa hostu filtrele → zamanı azalan sırala → `LIMIT 1`.

### Q08 — Windows Event ID ve açıklama dağılımı [L1 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security")
| STATS event_count = COUNT(*), last_seen = MAX(@timestamp) BY event.code, event.action, event.outcome
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** Windows/Sysmon kayıtlarını Event ID, olay açıklaması ve sonuca göre sayar. Ortamda hangi olay tiplerinin geldiğini ve sorgulamak istediğin davranışın gerçekten toplanıp toplanmadığını hızlıca görmeni sağlar.

**Ek alanlarla ne görebilirsin?** `STATS`a `host_count = COUNT_DISTINCT(host.name)` veya `account_count = COUNT_DISTINCT(user.name)` eklemek olayın yayılımını gösterir. `BY`a `host.name` eklemek makine kırılımı sağlar; provider/channel ayrımı için dolu normalize alan veya Q27 gibi ham ayrıştırma gerekir.

**Yorum:** Security 4624 başarılı, 4625 başarısız oturumdur. Küçük numaralı Sysmon olaylarında yalnızca ID ile karar verme; provider/channel gerekir. Ham `keywords` ve olay açıklaması normalize outcome'u doğrulamak için kullanılabilir.

<a id="auth"></a>
## 5. Windows kimlik doğrulama

**Kimlik önkoşulu:** Q07 ve Q09–Q16, `user.name`in giriş yapılan hesabı temsil ettiğini varsayar. Kaynağın bu alana olayı tetikleyen servis/özneyi yazıyorsa doğrulanmış hedef hesap alanını kullan. Birden fazla domain/tenant varsa gruplamalara `user.domain` veya normalize kimlik anahtarını ekle; aynı kısa kullanıcı adlarını birleştirme. `-` gibi yer tutucu değerleri gerçek hesap saymadan önce normalizasyonunu kontrol et.

### Q09 — Başarısız girişler: kullanıcı, kaynak ve hedef [L1 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4625"
| STATS error_count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY user.name, source.ip, host.name
| SORT error_count DESC
| LIMIT 100
```

**Açıklama:** Başarısız Windows girişlerini hesap, kaynak IP ve girişin kaydedildiği host bazında toplar. Aynı istemcinin sürekli eski parola denemesiyle, farklı kaynaklardan hedeflenen bir hesabı ayırmak için hata sayısı ve zaman aralığı birlikte okunur.

**Ek alanlarla ne görebilirsin?** `BY`a `user.domain` ekleyerek domainleri ayırabilirsin. Logon türü veya hata nedeni gerekiyorsa bunları ham kayıttan çıkarıp özet öncesinde kullan; örneğin Q12 yöntemindeki `logon_type`, RDP ile ağ girişlerini ayırır.

**FP / sonraki adım:** Parola değişimi, eski servis kimlik bilgisi veya yanlış kullanıcı adı. Q16 ile başarıyı, Q12 ile giriş türünü kontrol et. Kaynak başına özet için `BY source.ip`; kullanıcı/host için `BY user.name, host.name` kullan.

### Q10 — En sık / nadir başarısız kullanıcılar [L1 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4625" AND user.name IS NOT NULL
| STATS error_count = COUNT(*), source_count = COUNT_DISTINCT(source.ip), target_count = COUNT_DISTINCT(host.name) BY user.name
| SORT error_count DESC
| LIMIT 20
```

**Açıklama:** En çok başarısız giriş üreten hesapları, bu hesaplara ulaşan kaynak ve hedef çeşitliliğiyle sıralar. ASC sıralaması az görülen hatalı hesap adlarını öne çıkarır; nadir hesap adları yazım hatası veya kullanıcı keşfi girişimi olabilir.

**Ek alanlarla ne görebilirsin?** `STATS`a `last_seen = MAX(@timestamp)` eklemek hatanın güncelliğini, `sample_ip_values = TOP(source.ip, 5, "asc")` eklemek kaynak örneklerini gösterir. `BY`a `source.ip` eklemek sıralamayı kullanıcıdan kullanıcı/kaynak çiftine dönüştürür.

**Varyant:** `SORT error_count ASC` → nadir kullanıcılar. Nadirlik yalnızca seçilen aralıktadır; saldırı puanı değildir. Q09'a kullanıcı filtresi ekleyerek host/IP listesine dön.

### Q11 — Başarılı ve başarısız girişlerin ham sırası [L1/L2 · LAB]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code IN ("4624", "4625") AND TO_LOWER(user.name) == "analyst.example"
| SORT @timestamp ASC
| KEEP @timestamp, _id, host.name, user.name, source.ip, event.code, event.outcome, event.original
| LIMIT 500
```

**Açıklama:** Bir hesabın başarılı ve başarısız Windows girişlerini ham kayıtlarıyla birlikte kronolojik gösterir. Bir başarının hata serisinden sonra gelip gelmediğini ve başarı anındaki kaynak/host bilgisini satır satır doğrulamak için kullanılır.

**Ek alanlarla ne görebilirsin?** `KEEP`e `user.domain` ve `event.action` ekleyebilirsin. Logon ID, logon türü ve workstation bilgisi gerekiyorsa ham kayıttan ayrı kolonlara çıkar; yalnızca yakın zaman ve aynı kullanıcı adından aynı oturum sonucu çıkarma.

**Karar:** Bir başarı, saldırganın başarılı olduğunu tek başına kanıtlamaz. Aynı kaynak, hedef, giriş türü, oturum kimliği ve ardından gerçekleşen davranışa bak.

### Q12 — Ağ / RDP / kilit açma oturumları [L1/L2 · HAM]

**Veri:** Lab Windows `key=value` ham biçiminde `logontype=3` gibi alan. Standart Agent için doğrulanan `winlog.event_data.LogonType` alanını `TO_LONG` ile kullan.

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4624"
| GROK event.original """logontype="?%{INT:raw_logon_type}"?"""
| EVAL logon_type = TO_LONG(raw_logon_type), account = TO_LOWER(user.name)
| WHERE logon_type IN (3, 7, 10) AND account IS NOT NULL AND NOT (account LIKE "health*" OR account LIKE "*$")
| STATS login_count = COUNT(*), last_seen = MAX(@timestamp) BY user.name, host.name, source.ip, logon_type
| SORT last_seen DESC
| LIMIT 100
```

**Açıklama:** Başarılı girişlerde ham logon türünü çıkararak ağ, kilit açma ve RDP oturumlarını ayırır. Hesabın sisteme hangi giriş mekanizmasıyla eriştiğini kullanıcı, kaynak IP ve hedef host bazında görmeni sağlar.

**Ek alanlarla ne görebilirsin?** `BY`a `user.domain` ekleyebilirsin. Profil hattında gerçekten doldurulmuşsa `siem.authentication_package` Kerberos/NTLM ayrımı, `siem.workstation` istemci adı bağlamı sağlar; mevcut CSV hattında bu bilgiler önce ham kayıttan ayrıştırılmalıdır.

**Yorum:** 3 ağ, 7 kilit açma, 10 uzak etkileşimli/RDP. Sağlık/makine hesabı hariç tutması yalnızca bu görünümü daraltır; bu hesapların kötüye kullanılamayacağı anlamına gelmez. Yönetici hesabına beklenmeyen RDP → L2.

### Q13 — Tek hesaba parola denemesi [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4625" AND user.name IS NOT NULL AND source.ip IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(5 minutes, @timestamp)
| STATS error_count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY time_bucket, user.name, source.ip, host.name
| WHERE error_count >= 5
| SORT error_count DESC
| LIMIT 100
```

**Açıklama:** Aynı kaynak IP’nin aynı hesaba ve hosta beş dakika içinde yaptığı en az beş başarısız girişi bulur. Tek hesaba yoğun parola denemesini öne çıkarır; hata sayısı, denemelerin başladığı ve bittiği zamanla birlikte değerlendirilir.

**Ek alanlarla ne görebilirsin?** Giriş türünü ayırmak için ham `logon_type` çıkarılıp `BY`a eklenebilir; bu, eşiği her giriş türü için ayrı uygular. `user.domain` hesap kimliğini netleştirir. Başarı arıyorsan Q16’ya geç; mevcut 4625 filtresine başarı alanı eklemek başarılı olayları geri getirmez.

**Eşik:** Aynı hesap/kaynak/hedefte 5 dakikada ≥5 hata. Sabit pencere sınırına bölünen denemeler kaçabilir; kaydırılmış pencere veya zaman çizelgesiyle kontrol et. Onaylı servis hatası FP olabilir; ayrıcalıklı hesap ve ardından başarı önceliği yükseltir.

### Q14 — Password spraying: bir kaynaktan çok hesaba [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4625" AND source.ip IS NOT NULL AND user.name IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS error_count = COUNT(*), account = COUNT_DISTINCT(user.name), target_count = COUNT_DISTINCT(host.name) BY time_bucket, source.ip
| EVAL errors_per_account = 1.0 * error_count / account
| WHERE account >= 10 AND errors_per_account <= 3.0
| SORT account DESC
| LIMIT 100
```

**Açıklama:** On dakika içinde aynı kaynak IP’den çok sayıda farklı hesaba, hesap başına düşük ortalamalı giriş hatası oluşan grupları bulur. Tek hesabı kilitlemeden birçok hesabı deneyen password spraying davranışı için inceleme adayı üretir.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_accounts = TOP(user.name, 5, "asc")` ve `last_seen = MAX(@timestamp)` eklemek hedef hesap örneklerini ve son denemeyi gösterir. `BY`a `user.name` ekleme: hesapları ayrı gruplara bölerek çok hesap ölçümünü bozar.

**Sınır:** Ortalama, her hesaba en fazla üç deneme yapıldığını kanıtlamaz. Proxy/NAT, kimlik doğrulama geçidi ve düşük hızdaki spray davranışlarını ayrıca değerlendir. Birden fazla beklenmedik hesap ve ortak kaynak → L2 incelemesi.

### Q15 — Bir hesaba çok kaynaktan hata [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4625" AND user.name IS NOT NULL AND source.ip IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS error_count = COUNT(*), source_count = COUNT_DISTINCT(source.ip), sample_ips = TOP(source.ip, 5, "asc") BY time_bucket, user.name
| WHERE error_count >= 10 AND source_count >= 5
| SORT source_count DESC, error_count DESC
| LIMIT 100
```

**Açıklama:** Bir hesaba kısa sürede birden fazla IP’den gelen başarısız girişleri toplar. Dağıtık parola denemesi ile aynı hesabın birçok cihazda eski parolayla çalışması arasındaki farkı araştırmak için kaynak çeşitliliğini görünür kılar.

**Ek alanlarla ne görebilirsin?** `STATS`a `target_host_count = COUNT_DISTINCT(host.name)` veya `last_seen = MAX(@timestamp)` ekleyebilirsin. `BY`a `source.ip` ekleme: kaynak çeşitliliğini ayrı gruplara bölersin. Domain ayrımı gerekiyorsa `user.domain` kullan.

**FP:** Birçok cihazda açık hesabın parolası değişmiş olabilir. Çok kaynak olması otomatik saldırı kararı değildir. Kaynakların sahipliği ve başarının nerede gerçekleştiği belirleyicidir.

### Q16 — Hatalardan sonra başarı adayı [L2/L3 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code IN ("4624", "4625") AND user.name IS NOT NULL AND source.ip IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS error_count = SUM(CASE(event.code == "4625", 1, 0)), success_count = SUM(CASE(event.code == "4624", 1, 0)), last_failure = MAX(CASE(event.code == "4625", @timestamp, null)), last_success = MAX(CASE(event.code == "4624", @timestamp, null)) BY time_bucket, user.name, source.ip, host.name
| WHERE error_count >= 3 AND success_count >= 1 AND last_success > last_failure
| EVAL transition_seconds = DATE_DIFF("seconds", last_failure, last_success), priority = CASE(error_count >= 10, "high", "medium")
| SORT last_success DESC
| LIMIT 100
```

**Açıklama:** Aynı hesap, kaynak IP ve host grubunda bir hata serisinden daha sonra başarılı giriş bulunan on dakikalık pencereleri seçer. Son hata ile son başarı arasındaki süreyi hesaplayarak ele geçirilmiş olabilecek oturumları ayrıntılı incelemeye yönlendirir.

**Ek alanlarla ne görebilirsin?** `BY`a `user.domain` eklemek hesapları doğru ayırır. Özet öncesi ayrıştırılmış logon türü de eklenebilir; farklı türdeki hatalar ve başarılar artık birleşmez. Oturum ID’si ve komut satırı için ilgili grubu Q11/Q06’da ham olaylara aç; STATS sonrası KEEP’e eklemek yeterli değildir.

**Ne kanıtlar?** Bu grupta en son başarının bütün hatalardan sonra olduğunu. **Ne kaçırır?** Başarıdan sonra tekrar hata olan dizileri ve pencere sınırını aşan zincirleri. Oturum bağı/kimlik eşleştirmesi kanıtlanmış değildir. Q11 ile sırayı doğrula; ardından süreç, dosya ve ağ hareketlerini incele.

### Q17 — Hesap oluşturma, grup üyeliği ve zamanlanmış görev [L2 · LAB]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code IN ("4720", "4728", "4732", "4756", "4698", "4702")
| SORT @timestamp DESC
| KEEP @timestamp, _id, event.code, event.action, user.name, host.name, event.original
| LIMIT 200
```

**Açıklama:** Yeni hesap, grup üyeliği ve zamanlanmış görev oluşturma/değiştirme olaylarını aynı görünümde listeler. Amaç, kimlik veya kalıcılık üzerinde değişiklik yapan kişiyi ve değişikliğin gerçek hedefini ham kayıt üzerinden belirlemektir.

**Ek alanlarla ne görebilirsin?** `KEEP`e `user.domain` eklenebilir; ayrı özne/hedef eşlemesi mevcutsa `user.target.name` hedef hesabı gösterir. Görev adı, görev komutu ve hedef grup alanları mevcut CSV hattında garanti değildir; ham kayıttan çıkarılmadan kolon adı varsayma.

**İncele:** İşlemi yapan özne, hedef hesap/grup, görevin executable/argümanları ve değişiklik kaydı. Her grup ayrıcalıklı değildir; her görev kalıcılık değildir. Açıklanamayan ayrıcalıklı üyelik veya şüpheli görev → L2/L3.

### Q18 — Özel ayrıcalıkla oturum ve hesap kilitlenmesi [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code IN ("4672", "4740", "4648")
| STATS event_count = COUNT(*), last_seen = MAX(@timestamp) BY event.code, user.name, host.name
| SORT last_seen DESC
| LIMIT 100
```

**Açıklama:** Özel ayrıcalık atanan girişleri, hesap kilitlenmelerini ve açık kimlik bilgisi kullanılan giriş denemelerini özetler. Hassas hesap davranışlarını normal giriş trafiğinden ayırıp ilgili oturuma dönmek için bir tarama görünümü sağlar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_source_ips = TOP(source.ip, 5, "asc")` ekleyebilirsin; yalnızca IP içeren olaylar örnek üretir. `BY`a `user.domain` eklemek domain ayrımı sağlar. Bu olay tiplerinin her birinde kaynak IP veya aynı kullanıcı rolünün bulunacağını varsayma.

**Yorum:** 4672 özel ayrıcalık atanan giriş, 4740 kilitlenme, 4648 açık kimlik bilgisiyle giriş denemesi bağlamıdır. Sistem/servis hesapları normal gürültü yaratır. Q11 ile ilgili oturuma dön; bu üç olaydan tek başına yetki yükseltme sonucu çıkarma.

Windows açıklamaları: [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625), [Security auditing başvurusu](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-auditing-faq).

<a id="process"></a>
## 6. Süreç, PowerShell ve uç nokta avları

### Q19 — Süreç oluşturma envanteri ve nadir executable [L1/L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process" AND process.executable IS NOT NULL
| STATS event_count = COUNT(*), host_count = COUNT_DISTINCT(host.name), last_seen = MAX(@timestamp) BY process.executable
| SORT event_count ASC
| LIMIT 50
```

**Açıklama:** Süreç olaylarında görülen executable yollarını olay sayısına göre azdan çoğa sıralar. Az görülen programları, kaç farklı hostta çalıştıklarıyla birlikte araştırmak ve yeni ya da beklenmedik araçları bulmak için kullanılır.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_accounts = TOP(user.name, 5, "asc")` ve `sample_parents = TOP(process.parent.executable, 3, "asc")` eklenebilir. `BY`a `host.name` eklemek nadirliği executable/host çiftine taşır; boş `process.name` yerine mevcut executable yolunu kullan.

**Kontrol:** Kaynağın `event.category=process` altında create/terminate olaylarını ayırıp ayırmadığını Q08 ile doğrula. Yalnızca Security oluşturma için dataset + `event.code=="4688"`; sonlanma için `"4689"` filtrele. Splunk/Edge/netsh gibi isimleri genel olarak dışlama: imzalı araçlar da kötüye kullanılabilir.

### Q20 — Uzun PowerShell komut satırı [L1/L2 · LAB]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process" AND process.command_line IS NOT NULL
| EVAL exe = TO_LOWER(process.executable), command_length = LENGTH(process.command_line)
| WHERE (exe LIKE "*powershell.exe" OR exe LIKE "*pwsh.exe") AND command_length >= 120
| SORT command_length DESC
| KEEP @timestamp, _id, host.name, user.name, process.parent.executable, process.executable, process.command_line, command_length
| LIMIT 100
```

**Açıklama:** PowerShell veya pwsh süreçlerinde en az 120 karakterlik komut satırlarını uzunluğa göre sıralar. Uzun script argümanlarını, kodlanmış içerikleri ve uzaktan çalıştırma komutlarını parent süreç ve kullanıcıyla birlikte okumayı kolaylaştırır.

**Ek alanlarla ne görebilirsin?** `KEEP`e `process.pid`, `process.parent.pid` ve `process.hash.sha256` ekleyerek süreç kimliği, parent PID ve dosya hash’ini görebilirsin. PID’yi zaman ve hostla birlikte kullan; farklı oturumlarda aynı PID tekrar atanabilir.

**FP:** Yönetim, dağıtım ve izleme scriptleri. Uzunluk tek başına zararlılık ölçmez. Parent, indirilen adres, dosya hash'i ve sonraki bağlantı ile değerlendir.

### Q21 — Şüpheli parent üzerinden PowerShell [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL exe = TO_LOWER(process.executable), parent = TO_LOWER(process.parent.executable)
| WHERE (exe LIKE "*powershell.exe" OR exe LIKE "*pwsh.exe") AND (parent LIKE "*winword.exe" OR parent LIKE "*excel.exe" OR parent LIKE "*wscript.exe" OR parent LIKE "*mshta.exe" OR parent LIKE "*rundll32.exe")
| STATS event_count = COUNT(*), last_seen = MAX(@timestamp), sample_commands = TOP(process.command_line, 3, "asc") BY host.name, user.name, process.parent.executable
| SORT last_seen DESC
| LIMIT 100
```

**Açıklama:** Office uygulaması veya script çalıştırabilen bir araç tarafından başlatılan PowerShell süreçlerini host/kullanıcı/parent bazında özetler. Belge açılması veya script çalışması sonrasında beklenmeyen PowerShell zincirlerini araştırmak için kullanılır.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_hashes = TOP(process.hash.sha256, 3, "asc")` eklemek child dosya örneklerini verir. `BY`a `process.executable` eklemek PowerShell/pwsh yollarını ayırır. Parent komut satırı mevcut eşlemelerde garanti değildir; parent executable ile aynı şey değildir.

**Sonraki adım:** Parent belgesi/URL'si, mail teslimi ve child süreç zinciri. Makro otomasyonu FP olabilir. Argüman + beklenmeyen ağ bağlantısı varsa önceliği yükselt.

### Q22 — EncodedCommand / gizli PowerShell bayrakları [L2 · LAB]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL exe = TO_LOWER(process.executable), cmd = TO_LOWER(process.command_line)
| WHERE exe LIKE "*powershell.exe" OR exe LIKE "*pwsh.exe"
| WHERE cmd LIKE "*-enc*" OR cmd LIKE "*-nop*" OR cmd LIKE "*-noni*" OR cmd LIKE "*-w hidden*" OR cmd LIKE "*-windowstyle hidden*" OR cmd LIKE "*frombase64string*"
| SORT @timestamp DESC
| KEEP @timestamp, _id, host.name, user.name, process.parent.executable, process.command_line
| LIMIT 100
```

**Açıklama:** PowerShell komut satırında kodlanmış komut, profilsiz çalışma veya gizli pencereyle ilişkilendirilen bayrakları arar. Eşleşen satırlar kullanıcı, parent ve tam komutla birlikte incelenerek otomasyon ile şüpheli kullanım ayrılır.

**Ek alanlarla ne görebilirsin?** `KEEP`e `process.executable`, `process.pid` ve `process.hash.sha256` ekleyebilirsin. `log.level` olay kaynağının seviyesini verir; tespit güven puanı değildir. Script içeriği için ayrıca PowerShell script-block logging verisi gerekir.

**Sınır:** Basit alt dize araması tüm kısaltma/kaçış biçimlerini kapsamaz ve normal argümanları eşleyebilir. Şüpheli kodu çalıştırmadan incele. Kaynak SPL'deki `no_profile` alanının `stats` sonrasında kaybolması burada filtreyi öne alarak düzeltildi.

### Q23 — LOLBin ile indirme / proxy execution adayı [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL exe = TO_LOWER(process.executable), cmd = TO_LOWER(process.command_line)
| WHERE (exe LIKE "*certutil.exe" AND cmd LIKE "*-urlcache*") OR (exe LIKE "*bitsadmin.exe" AND cmd LIKE "*/transfer*") OR (exe LIKE "*mshta.exe" AND (cmd LIKE "*http*" OR cmd LIKE "*javascript:*")) OR (exe LIKE "*rundll32.exe" AND cmd LIKE "*javascript:*")
| SORT @timestamp DESC
| KEEP @timestamp, host.name, user.name, process.parent.executable, process.executable, process.command_line
| LIMIT 100
```

**Açıklama:** certutil, bitsadmin, mshta ve rundll32 komutlarında indirme veya script çalıştırmaya işaret eden belirli argümanları seçer. Güvenilir sistem araçlarının beklenmeyen amaçlarla kullanıldığı süreçleri görünür kılar.

**Ek alanlarla ne görebilirsin?** `KEEP`e `process.pid` ve `process.hash.sha256` ekleyerek executable kimliğini inceleyebilirsin. Komut içindeki hedef URL ile Q45/Q05’e geç; süreç kaydına `destination.ip` eklemek tek başına programın ağ bağlantılarını getirmez.

**FP / pivot:** Kurumsal dağıtım araçları. İndirilen dosya, hash, parent ve Q05 ağ bağlamı. Bu örnekler bütün LOLBin davranışlarını kapsamaz.

### Q24 — Gölge kopya / kurtarma ayarlarına müdahale [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE (cmd LIKE "*vssadmin*" AND cmd LIKE "*delete*" AND cmd LIKE "*shadows*") OR (cmd LIKE "*wmic*" AND cmd LIKE "*shadowcopy*" AND cmd LIKE "*delete*") OR (cmd LIKE "*bcdedit*" AND (cmd LIKE "*recoveryenabled*no*" OR cmd LIKE "*ignoreallfailures*")) OR (cmd LIKE "*wbadmin*" AND cmd LIKE "*delete*catalog*")
| SORT @timestamp DESC
| KEEP @timestamp, host.name, user.name, process.executable, process.parent.executable, process.command_line
| LIMIT 100
```

**Açıklama:** Gölge kopyaları silme, kurtarma mekanizmasını kapatma veya yedek kataloğunu silme argümanları içeren süreç kayıtlarını bulur. Kurtarmayı zorlaştırabilecek işlemleri zaman, kullanıcı ve parent bağlamında incelemek için kullanılır.

**Ek alanlarla ne görebilirsin?** `KEEP`e `process.pid`, `process.hash.sha256` ve `event.code` ekleyebilirsin. İşlemin başarısı için ayrı sonuç/sonraki sistem durumu kanıtı gerekir; genel `event.outcome` her process-create kaydında komutun çıkış durumunu temsil etmez.

**İncele:** Yedekleme bakım işi mi, yetkisiz komut mu? Şifreleme/dosya değişikliği ve EDR sinyali eşlik ediyorsa olay müdahalesi önceliği yükselir. Komutun logda görünmesi başarıyla tamamlandığını kanıtlamaz.

### Q25 — LSASS dump komut satırı adayı [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE (cmd LIKE "*procdump*" AND cmd LIKE "*lsass*") OR (cmd LIKE "*comsvcs.dll*" AND cmd LIKE "*minidump*") OR cmd LIKE "*sekurlsa*"
| SORT @timestamp DESC
| KEEP @timestamp, host.name, user.name, process.executable, process.parent.executable, process.command_line
| LIMIT 100
```

**Açıklama:** LSASS belleğinin dökülmesiyle ilişkili seçili komut satırı kalıplarını arar. Kimlik bilgisi erişimi şüphesi taşıyan süreçleri incelemeye sunar; gerçek bellek erişimi veya dump dosyası oluşumu ayrıca doğrulanmalıdır.

**Ek alanlarla ne görebilirsin?** `KEEP`e `process.pid`, `process.parent.pid` ve `process.hash.sha256` eklenebilir. LSASS hedefi/erişim maskesi için Sysmon ProcessAccess veya EDR verisine pivot yap; `process.pid` bu sorguda otomatik olarak hedef LSASS PID’si değildir.

**Sınır:** Bellek erişim tespiti değildir; farklı dump yöntemlerini kaçırır. Sysmon Event 10/EDR ProcessAccess, hedef süreç ve erişim hakları ek kanıttır. Onaylı tanılama yazılımı FP olabilir.

### Q26 — Log temizleme ve denetim politikasına müdahale [L2 · LAB]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security")
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE event.code IN ("1102", "4719") OR (event.category == "process" AND (cmd LIKE "*wevtutil* cl *" OR cmd LIKE "*clear-eventlog*" OR (cmd LIKE "*auditpol*" AND cmd LIKE "*/clear*")))
| SORT @timestamp DESC
| KEEP @timestamp, _id, event.code, host.name, user.name, process.command_line, event.original
| LIMIT 100
```

**Açıklama:** Windows denetim logunun temizlenmesi, denetim politikasının değişmesi veya ilgili temizleme komutlarının görülmesini listeler. Başka bir şüpheli davranışın ardından görünürlüğün azaltılıp azaltılmadığını araştırmak için kullanılır.

**Ek alanlarla ne görebilirsin?** `KEEP`e `process.executable`, `process.parent.executable` ve `user.domain` ekleyebilirsin. Denetim olayı ile process-create olayı aynı alanları taşımaz; boş executable değerini kanıt yokluğu olarak yorumlamadan `event.code` ve ham kaydı kontrol et.

**FP:** Yetkili bakım / Group Policy. Olay zamanı, operatör ve değişiklik kaydını doğrula. Başka saldırı işaretlerinin ardından denetim kaybı varsa L3'e taşı.

### Q27 — Sysmon DNS Event 22 [L2 · HAM · VERİ]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "22"
| GROK event.original """source="%{DATA:raw_provider}""""
| WHERE raw_provider == "Microsoft-Windows-Sysmon"
| STATS event_count = COUNT(*), distinct_queries = COUNT_DISTINCT(dns.question.name) BY host.name, process.executable
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** Provider bilgisi ham kayıttan doğrulanan Sysmon DNS Event 22 olaylarını süreç ve host bazında sayar. DNS sorgusunu hangi executable’ın ürettiğini araştırmaya yardımcı olur; sorgu adı sayısının anlamlı olması için QueryName eşlemesi gerekir.

**Ek alanlarla ne görebilirsin?** `BY`a `user.name` ekleyerek aynı süreçteki hesapları ayırabilirsin. DNS adı doluysa `STATS`a `sample_names = TOP(dns.question.name, 5, "asc")` ekle. Bu endpoint DNS kaydıdır; ağ DNS logundan farklı olarak süreç ve host bağlamı sağlayabilir.

**Veri:** Sysmon DNS collection ve `QueryName → dns.question.name` eşlemesi gerekir. `event_count>0` ama `distinct_queries=0` ise DNS olmadığı sonucu çıkarma; alan ayrıştırılmamıştır. Agent kullanıldığında ham GROK yerine dolu `event.provider`/`winlog.provider_name` kullan. Sysmon ID'leri: [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).

<a id="network"></a>
## 7. FortiGate ve ağ trafiği

**Ortak yorum:** Bir log bir paket/akış/oturum özeti olabilir. `COUNT(*)`ı PPS veya bağlantı sayısı diye adlandırmadan kaynak formatını doğrula. Firewall allow kararı uygulama oturumu kurulduğunu, deny kararı saldırganın diğer yollardan engellendiğini kanıtlamaz.

### Q28 — Kaynak, hedef, port, uygulama ve eylem [L1 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate")
| STATS event_count = COUNT(*), last_seen = MAX(@timestamp) BY source.ip, destination.ip, destination.port, siem.device_action, network.application
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** Firewall olaylarını kaynak, hedef, port, cihaz kararı ve uygulamaya göre özetler. Hangi iletişimin yoğunlaştığını ve cihazın bunu kabul mü engelleme mi olarak kaydettiğini hızlıca görmeni sağlar.

**Ek alanlarla ne görebilirsin?** `BY`a kimliği bilinen trafik için `user.name`, servis ayrımı için `network.protocol` eklenebilir. `STATS`a `sent = SUM(source.bytes)` eklemek hacmi gösterir. Firewall verisindeki host etiketi yerine kaynak IP’yi esas al; uç nokta hostname’i ayrıca doğrulanmalıdır.

**Varyant:** Engellenenler için STATS öncesine `WHERE TO_LOWER(siem.device_action) IN ("deny", "blocked", "dropped")` ekle. Zaman grafiği için ham `@timestamp` yerine 5 dakikalık pencereyi gruplamaya ekle.

### Q29 — Nadir hedefler / en sık cihaz eylemleri [L1 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND destination.ip IS NOT NULL
| STATS event_count = COUNT(*), source_count = COUNT_DISTINCT(source.ip), last_seen = MAX(@timestamp) BY destination.ip
| SORT event_count ASC
| LIMIT 20
```

**Açıklama:** Seçilen aralıkta az sayıda firewall olayında görülen hedef IP’leri, onlara erişen kaynak sayısıyla listeler. Yeni veya alışılmadık hedefleri bulmak için bir başlangıç sağlar; nadirlik seçilen kaynağa ve süreye bağlıdır.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_ports = TOP(destination.port, 5, "asc")` ve `sample_apps = TOP(network.application, 3, "asc")` ekleyebilirsin. Hedef domain bilgisi gerçekten üretiliyorsa `destination.domain` ayrıca incelenebilir; IP’ye ait domaini otomatik doldurulmuş varsayma.

**Varyant:** `top action` için gruplamayı `BY siem.device_action`, sıralamayı `event_count DESC` yap. Nadir IP'yi uygulama/DNS/varlık bağlamıyla doğrula; yeni CDN IP'si FP olabilir.

### Q30 — Gönderilen / alınan MiB [L1/L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND source.ip IS NOT NULL AND destination.ip IS NOT NULL
| STATS event_count = COUNT(*), sent_bytes = SUM(source.bytes), received_bytes = SUM(destination.bytes) BY source.ip, destination.ip, destination.port
| EVAL sent_mib = ROUND(sent_bytes / 1048576.0, 2), received_mib = ROUND(received_bytes / 1048576.0, 2)
| SORT sent_mib DESC
| LIMIT 100
```

**Açıklama:** Her kaynak/hedef/port grubu için iki yöndeki byte sayaçlarını toplayıp MiB cinsine çevirir. Büyük transferlerin kimler arasında gerçekleştiğini ve ağırlıklı veri yönünü karşılaştırmayı sağlar.

**Ek alanlarla ne görebilirsin?** `BY`a `network.application` eklemek hacmi uygulamalara ayırır; `STATS`a `sample_accounts = TOP(user.name, 5, "asc")` eklemek bilinen hesapları gösterir. User eklemek kullanıcı bilgisi olmayan oturuma kimlik kazandırmaz; bu toplamı Squid yanıt byte’larıyla karıştırma.

**SPL karşılığı:** `sum(sentbyte)`, `sum(rcvdbyte)`, `round`; örneğin `WHERE sent_mib > 20` eklenebilir. MiB = 1.048.576 byte; MB = 1.000.000 byte. Aynı oturumun başlangıç/ara/bitiş sayaçları kümülatifse hepsini toplamak hacmi şişirir; bitiş kayıtlarını veya doğrulanmış delta'yı kullan.

### Q31 — Dikey port taraması: bir hedefte çok port [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND source.ip IS NOT NULL AND destination.ip IS NOT NULL AND destination.port IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(5 minutes, @timestamp)
| STATS event_count = COUNT(*), distinct_ports = COUNT_DISTINCT(destination.port), sample_ports = TOP(destination.port, 8, "asc") BY time_bucket, source.ip, destination.ip
| WHERE distinct_ports > 50
| SORT distinct_ports DESC
| LIMIT 100
```

**Açıklama:** Bir kaynak IP’nin aynı hedef IP üzerinde beş dakika içinde çok sayıda farklı porta ulaşmasını bulur. Tek makinenin açık servislerinin yoklanması gibi dikey tarama davranışlarını port çeşitliliğiyle öne çıkarır.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_actions = TOP(siem.device_action, 5, "asc")` veya `last_seen = MAX(@timestamp)` ekleyebilirsin. `destination.port`u BY’a ekleme; her port ayrı grup olur. `user.name`i BY’a eklemek de eşiği hesaplar arasında böler.

**Eşik:** 5 dakikada >50 farklı port. Keşif için >5 kullanılabilir; oyun/P2P ve tarayıcılar gürültü üretir. Onaylı zafiyet tarayıcısı, zaman ve hedef kapsamıyla doğrulanır. `BY destination.port` eklemek çeşitlilik ölçümünü bozar.

### Q32 — Yatay tarama: bir portta çok hedef [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND source.ip IS NOT NULL AND destination.ip IS NOT NULL AND destination.port IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(5 minutes, @timestamp)
| STATS event_count = COUNT(*), distinct_targets = COUNT_DISTINCT(destination.ip) BY time_bucket, source.ip, destination.port
| WHERE distinct_targets >= 20
| SORT distinct_targets DESC
| LIMIT 100
```

**Açıklama:** Bir kaynak IP’nin aynı port üzerinden kısa sürede birçok hedefe erişmesini seçer. Ağda aynı servisin hangi makinelerde açık olduğunu arayan yatay keşif davranışını incelemeye sunar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_targets = TOP(destination.ip, 5, "asc")` ve `sample_actions = TOP(siem.device_action, 5, "asc")` eklenebilir. `destination.ip`yi BY’a eklemek hedef çeşitliliğini bozar; taranan port zaten gruplama anahtarıdır.

**FP:** Envanter/izleme sunucusu. Hedef portun işlevi, allow/deny dağılımı ve kaynak makinedeki süreçler ile doğrula. Başarılı oturum açma eşlik ederse yatay hareket incelemesine geç.

### Q33 — SMB keşfi: 445 / 139 üzerinden çok host [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND destination.port IN (445, 139) AND source.ip IS NOT NULL AND destination.ip IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS event_count = COUNT(*), target_count = COUNT_DISTINCT(destination.ip), sample_targets = TOP(destination.ip, 5, "asc") BY time_bucket, source.ip
| WHERE target_count >= 10
| SORT target_count DESC
| LIMIT 100
```

**Açıklama:** SMB/NetBIOS portları üzerinden on dakika içinde birçok farklı hedefe erişen kaynakları bulur. Paylaşım keşfi veya yatay hareket hazırlığı olabilecek trafiği, normal dosya sunucusu kullanımıyla karşılaştırmak için kullanılır.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_ports = TOP(destination.port, 2, "asc")` ve `sample_accounts = TOP(user.name, 5, "asc")` ekleyebilirsin. SMB paylaşım adı ve erişilen dosya bu firewall özetinde yoktur; Windows paylaşım denetimi verisine geç.

**Düzeltme:** `dc(dest_ip) BY src_ip,dest_ip` her grupta genellikle 1 verir. Burada hedef IP gruplama anahtarından çıkarıldı. Dosya sunucusu taraması/dağıtım yazılımı FP olabilir; Security 4624 tip 3 ve dosya paylaşımı erişimleriyle pivot yap.

### Q34 — HOME_NET dışından izin verilen sıra dışı portlar [L2 · LAB]

**Parametre:** Aşağıdaki özel adres blokları örnek HOME_NET'tir. Kurumun gerçek IPv4/IPv6 ağları, VPN havuzları ve kendisine ait public bloklarıyla değiştir. HOME_NET dışında olmak internette yönlendirilebilir adres olmakla aynı değildir.

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND source.ip IS NOT NULL AND destination.ip IS NOT NULL
| WHERE NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7") AND CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
| WHERE TO_LOWER(siem.device_action) IN ("accept", "allowed") AND destination.port IS NOT NULL AND NOT destination.port IN (80, 443, 53)
| STATS event_count = COUNT(*), port_count = COUNT_DISTINCT(destination.port), sample_ports = TOP(destination.port, 5, "asc") BY source.ip, destination.ip
| SORT port_count DESC
| LIMIT 100
```

**Açıklama:** Tanımlanan kurum ağlarının dışından içindeki hedeflere, yaygın üç port dışında izin verilen trafiği listeler. Beklenmeyen biçimde dışarı açılmış servisleri ve firewall kural kapsamını gözden geçirmeyi sağlar.

**Ek alanlarla ne görebilirsin?** `BY`a `network.protocol` eklemek servis kırılımı verir. Profil hattında oluşturulmuş `siem.policy_id`, `siem.ingress_interface` ve `siem.egress_interface` kural/arayüz bağlamı sağlayabilir; mevcut CSV mapping’inde yoksa önce hamdan ayrıştır. NAT öncesi/sonrası adresler ayrıca eşlenmelidir.

**Kontrol:** NAT öncesi/sonrası alanlar, yön, yayınlanan servis ve firewall policy. 80/443/53'ün dışlanması onların güvenli olduğunu göstermez. Kaynak SPL'deki `src!="10.0.0.0/8"` yerine gerçek CIDR testi kullanıldı.

### Q35 — Yoğun engellenen kaynaklar [L1/L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND TO_LOWER(siem.device_action) IN ("deny", "blocked", "dropped") AND source.ip IS NOT NULL
| STATS blocked_count = COUNT(*), target_count = COUNT_DISTINCT(destination.ip), account = COUNT_DISTINCT(user.name), sample_applications = TOP(network.application, 5, "asc") BY source.ip
| WHERE blocked_count > 50
| SORT blocked_count DESC
| LIMIT 100
```

**Açıklama:** Firewall tarafından engellenen olayları kaynak IP bazında toplayarak en yoğun kaynakları çıkarır. Aynı kaynağın kaç hedefe ve kaç bilinen hesaba yayıldığını göstererek tekrar eden tarama veya yapılandırma sorunlarını araştırmayı kolaylaştırır.

**Ek alanlarla ne görebilirsin?** `STATS`a `port_count = COUNT_DISTINCT(destination.port)` veya `sample_targets = TOP(destination.ip, 5, "asc")` eklenebilir. `BY`a `siem.device_action` eklemek deny/blocked/dropped kararlarını ayırır ve her karar için eşiği yeniden uygular.

**FP / pivot:** Hatalı politika, eski istemci veya yetkili tarayıcı. Onaylı tarayıcı listesini Q62 yöntemiyle kapsam/süre bilgisiyle zenginleştir. Engellenen kaynağın izin verilen hareketlerini de Q28'de ara.

**Ülke varyantı:** Kaynaktaki engellenen Çin IP'leri örneği için, yalnızca `source.geo.country_iso_code` alanı gerçekten oluşturulup doldurulduktan sonra, STATS öncesine `WHERE source.geo.country_iso_code == "CN"` ekle. Bu alan mevcut lab mapping'inde yoktur; Q35'e şimdi eklemek `Unknown column` verir.

### Q36 — IPS imzaları ve cihaz kararı [L1/L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND rule.name IS NOT NULL
| STATS event_count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY rule.name, source.ip, destination.ip, siem.device_action
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** İmza adı bulunan FortiGate olaylarını kaynak, hedef ve cihaz kararıyla özetler. Tekrarlayan imza eşleşmelerini, olayın ne zaman başladığını ve cihazın yalnızca tespit mi yoksa engelleme mi bildirdiğini birlikte gösterir.

**Ek alanlarla ne görebilirsin?** `BY`a `destination.port` eklemek hedef servisi, `rule.id` doluysa eklemek imza kimliğini ayırır. `STATS`a `sample_accounts = TOP(user.name, 5, "asc")` eklenebilir. Kural adı olay sınıfıdır; istemci program adı veya saldırının başarı kanıtı değildir.

**Yorum:** `detected` engellendi anlamına gelmez; `dropped/blocked` ile ayır. İmza eşleşmesini uygulama yanıtı ve hedefteki süreç/dosya kanıtıyla doğrula. İmza adına bakarak exploit başarılı deme.

**Kaynak SPL'deki UTM URL varyantı:** URL alanları doldurulmuş FortiGate verisinde `rule.name IS NOT NULL` yerine `url.original IS NOT NULL` kullan; özet satırını `STATS event_count = COUNT(*), last_seen = MAX(@timestamp) BY url.original` yap. Burada `COUNT_DISTINCT(url.original) BY url.original` gereksizdir. Host/domain gruplaması için URL'den host ayrıştır; Q50'deki ikinci GROK'un girdisini `url.original` olarak değiştir. Labın boş URL alanı nedeniyle bu varyant mevcut veri üzerinde URL kapsamı sağlamaz.

### Q37 — İçeriden HOME_NET dışına yüksek aktarım [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND source.ip IS NOT NULL AND destination.ip IS NOT NULL
| WHERE CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7") AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
| WHERE TO_LOWER(siem.device_action) IN ("accept", "allowed")
| EVAL time_bucket = DATE_TRUNC(1 hour, @timestamp)
| STATS sent = SUM(source.bytes), received = SUM(destination.bytes), event_count = COUNT(*) BY time_bucket, source.ip, destination.ip
| EVAL sent_mib = ROUND(sent / 1048576.0, 2), traffic_ratio = sent / (COALESCE(received, 0) + 1.0)
| WHERE sent_mib >= 100 AND traffic_ratio >= 5
| SORT sent_mib DESC
| LIMIT 100
```

**Açıklama:** İç ağdaki bir kaynaktan kurum ağı dışına saatlik yüksek hacimli ve gönderim ağırlıklı transferleri seçer. Olağan indirme davranışından farklı olabilecek yüklemeleri, kaynak/hedef ve veri yönü üzerinden incelemeye sunar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_apps = TOP(network.application, 5, "asc")`, `sample_ports = TOP(destination.port, 5, "asc")` ve kimliği bilinen trafik için `sample_accounts = TOP(user.name, 5, "asc")` ekleyebilirsin. Dosya adı/içerik firewall byte sayacından elde edilmez; DLP, proxy veya endpoint kanıtı gerekir.

**FP:** Yedekleme, bulut senkronizasyonu, video yükleme. Byte yönü ve sayaç tekrarını Q30'a göre doğrula. Paylaşımlı bulut alan adı tek başına izin listesi gerekçesi değildir; kullanıcı, uygulama ve içerik bağlamı gerekir.

<a id="dns"></a>
## 8. DNS

**Ortak veri:** Örnekler ağ DNS kümelerini seçer; aynı sorgunun hem resolver hem Sysmon kaydını birlikte saymaz. `source.ip` resolver ise sonuç istemci sayısı değildir. Split DNS, cache, sorgu/yanıt çiftleri ve tekrarlar sayımı etkiler.

### Q38 — En sık sorgulanan alan adları [L1 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.dns", "dnsense.query") AND dns.question.name IS NOT NULL
| EVAL fqdn = TO_LOWER(dns.question.name)
| STATS query_count = COUNT(*), client_count = COUNT_DISTINCT(source.ip) BY fqdn
| SORT query_count DESC
| LIMIT 20
```

**Açıklama:** DNS sorgu adlarını küçük harfe çevirip en sık görülenleri ve bunları soran kaynak IP sayısını gösterir. Ortamın olağan domainlerini tanımak veya belirli bir istemcinin DNS davranışını daraltmak için kullanılır.

**Ek alanlarla ne görebilirsin?** `BY`a `source.ip` eklemek listeyi domain/istemci kırılımına dönüştürür. `STATS`a `sample_responses = TOP(dns.resolved_ip, 5, "asc")` eklemek varsa yanıt IP’lerini gösterir. `user.name` ancak DNS ürünü kimlik bilgisi üretiyorsa anlamlıdır; istemci hostname’i ve process alanları otomatik gelmez.

**Varyantlar:** STATS öncesinde belirli istemci için `source.ip == TO_IP("192.0.2.10")`, tek alan adı için `fqdn == "example.com"`. Kurumsal domain dışlamalarında yalnızca `fqdn=="example.com" OR fqdn LIKE "*.example.com"` gibi sınırlandırılmış eşleşmeler kullan; `*microsoft*` bir saldırgan alan adını da saklayabilir.

### Q39 — NXDOMAIN fırtınası ve oranı [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.dns", "dnsense.query") AND source.ip IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(5 minutes, @timestamp), nx_flag = CASE(TO_UPPER(dns.response_code) == "NXDOMAIN", 1, 0)
| STATS total = COUNT(*), nx = SUM(nx_flag), distinct_queries = COUNT_DISTINCT(dns.question.name) BY time_bucket, source.ip
| EVAL nxdomain_pct = ROUND(100.0 * nx / total, 1)
| WHERE nx >= 50 AND nxdomain_pct >= 60
| SORT nx DESC
| LIMIT 100
```

**Açıklama:** Her istemci ve beş dakikalık pencere için toplam DNS olayını, NXDOMAIN sayısını ve oranını hesaplar. Çok sayıda çözülemeyen isim üreten istemcileri normal sorgulardan ayırıp DGA veya resolver yapılandırması açısından incelemeyi sağlar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_names = TOP(dns.question.name, 5, "asc")` eklemek tüm pencerenin ad örneklerini verir; bunlar yalnızca NXDOMAIN örnekleri değildir. Resolver alanı doluysa `BY`a `siem.dns_resolver_ip` ekleyebilirsin. `dns.response_code`u BY’a eklemek mevcut oran hesabının anlamını değiştirir.

**FP:** Yanlış arama son eki, bozuk yazılım, hatalı resolver veya DGA. `total` içinde cevapsız sorgular da varsa oran gerçek yanıt oranı değildir; yalnızca yanıt loglarını seç. Alan adı çeşitliliği, süreç ve normal davranışla destekle.

### Q40 — Kayıtlı domain altında çeşitlilik [L2 · LAB · VERİ]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.dns", "dnsense.query") AND source.ip IS NOT NULL AND dns.question.registered_domain IS NOT NULL
| EVAL fqdn = TO_LOWER(dns.question.name), registered_domain = TO_LOWER(dns.question.registered_domain)
| STATS query_count = COUNT(*), distinct_names = COUNT_DISTINCT(fqdn), sample_names = TOP(fqdn, 5, "asc") BY source.ip, registered_domain
| WHERE distinct_names >= 20
| SORT distinct_names DESC
| LIMIT 100
```

**Açıklama:** Bir istemcinin aynı kayıtlı domain altında kaç farklı DNS adı sorduğunu sayar. Çok sayıda değişken alt ad üreten uygulamaları veya olası DNS tünelleme davranışını, domain sınırını koruyarak bulmaya yardımcı olur.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_responses = TOP(dns.response_code, 5, "asc")` ve `sample_query_types = TOP(dns.question.type, 5, "asc")` ekleyebilirsin; query type dolu değilse önce eşleme gerekir. `fqdn`i BY’a eklemek çeşitlilik eşiğini bozar. Domain bilgisi DNS’e aittir, istemci hostname’i değildir.

**Önkoşul:** `dns.question.registered_domain` Public Suffix List temelli doldurulmalı; canlı kontrolde boştu. `co.uk` gibi son ekler yüzünden son iki etiketi almak doğru genel çözüm değildir. Bu sorgu FQDN çeşitliliğini sayar; exfiltrasyon miktarını veya alt alan etiketlerinin entropisini ölçmez. Hazır kayıtlı domain yoksa bilinen soneki Q41 ile incele. [ECS DNS Fields](https://www.elastic.co/guide/en/ecs/8.17/ecs-dns.html).

### Q41 — Bilinen domainin altındaki sorgular [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.dns", "dnsense.query")
| EVAL fqdn = REPLACE(TO_LOWER(dns.question.name), "[.]$", "")
| WHERE fqdn LIKE "*.example.com"
| EVAL subdomain = REPLACE(fqdn, "[.]example[.]com$", ""), first_label = MV_SLICE(SPLIT(fqdn, "."), 0, 0)
| STATS query_count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY source.ip, subdomain, first_label
| SORT query_count DESC
| LIMIT 100
```

**Açıklama:** Belirli bir domainin altındaki DNS isimlerinden hem tam alt ad bölümünü hem ilk etiketi çıkarır. Değişken token, host kodu veya veri parçası gibi görünen alt adları kaynak IP ve tekrar zamanlarıyla karşılaştırmayı sağlar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_responses = TOP(dns.response_code, 3, "asc")` ve `sample_ip_values = TOP(dns.resolved_ip, 5, "asc")` eklenebilir. `BY`a `dns.question.type` eklemek A/AAAA/TXT ayrımı sağlar; bu alanın önce kaynakta üretildiğini doğrula.

**Parametre:** Hem wildcard hem regex içindeki `example.com` değiştirilir; regex noktasını `[.]` ile yaz. `subdomain` birden fazla etiketi korur. Sadece ilk etiketi almak aynı domain altındaki tüm hiyerarşiyi temsil etmez. Tekil payload benzeri değerler tünelleme adayıdır; CDN/telemetri de benzer görünür.

### Q42 — Uzun DNS isimleri [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.dns", "dnsense.query") AND dns.question.name IS NOT NULL
| EVAL name_length = LENGTH(dns.question.name)
| WHERE name_length >= 80
| STATS query_count = COUNT(*), max_name_length = MAX(name_length) BY source.ip, dns.question.name
| SORT max_name_length DESC
| LIMIT 100
```

**Açıklama:** DNS sorgu adının toplam uzunluğu belirlenen eşiği aşan kayıtları seçer. Uzun ve dinamik isimleri kaynak IP bazında görünür kılar; adı üreten uygulama veya veri aktarımı hipotezini araştırmak için kullanılır.

**Ek alanlarla ne görebilirsin?** `STATS`a `last_seen = MAX(@timestamp)` ve `sample_responses = TOP(dns.response_code, 3, "asc")` ekleyebilirsin. Sorgu tipi doluysa BY’a ekleyerek TXT ile A/AAAA’yı ayır. Uzun DNS adını kullanıcı veya süreçle bağlamak için ayrı kimlik/endpoint telemetrisi gerekir.

**Sınır:** Uzunluk DGA/şifreleme/entropi testi değildir. TXT sorgusu, yüksek çeşitlilik ve uç noktadaki süreçle birlikte değerlendir. DKIM, CDN ve güvenlik telemetrisi FP olabilir.

### Q43 — Engellenmesine rağmen tekrarlanan DNS [L1/L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.dns", "dnsense.query") AND TO_LOWER(siem.device_action) IN ("blocked", "denied", "sinkholed")
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS repeat_count = COUNT(*), last_seen = MAX(@timestamp) BY time_bucket, source.ip, dns.question.name, siem.content_category
| WHERE repeat_count >= 10
| SORT repeat_count DESC
| LIMIT 100
```

**Açıklama:** DNS güvenlik ürününün engellediği aynı isim için kısa sürede tekrarlanan sorguları bulur. Engellemeden sonra devam eden uygulama denemelerini veya kalıcı bağlantı arayışını istemci ve içerik kategorisiyle incelemeyi sağlar.

**Ek alanlarla ne görebilirsin?** `STATS`a `response_ips = TOP(dns.resolved_ip, 5, "asc")` eklemek varsa sinkhole/yanıt IP’lerini gösterir. `siem.policy_name` profil hattında doldurulmuşsa politika bazında ayrılabilir; kategoriyi veya cihaz kararını Windows Event ID gibi yorumlama.

**İncele:** Eski uygulama ayarı mı, kalıcı C2 denemesi mi? Resolver cevap IP'sini/sinkhole'u ve endpoint sürecini kontrol et. İçerik kategorisi tek başına kötü niyet kanıtı değildir.

<a id="web"></a>
## 9. HTTP ve Squid proxy

**Lab farkı:** Mevcut CSV hattında `url.domain` var; `url.path` ve `url.original` kontrol sırasında boştu. Aşağıdaki HAM sorgular labdaki native Squid satırından URL'yi çıkarır. JSON, IIS, zeek veya farklı access.log için desen aynen kullanılmaz. Ayrıştırma başarısını Q44 ile kontrol et; üretimde bir ingest parser ile `url.*` ve `user_agent.original` alanlarını kalıcı doldurmak tercih edilir.

**Alan sınırı:** Q44–Q50'ye istemci hostname'i için `host.name`/`host.hostname` ekleme. İstemci `source.ip`, erişilen web hedefi `raw_host`/`raw_domain` ile izlenir. `user.name` kimlik biliniyorsa kullanılabilir; UA/referrer bu labın genişletilmiş formatından gelir ve her Squid kurulumunda yoktur. `destination.ip` doğrudan origin yerine üst proxy/peer olabilir. Yanıt byte'ı, istemcinin yüklediği byte miktarı olarak yorumlanmaz.

### Q44 — Squid URL ayrıştırmasını doğrula [L1/L3 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD:raw_method} +%{NOTSPACE:raw_url} """
| STATS total = COUNT(*), parsed_count = SUM(CASE(raw_url IS NOT NULL, 1, 0))
| EVAL parse_success_pct = CASE(total > 0, ROUND(100.0 * parsed_count / total, 1), null)
| LIMIT 1
```

**Açıklama:** Seçilen Squid kayıtlarının kaçında ham URL’nin başarıyla çıkarılabildiğini ölçer. URL’ye dayalı diğer avları kullanmadan önce parser kapsamını kontrol eder; oran düşerse format değişikliği veya ayrıştırma uyumsuzluğu araştırılır.

**Ek alanlarla ne görebilirsin?** `STATS` sonuna `BY raw_method` eklemek ayrıştırma oranını HTTP metoduna göre gösterir; ayrışmayan kayıtlar null grubunda kalabilir. Ayrışan URL’leri görmek için bu özet yerine GROK sonrasında `KEEP source.ip, raw_url, raw_method` kullan. İstemci hostname’i ekleme.

**Kontrol:** Oran düşükse Q45–Q50'nin sessiz kalması temiz trafik anlamına gelmez. CONNECT isteğinde URL `host:port` olabilir; TLS çözme yoksa yol/içerik görünmeyebilir.

### Q45 — Script / executable indirme uzantıları [L1/L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL clean_url = REPLACE(TO_LOWER(raw_url), "[?#].*$", "")
| WHERE clean_url RLIKE ".*[.](ps1|exe|msi|bat|vbs|hta|dll|cab)"
| STATS request_count = COUNT(*), last_seen = MAX(@timestamp) BY source.ip, destination.ip, raw_url, http.response.status_code
| SORT request_count DESC
| LIMIT 100
```

**Açıklama:** Squid’in kaydettiği URL’lerde script veya çalıştırılabilir dosya uzantısı taşıyan istekleri bulur. Query-string ve fragment kaldırıldıktan sonra uzantıyı kontrol eder; istemci IP, hedef ve HTTP yanıtıyla indirme girişimini incelemeye sunar.

**Ek alanlarla ne görebilirsin?** `BY`a kimlik alanı doluysa `user.name`, istek türünü ayırmak için `http.request.method` ekle. Yanıt byte alanı doldurulmuşsa `STATS`a `response_bytes = SUM(http.response.bytes)` eklenebilir; mevcut CSV hattında dolu olduğunu varsayma. `host.name`/`host.hostname` istemciyi native Squid kaydından göstermez.

**FP:** Güncellemeler ve yazılım dağıtımı. Durum kodu/byte sayısı ve endpoint dosya-süreç kanıtıyla doğrula. Uzantısız veya URL-encoded yollar bu basit desenden kaçabilir. Kaynak SPL'deki en az üç olay eşiği istenirse `WHERE request_count >= 3` eklenir.

### Q46 — PowerShell User-Agent [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} +%{NOTSPACE} +%{NOTSPACE} +%{NOTSPACE} +"%{DATA:raw_referrer}" +"%{DATA:raw_user_agent}"$"""
| WHERE TO_LOWER(raw_user_agent) LIKE "*powershell*"
| STATS request_count = COUNT(*), last_seen = MAX(@timestamp), sample_urls = TOP(raw_url, 5, "asc") BY source.ip, destination.ip, raw_user_agent
| SORT request_count DESC
| LIMIT 100
```

**Açıklama:** Labın genişletilmiş Squid ham formatından User-Agent ve URL’yi çıkarıp PowerShell adı geçen istekleri toplar. Script tabanlı HTTP erişimlerini istemci, hedef ve istek örnekleriyle araştırmaya yardımcı olur.

**Ek alanlarla ne görebilirsin?** `BY`a `http.request.method` veya mevcut kimlik için `user.name` ekleyebilirsin. `STATS`a `error_count = SUM(CASE(http.response.status_code >= 400, 1, 0))` eklemek HTTP hata sayısını verir. UA, gerçek process adı/hash/PID değildir; `process.*` ve istemci hostname’i için endpoint verisine geç.

**Sınır:** UA istemci tarafından değiştirilebilir. PowerShell yazması süreç kanıtı değildir; yazmaması PowerShell'i dışlamaz. Q20–Q22 ile aynı host/zamanı karşılaştır. UA envanteri için WHERE satırını kaldır.

### Q47 — Çok sayıda URI yolu / web taraması [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| GROK raw_url """^https?://%{URIHOST:raw_host}(?<raw_path>/[^?#]*)"""
| WHERE raw_path IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS request_count = COUNT(*), distinct_paths = COUNT_DISTINCT(raw_path), error_count = SUM(CASE(http.response.status_code >= 400, 1, 0)) BY time_bucket, source.ip, raw_host
| WHERE distinct_paths > 50
| SORT distinct_paths DESC
| LIMIT 100
```

**Açıklama:** Aynı istemcinin aynı web hedefinde kısa sürede kaç farklı URI yoluna eriştiğini ölçer. Çok sayıda dosya veya endpoint deneyen web taramalarını, normal gezinme trafiğiyle kıyaslamak için yol çeşitliliği ve hata sayısını birlikte gösterir.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_url_paths = TOP(raw_path, 5, "asc")` ekle; kimlik varsa `sample_users = TOP(user.name, 5, "asc")` eklenebilir. `raw_host` URL’deki web hedefidir, istemci hostname’i değildir. `raw_path`ı BY’a eklemek çeşitlilik ölçümünü bozar.

**Yorum:** Query string çıkarıldı; cache-busting parametreleri yol sayısını şişirmez. Web uygulaması/arama botu FP olabilir. Status bazında ayrıntı için `BY`a `http.response.status_code` eklenebilir; bu eşiği alt gruplara böler. TLS görünürlüğü olmayan proxy'de web sunucusu/WAF logu gerekir.

### Q48 — Hassas dosya ve giriş yolu yoklaması [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*/.passwd*" OR u LIKE "*/etc/passwd*" OR u LIKE "*/etc/shadow*" OR u LIKE "*/wp-login.php*" OR u LIKE "*/.env*" OR u LIKE "*/.git/config*"
| STATS request_count = COUNT(*), last_seen = MAX(@timestamp) BY source.ip, destination.ip, raw_url, http.response.status_code
| SORT request_count DESC
| LIMIT 100
```

**Açıklama:** Squid URL’lerinde parola dosyası, ortam yapılandırması, Git bilgisi veya WordPress giriş yolu gibi hassas yolları arar. Bir istemcinin dosya keşfi ya da giriş sayfası yoklaması yapıp yapmadığını yanıt kodlarıyla incelemeyi sağlar.

**Ek alanlarla ne görebilirsin?** `BY`a `http.request.method` ve kimliği mevcutsa `user.name` eklenebilir. Q49’daki ham ayrıştırmayı uygulayıp `proxy_result` ve `mime`yi gruplamaya eklemek cihaz kararını ve içerik türünü ayırır. Native Squid satırından istemci hostname’i ya da dosyanın gerçekten okunduğu sonucu çıkmaz.

**Düzeltme:** Bu yollar her zaman phishing değildir; hassas dosya keşfi, traversal veya normal WordPress girişi olabilir. 200 yanıtı dosyanın açığa çıktığını kanıtlamaz; uygulama hata sayfası da 200 dönebilir. Yanıt içeriği ve WAF/uygulama kanıtı gerekir.

### Q49 — Proxy 4xx/5xx ve 403 ayrımı [L1 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access") AND http.response.status_code >= 400
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE:proxy_result} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} +%{NOTSPACE} +%{NOTSPACE} +%{NOTSPACE:mime}.*"""
| STATS request_count = COUNT(*) BY source.ip, raw_url, http.response.status_code, http.request.method, proxy_result, mime
| EVAL status_label = CASE(http.response.status_code == 403, "HTTP 403", "other HTTP error")
| SORT request_count DESC
| LIMIT 100
```

**Açıklama:** HTTP 4xx/5xx dönen Squid isteklerini URL, istemci, metot, proxy sonuç kodu ve MIME türüne göre sayar. İstemci erişim sorunlarını, proxy engelini ve web sunucusu hatasını ayrı bağlamlarla değerlendirmek için kullanılır.

**Ek alanlarla ne görebilirsin?** `STATS`a `last_seen = MAX(@timestamp)` eklemek hatanın güncelliğini gösterir; kimlik varsa `BY`a `user.name` eklenebilir. `proxy_result` cache/proxy kararı, HTTP kodu yanıt durumudur. Uç nokta hostname’i üretmeyen bu kaynağa `host.name` ekleyerek istemci kimliği çıkarma.

**Varyant:** Yalnızca 4xx için `<500`; bütün dağılım için `>=400` filtresini kaldır. Bilinen istisna için exact `raw_url != "mtalk.google.com:5228"` eklenebilir; hedefin doğru ayrıştırıldığını doğrula. 403'ün proxy politikası mı upstream sunucu mu olduğunu `proxy_result` ve ham kayıtla ayır.

### Q50 — Proxy hedef host dağılımı [L1/L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| GROK raw_url """^(?:https?://)?%{IPORHOST:raw_domain}(?::[0-9]+)?(?:/|$)"""
| WHERE raw_domain IS NOT NULL
| STATS request_count = COUNT(*), client_count = COUNT_DISTINCT(source.ip) BY raw_domain
| SORT request_count DESC
| LIMIT 100
```

**Açıklama:** Squid URL’sinden web hedefinin domainini veya IP’sini çıkarıp istek ve istemci sayısıyla sıralar. En çok erişilen web hedeflerini görmek için kullanılır; URL yolu ve port ayrıntısını hedef host başlığı altında toplar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_source_ips = TOP(source.ip, 5, "asc")` ve `sample_urls = TOP(raw_url, 5, "asc")` ekle. `BY`a `user.name` eklemek yalnızca kayıtlı kimlikleri ayırır. `raw_domain` erişilen hedefi gösterir; kaynak bilgisayarın hostname’i değildir.

**Sınır:** URI userinfo/özel IPv6 gösterimleri için tam URL parser gerekir. Bu host gruplamasıdır; kayıtlı domain gruplaması değildir. Kaynak SPL'deki `split(url,".")[1]`, URL şeması/portu ve public suffix nedeniyle güvenilir değildir.

<a id="vpn"></a>
## 10. VPN

**Veri notu:** Mevcut FortiGate profilindeki VPN `event.category` sabiti ağ olabilir; yalnızca `event.category="authentication"` filtresi VPN girişlerini kaçırır. Aşağıdaki sorgular ham `subtype="vpn"` ve `action` üzerinden ilerler. Uzaktaki istemci IP'si ile tünel içinde verilen IP'yi ayrı tut.

### Q51 — VPN oturum zaman çizelgesi ve atanan IP [L1/L2 · HAM]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate")
| GROK event.original """subtype="%{DATA:vpn_subtype}""""
| WHERE vpn_subtype == "vpn"
| GROK event.original """remote_ip="%{IP:vpn_remote}""""
| GROK event.original """tunnelip="%{IP:vpn_assigned}""""
| EVAL client_ip = COALESCE(TO_IP(vpn_remote), source.ip)
| SORT @timestamp ASC
| KEEP @timestamp, _id, user.name, client_ip, vpn_assigned, siem.device_action, event.outcome, event.original
| LIMIT 200
```

**Açıklama:** FortiGate VPN olaylarında dış istemci IP’sini ve tünelde verilen IP’yi ham kayıttan çıkararak oturum hareketlerini zaman sırasına koyar. VPN’e giriş yapan hesabı, bağlantı kaynağını ve sonrasında iç ağda aranacak adresi belirlemeyi sağlar.

**Ek alanlarla ne görebilirsin?** `KEEP`e mevcut `event.action` eklenebilir; profil hattında doldurulmuşsa `siem.vpn_type` ve `event.reason` VPN türünü/hata nedenini gösterir. Tünel tipi için gerekirse ham `vpntype` alanını çıkar. Atanan IP’den otomatik hostname veya cihaz sahipliği sonucu çıkarma.

**Parametre:** Belirli kullanıcı için STATS/SORT öncesine kullanıcı filtresi ekle; birden fazla kaynak için `client_ip IN (TO_IP("192.0.2.10"), TO_IP("198.51.100.20"))`. Atanan IP'yi sonraki iç ağ trafiğinde Q05 ile ara; yeniden atama zamanlarını dikkate al.

### Q52 — VPN giriş hataları ve aynı pencerede başarı [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND user.name IS NOT NULL
| GROK event.original """subtype="%{DATA:vpn_subtype}""""
| WHERE vpn_subtype == "vpn"
| GROK event.original """remote_ip="%{IP:vpn_remote}""""
| EVAL client_ip = COALESCE(TO_IP(vpn_remote), source.ip), a = TO_LOWER(siem.device_action), time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| WHERE client_ip IS NOT NULL AND a IN ("ssl-login-fail", "ssl-login-failure", "step-up-mfa-fail", "ssl-login-success")
| STATS error_count = SUM(CASE(a IN ("ssl-login-fail", "ssl-login-failure", "step-up-mfa-fail"), 1, 0)), success_count = SUM(CASE(a == "ssl-login-success", 1, 0)), last_seen = MAX(@timestamp) BY time_bucket, user.name, client_ip
| WHERE error_count >= 3 AND success_count >= 1
| SORT error_count DESC
| LIMIT 100
```

**Açıklama:** Aynı kullanıcı ve uzak IP için on dakikalık pencerede VPN/MFA hatalarıyla birlikte en az bir başarılı VPN girişi bulunan grupları seçer. Hata sonrası erişim ihtimalini araştırmak için aday üretir; olayların gerçek sırası ayrıca açılmalıdır.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_actions = TOP(a, 5, "asc")` eklemek hata türlerini gösterir. Tünel IP’si gerekiyorsa Q51’deki GROK satırını STATS öncesine taşıyıp `sample_vpn_ips = TOP(vpn_assigned, 5, "asc")` ekle; alan bu sorguda kendiliğinden oluşmaz.

**Sınır:** Birlikte görülme sorgusudur; önce hata sonra başarı sırasını kanıtlamaz. Q51 ile sırayı, MFA sonucunu ve cihaz bağlamını doğrula. Eylem sözlüğünü kendi FortiOS loglarınla genişlet; `deny` gibi genel trafik kararlarını login hatası olarak sayma.

### Q53 — Bir kullanıcının birden fazla ülkeden VPN başarısı [L2/L3 · HAM]

**Lab yaklaşımı:** Ham örnekler `Geo=TR` gibi bir etiket içeriyor. Aşağıdaki ülke alanı bu etiketi okur; bağımsız GeoIP doğrulaması değildir. Gerçek kurulumda doldurulmuş `source.geo.country_iso_code` kullan.

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND siem.device_action == "ssl-login-success" AND user.name IS NOT NULL
| GROK event.original """subtype="%{DATA:vpn_subtype}""""
| WHERE vpn_subtype == "vpn"
| GROK event.original """Geo=(?<raw_country>[A-Z]{2})"""
| WHERE raw_country IS NOT NULL
| EVAL time_bucket = DATE_TRUNC(1 hour, @timestamp)
| STATS country_count = COUNT_DISTINCT(raw_country), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), sample_countries = TOP(raw_country, 5, "asc") BY time_bucket, user.name
| WHERE country_count >= 2
| SORT last_seen DESC
| LIMIT 100
```

**Açıklama:** Bir saat içinde aynı hesabın başarılı VPN girişlerinde birden fazla ülke etiketi görülmesini bulur. Beklenmeyen coğrafi çeşitliliği araştırmaya yönlendirir; labdaki ülke bilgisi bağımsız konum ölçümü değil ham Geo etiketidir.

**Ek alanlarla ne görebilirsin?** Q51’deki `remote_ip` GROK’unu STATS öncesine ekleyip `sample_ip_values = TOP(vpn_remote, 5, "asc")` ile uzak adresleri görebilirsin. Ülke veya IP’yi BY’a eklersen mevcut çeşitlilik mantığını değiştirirsin. Gerçek cihaz konumu/hostname için başka telemetri gerekir.

**Yorum:** Bu, bir saatte çok ülke adayıdır; impossible travel hesabı değildir. VPN çıkış noktası, mobil operatör, GeoIP hatası veya ortak hesap FP olabilir. Mesafe/zaman, ardışık oturumlar ve cihaz kimliği doğrulanmadan hesap ele geçirilmiş sayılmaz. Türkiye filtresi için ham satırda `raw_country=="TR"`; ülke adı alanında `"Turkey"` yerine kaynağın sözlüğünü doğrula.

<a id="integrations"></a>
## 11. Exchange ve EDR entegrasyon şablonları

Bu bölüm kaynak SPL kapsamını korur. **Mevcut labda Exchange, CrowdStrike veya SentinelOne verisi doğrulanmadı.** `esql-template` blokları gerekli alanlar ve veri kümeleri oluşmadan çalıştırılmaz. İndeks/dataset adları aşağıda bir normalizasyon sözleşmesidir, resmi entegrasyonun varsayılan adı iddiası değildir.

### Q54 — Exchange alıcı ve teslim zaman çizelgesi [L1/L2 · ŞABLON]

**Gerekli:** `event.dataset=exchange.message_tracking`, `email.from.address`, çok değerli olabilen `email.to.address`, `email.subject`, `email.message_id`, doğrulanmış `event.action`. Teslim eylemi örnekte `delivered` kabul edilir; native `DELIVER` kullanıyorsan filtreyi ona göre değiştir.

```esql-template
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 7 days AND @timestamp < NOW()
| WHERE event.dataset == "exchange.message_tracking"
| MV_EXPAND email.to.address
| WHERE TO_LOWER(email.to.address) LIKE "*analyst.example*"
| SORT @timestamp DESC
| KEEP @timestamp, _id, host.name, email.message_id, email.from.address, email.to.address, email.subject, event.action
| LIMIT 200
```

**Açıklama:** Seçilen alıcıyla eşleşen e-posta tracking kayıtlarını, gönderen, konu, mesaj ID ve teslim aşamasıyla zaman çizelgesinde gösterir. Şüpheli iletinin hangi kayıtlarda geçtiğini bulmak ve teslim olayını diğer aktivitelerle ilişkilendirmek için kullanılır.

**Ek alanlarla ne görebilirsin?** Entegrasyon bunları dolduruyorsa `KEEP`e `source.ip` ve `destination.ip` ekleyerek mail sunucuları arasındaki hop’u görebilirsin. `host.name` mail logunu üreten sunucu olabilir; alıcının bilgisayarı değildir. Ek adı/hash/URL için ayrı mail güvenliği ayrıştırması gerekir.

**Varyant:** Prefix için `"analyst.example*"`, kesin alıcı için `=="analyst.example@example.com"`; teslim için `event.action=="delivered"`. `MV_EXPAND` 8.17'de teknik önizlemedir; çok alıcılı iletiyi birden fazla satıra açar. Sayı artık mesaj sayısı değildir. Konu+alıcı üzerinden dedup farklı mesajları birleştirebilir; mesaj ID'sini ve tracking aşamasını kullan. Teslim, kullanıcının bağlantıya tıkladığını kanıtlamaz.

### Q55 — Alıcı domaini ve dışarıya e-posta dağılımı [L2 · ŞABLON]

**Gerekli:** Q54 alanları; adreslerin display-name olmadan normalize edilmesi. `example.com` kurum domaini olarak değiştirilir.

```esql-template
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset == "exchange.message_tracking" AND event.action == "delivered"
| MV_EXPAND email.to.address
| EVAL address = TO_LOWER(email.to.address)
| GROK address """^[^@]+@(?<recipient_domain>[^@]+)$"""
| WHERE recipient_domain IS NOT NULL AND recipient_domain != "example.com"
| STATS recipient_rows = COUNT(*), distinct_messages = COUNT_DISTINCT(email.message_id), sample_senders = TOP(email.from.address, 5, "asc") BY recipient_domain
| SORT distinct_messages DESC
| LIMIT 100
```

**Açıklama:** Teslim edildi olarak normalize edilen mesajları dış alıcı domainlerine göre özetler. Alıcı satırıyla farklı mesaj sayısını ayrı vererek çok alıcılı mesajları, dış iletişim yoğunluğunu ve gönderen örneklerini incelemeyi sağlar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_subjects = TOP(email.subject, 3, "asc")` ve `last_seen = MAX(@timestamp)` eklenebilir. Gönderen bazında ayırmak için normalizasyonu doğrulanmış `email.from.address`ı BY’a ekle; çok değerli gönderen varsa grupların sayım anlamını tekrar kontrol et.

**Kontrol:** Çok alıcı, dağıtım listesi, transport hop'ları ve çok değerli gönderen alanları sayımı etkiler. Yüksek hacim müşteri iletişimi olabilir; DLP, ek boyutu ve hesap bağlamı gerekir. İç alt domainler ayrıca allowlist ile kapsanır.

### Q56 — CrowdStrike / SentinelOne kullanıcı-host etkinliği [L1/L2 · LAB · VERİ]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE TO_LOWER(observer.vendor) IN ("crowdstrike", "sentinelone")
| STATS event_count = COUNT(*), user_count = COUNT_DISTINCT(user.name), sample_users = TOP(user.name, 5, "asc"), last_seen = MAX(@timestamp) BY host.name, event.dataset, event.action
| SORT last_seen DESC
| LIMIT 100
```

**Açıklama:** CrowdStrike/SentinelOne olarak normalize edilen olayları host, veri kümesi ve eylem bazında toplar. Hangi endpointte ne tür EDR etkinliği görüldüğünü ve kaç kullanıcıyla ilişkilendiğini hızlıca karşılaştırmayı sağlar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_executables = TOP(process.executable, 5, "asc")` veya `sample_rules = TOP(rule.name, 5, "asc")` eklenebilir; yalnızca entegrasyon bu alanları dolduruyorsa anlamlıdır. EDR uyarısı, envanter ve süreç telemetrisi aynı alan kapsamına sahip değildir.

**Veri:** Vendor ve kullanıcı/host alanları normalize edilmeli. Bu labda vendor filtresinin boş dönmesi beklenir. Gerçek entegrasyon yalnızca dataset dolduruyorsa filtreyi Q02'deki dataset ile değiştir. Kullanıcı bazlı istisna gerekiyorsa kullanıcı hâlâ satırdayken uygula; STATS sonrası olmayan `user.name` üzerinde lookup yapma.

### Q57 — SentinelOne site ve kullanıcı kırılımı [L2 · ŞABLON]

**Gerekli sözleşme:** Native `siteName → siem.edr_site_name`, `suser → user.name`, doğrulanmış `observer.vendor="SentinelOne"`. Alan adı entegrasyonda farklıysa değiştir.

```esql-template
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE TO_LOWER(observer.vendor) == "sentinelone"
| STATS event_count = COUNT(*), user_count = COUNT_DISTINCT(user.name), last_seen = MAX(@timestamp) BY host.name, siem.edr_site_name, event.dataset
| SORT user_count DESC
| LIMIT 100
```

**Açıklama:** SentinelOne olaylarını site, host ve veri kümesi bazında sayarak bir makinede kaç farklı kullanıcı görüldüğünü özetler. Site kapsamını ve çok kullanıcılı sistemleri karşılaştırmak için kullanılır.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_accounts = TOP(user.name, 5, "asc")` ekleyebilirsin. `agent.id` entegrasyon tarafından eşlenmişse aynı adlı cihazları ayırmak için BY’a eklenebilir; mevcut labda var sayılmaz. Site adı da tanımlanan özel eşleme sözleşmesine bağlıdır.

**FP / pivot:** Ortak terminal sunucusu birçok kullanıcı üretir. Site/host rolüne göre kıyasla; EDR detection ID, süreç ağacı ve ajan sağlığıyla devam et.

<a id="l3"></a>
## 12. L3 — Baseline, zenginleştirme ve korelasyon

### Q58 — NXDOMAIN: geçmiş saatlere göre sapma [L3 · LAB]

**Amaç:** Kaynaktaki `eventstats avg + 2*stdev` fikrini 8.17'de iki STATS aşamasıyla uygula. Son tamamlanmış saati önceki saatlerle karşılaştırır; devam eden saati dışarıda bırakır.

```esql
FROM logs-security-*
| WHERE @timestamp >= DATE_TRUNC(1 hour, NOW()) - 48 hours AND @timestamp < DATE_TRUNC(1 hour, NOW())
| WHERE event.dataset IN ("security.dns", "dnsense.query") AND source.ip IS NOT NULL
| EVAL hour_bucket = DATE_TRUNC(1 hour, @timestamp)
| STATS nx = SUM(CASE(TO_UPPER(dns.response_code) == "NXDOMAIN", 1, 0)) BY source.ip, hour_bucket
| EVAL is_historical = hour_bucket < DATE_TRUNC(1 hour, NOW()) - 1 hour, nx2 = 1.0 * nx * nx
| STATS n = SUM(CASE(is_historical, 1, 0)), total = SUM(CASE(is_historical, nx, TO_LONG(0))), sum_squares = SUM(CASE(is_historical, nx2, 0.0)), last_hour_nx = SUM(CASE(NOT is_historical, nx, TO_LONG(0))), last_hour_present = SUM(CASE(NOT is_historical, 1, 0)) BY source.ip
| WHERE n >= 12 AND last_hour_present == 1
| EVAL mean = 1.0 * total / n
| EVAL variance = GREATEST(0.0, (sum_squares - 1.0 * total * total / n) / (n - 1))
| EVAL std_deviation = SQRT(variance)
| WHERE last_hour_nx >= 50 AND last_hour_nx > mean + 2.0 * std_deviation
| SORT last_hour_nx DESC
| LIMIT 100
```

**Açıklama:** Son tamamlanmış saatin NXDOMAIN sayısını, aynı kaynak IP’nin önceki gözlenen saatlerinden hesaplanan ortalama ve standart sapmayla karşılaştırır. Sabit hacim eşiğinin yanında istemcinin kendi geçmişine göre belirgin artışları bulmayı amaçlar.

**Ek alanlarla ne görebilirsin?** Resolver bazında kıyaslama için dolu `siem.dns_resolver_ip` alanını iki STATS aşamasının da BY listesine ekle. `dns.question.type` ile ayrı baseline istiyorsan aynı kural geçerlidir. Birinci STATS’ın düşürdüğü alanı yalnızca en sondaki KEEP’e ekleyemezsin.

**İstatistik:** `n-1` ile örneklem standart sapması kullanılır. Hiç DNS kaydı olmayan saatler otomatik sıfır doldurulmaz; baseline yalnızca gözlenen saatlerdir. ≥12 gözlenen geçmiş saat şartı vardır. Saldırıyla kirlenmiş baseline, mesai değişimi ve veri kesintisi sonucu etkiler. Üretimde eksik saatleri ayrı veri sağlığı olarak izle, hafta/saat/host rolüne göre daha uzun baseline kur. Bu labın kısa geçmişinde boş sonuç normal olabilir.

### Q59 — Son bir saatte ilk görülen executable/hash [L3 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 7 days AND @timestamp < NOW()
| WHERE event.category == "process" AND process.hash.sha256 IS NOT NULL
| STATS first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), event_count = COUNT(*), host_count = COUNT_DISTINCT(host.name), sample_paths = TOP(process.executable, 3, "asc") BY process.hash.sha256
| WHERE first_seen >= NOW() - 1 hour AND host_count <= 2
| SORT first_seen DESC
| LIMIT 100
```

**Açıklama:** Son yedi günlük süreç verisinde ilk kez son bir saat içinde görülen ve az sayıda hostta bulunan SHA-256 değerlerini seçer. Yeni veya sınırlı yayılmış executable’ları dağıtım ve davranış bağlamında incelemeye yönlendirir.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_hosts = TOP(host.name, 5, "asc")` ve `sample_accounts = TOP(user.name, 5, "asc")` eklemek nerede/kimde görüldüğünü gösterir. Hash ve hostu birlikte BY’a koyarsan ilk görülme ve yayılım hesabı hash/host düzeyine değişir.

**Sınır:** İlk görülme yalnızca sorgulanan 7 günlük veri içindir. Retention/ajan kesintisi ve yeni kurulum FP yaratır. Hash'i imza, dağıtım kaydı ve davranışla değerlendir. Bu sorgu malware hash listesi kullanmaz.

### Q60 — Log kaynağının sessizleşmesi [L1/L3 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 7 days AND @timestamp < NOW()
| WHERE host.name IS NOT NULL
| STATS last_seen = MAX(@timestamp), event_count = COUNT(*) BY event.dataset, host.name
| EVAL silent_minutes = DATE_DIFF("minutes", last_seen, NOW())
| WHERE silent_minutes >= 30
| SORT silent_minutes DESC
| LIMIT 100
```

**Açıklama:** Daha önce log göndermiş hostların son görülme zamanından bu yana geçen süreyi hesaplar. Beklenen gönderim sıklığına göre uzun süre sessiz kalan uç noktaları belirleyerek ajan, bağlantı veya görünürlük kesintisini araştırmayı sağlar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_products = TOP(observer.product, 3, "asc")` eklenebilir. Squid istemcileri için `host.name` kullanma: proxy sağlığı için doğrulanmış collector/observer kimliği, istemci aktivitesi için `source.ip` gerekir. Hiç istek yapmayan bir istemciyi kaynak kesintisi sayma.

**Sınır:** Son 7 günde hiç görünmeyen hostlar çıkmaz. Host adı cihazı temsil etmeyen kaynaklarda observer/agent kimliği gerekir. Beklenen cihaz envanteri ve gönderim sıklığıyla karşılaştır; laptop uyku hali FP olabilir. Aktif saldırı sonrası log kesintisi önceliklidir.

### Q61 — Veri kalitesi: yinelenen event ID ve parse etiketleri [L3 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.id IS NOT NULL
| STATS copy_count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY event.dataset, host.name, event.id
| WHERE copy_count > 1
| SORT copy_count DESC
| LIMIT 100
```

**Açıklama:** Aynı veri kümesi ve host içinde aynı event ID ile birden fazla kayıt bulunmasını işaretler. Tekrar ingest edilen olayları araştırmayı sağlar; ID’nin kaynağa özgü anlamı nedeniyle tekrar eden her ID mükerrer belge değildir.

**Ek alanlarla ne görebilirsin?** `STATS`a `distinct_raw_events = COUNT_DISTINCT(event.original)` ve `distinct_timestamps = COUNT_DISTINCT(@timestamp)` ekleyerek kayıtların içerik/zaman bakımından ayrılıp ayrılmadığını görebilirsin. Bu labın native Squid satırı istemci hostname’i/event ID’si sağlamaz; bu kaynağa aynı kimlik varsayımını taşıma.

**Kontrol:** Event ID'nin küresel benzersizliği garanti değildir; Windows record ID reboot/kanal bağlamı, flow ID ise ara kayıtlar için tekrar edebilir. Aynı `event.original`, kaynak ve olay zamanı ile doğrula. Ayrıştırma hatası avı için Q03'e `tags IS NOT NULL` filtresi ekle; `_grokparsefailure`, `_dateparsefailure`, `_siem_invalid_json` gibi gerçek etiketleri incele. Bu sorgu veri silmez.

### Q62 — Onaylı tarayıcı ve servis hesabı bağlamı [L3 · ŞABLON]

**8.17 yöntemi:** `ENRICH`. Policy'yi analist sorgusu oluşturmaz. SOC mühendisinin kaynak indeks + policy'yi önceden oluşturup çalıştırması gerekir. Hazırlık sözleşmesi:

| Policy | Match alanı / türü | Enrich alanları |
|---|---|---|
| `soc_scanner_context` | `ip` / ip | `owner` keyword, `approved` boolean, `valid_until` date |
| `soc_user_context` | `user_key` / keyword | `is_service` boolean, `is_privileged` boolean, `owner` keyword |
| `soc_last_login_geo` | `user_key` / keyword | `last_country` keyword, `baseline_at` date |

IP ve kullanıcı anahtarları policy ile sorguda aynı tür/normalizasyonda olmalı. Çok tenant/domain ortamında `user_key` yalnızca kısa isim olmamalı. Her anahtara tek güncel kayıt ve istisna kapsamı tanımla. Enrich, policy son çalıştırıldığındaki snapshot'ı kullanır; kaynak indeks değişince yenilenmesi gerekir. [Elastic 8.17 enrichment](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-enrich-data.html).

```esql-template
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND TO_LOWER(siem.device_action) IN ("deny", "blocked", "dropped") AND source.ip IS NOT NULL
| STATS blocked_count = COUNT(*), target_count = COUNT_DISTINCT(destination.ip) BY source.ip
| WHERE blocked_count > 50
| ENRICH soc_scanner_context ON source.ip WITH scanner_owner = owner, scanner_approved = approved, scanner_valid_until = valid_until
| EVAL valid_exception = COALESCE(scanner_approved, false) AND COALESCE(scanner_valid_until > NOW(), false)
| SORT blocked_count DESC
| LIMIT 100
```

**Açıklama:** Yoğun engellenen firewall kaynaklarına, önceden hazırlanmış tarayıcı envanterinden sahip, onay ve geçerlilik bilgisi ekler. Sorgunun sonucu davranışla izin bağlamını yan yana gösterir; eşleşen kaynağı otomatik olarak sonuçtan silmez.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_ports = TOP(destination.port, 5, "asc")` eklemek tarama kapsamını incelemeye yardımcı olur. Hedef kapsamı veya bakım zamanı gibi yeni envanter alanlarını görmek için önce policy’nin enrich_fields listesine ekleyip policy’yi yenile; yalnızca WITH yazmak yeni veri oluşturmaz.

**Neden otomatik dışlanmıyor?** Yetkili tarayıcı ele geçirilebilir; onay zamanı, hedef kapsamı ve bakım penceresi ayrıca gerekir. `NOISY_USERS` listesine kalıcı bir kullanıcı ekleyerek tüm davranışını gizleme. Kullanıcı policy'sini Q16'daki `BY user.name...` sonrası, domain/tenant içeren anahtar korunuyorsa uygulayabilirsin.

### Q63 — VPN ülkesi ile geçmiş giriş ülkesi karşılaştırması [L3 · ŞABLON]

**Gerekli:** Doğrulanmış VPN başarı kayıtlarında `source.geo.country_iso_code`; Q62'deki `soc_last_login_geo`. Örnek, UPN/tenant kapsamı zaten normalize edilmiş `user.name`i `user_key` kabul eder. Baseline geçerli pencerenin öncesinden ve en fazla 30 gün eski olmalı.

```esql-template
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate") AND siem.device_action == "ssl-login-success" AND user.name IS NOT NULL AND source.geo.country_iso_code IS NOT NULL
| EVAL user_key = TO_LOWER(user.name)
| ENRICH soc_last_login_geo ON user_key WITH previous_country = last_country, baseline_timestamp = baseline_at
| WHERE baseline_timestamp < NOW() - 24 hours AND baseline_timestamp >= NOW() - 30 days
| WHERE previous_country IS NOT NULL AND source.geo.country_iso_code != previous_country
| SORT @timestamp DESC
| KEEP @timestamp, user.name, source.ip, source.geo.country_iso_code, previous_country, baseline_timestamp
| LIMIT 100
```

**Açıklama:** Başarılı VPN girişinin ülkesini, kullanıcı için önceden kaydedilmiş ve geçerli yaştaki son giriş ülkesiyle karşılaştırır. Yeni bir ülkeden erişimi incelemeye çıkarır; referans kaydının güncel olaydan eski olması kıyaslamanın anlamını korur.

**Ek alanlarla ne görebilirsin?** `KEEP`e yalnızca aynı VPN kaydında doldurulmuş `siem.vpn_tunnel_ip` veya `event.reason` eklenebilir. Geçmiş IP’yi görmek için baseline üreticisinin onu saklaması, policy’nin zenginleştirmesi ve WITH/KEEP’te korunması gerekir; ülke alanından IP ya da cihaz hostname’i türetilmez.

**Sınır:** Ülke değişimi seyahat hızı değildir. Kaynak SPL'deki `latest(time)` ve `latest(ip)` birlikteliği burada varsayılmadı: baseline üreticisi en son girişin **aynı kaydından** zaman+ülke+IP seçmeli. Güncel olayı baseline'a önce yazmak anomaliyi saklar. `outputlookup` yerine ayrı zamanlanmış bakım/API/Transform tasarımı gerekir; bu rehber ortamda böyle bir görev kurmaz. Labda GeoIP downloader kapalıdır; ülke alanının kendiliğinden oluşması beklenmez.

### Q64 — Ağ ve süreç sinyallerini aynı host/zamanda daralt [L3 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE host.name == "HOST-EXAMPLE"
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp), cmd = TO_LOWER(process.command_line)
| EVAL process_signal = CASE(event.category == "process" AND (cmd LIKE "*-enc*" OR cmd LIKE "*vssadmin*delete*"), 1, 0), network_signal = CASE(destination.ip IS NOT NULL AND source.bytes >= 104857600, 1, 0)
| STATS process_events = SUM(process_signal), network_events = SUM(network_signal), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY time_bucket, host.name
| WHERE process_events > 0 AND network_events > 0
| SORT last_seen DESC
| LIMIT 100
```

**Açıklama:** Aynı host için on dakikalık pencerede şüpheli süreç argümanı ve büyük aktarım kaydının birlikte görülmesini arar. İki farklı sinyali aynı zaman dilimine daraltarak ham olaylar arasında araştırılacak ilişkiyi gösterir.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_executables = TOP(process.executable, 3, "asc")` ve `sample_targets = TOP(destination.ip, 5, "asc")` eklenebilir; bunlar aynı olaya ait eşleştirilmiş çiftler değildir. Squid veya firewall verisindeki dışarıdan eklenmiş HostName’i doğrulamadan endpoint kimliği olarak bu korelasyona katma.

**Önkoşul:** `host.name` bütün kaynaklarda aynı uç noktayı temsil etmeli; firewall adıysa bu korelasyon geçersizdir. DHCP/NAT/VPN eşlemesi olmadan IP'den host kimliği uydurma. Aynı pencerede iki sinyal nedensellik veya sıra kanıtlamaz. Kesin zincir gerekiyorsa `process.entity_id`, logon/session ID ve tutarlı event time ile EQL sequence ya da ayrı korelasyon işi tasarla; bunu ES|QL `streamstats` karşılığı diye sunma.

<a id="advanced-hunts"></a>
## 13. İleri seviye tehdit avları (AD, kalıcılık, yanal ilerleme, C2, web)

**Kapsam ve önkoşullar:** Bu bölüm; Active Directory ve Kerberos istismarları, gelişmiş kalıcılık (persistence), savunmayı atlatma (defense evasion), keşif, yanal ilerleme (lateral movement), komuta kontrol (C2 / beaconing), veri sızıntısı ve web zafiyet yoklamalarını kapsar. Birçok Windows saldırı tespiti için gelişmiş denetim ilkelerinin (Kerberos Authentication/Service Ticket denetimi, Process Creation 4688 komut satırı kaydı veya Sysmon) açık olması gerekir.

### Q65 — Kerberoasting: Zayıf RC4 şifrelemeli TGS istekleri [L2 · LAB · VERİ]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4769"
| GROK event.original """TicketEncryptionType="?(?<encryption_type>0x[0-9a-fA-F]+)"?"""
| WHERE encryption_type == "0x17" AND user.name IS NOT NULL
| EVAL account = TO_LOWER(user.name)
| WHERE NOT (account LIKE "*$" OR account LIKE "health*")
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS ticket_count = COUNT(*), last_seen = MAX(@timestamp) BY time_bucket, user.name, source.ip, host.name
| WHERE ticket_count >= 5
| SORT ticket_count DESC
| LIMIT 100
```

**Açıklama:** Active Directory ortamında servis hesapları (SPN) için istenen Kerberos TGS biletlerinde geriye dönük uyumluluk nedeniyle RC4 (`0x17`) şifreleme türü kullanılan talepleri arar. Saldırganların parola karmalarını çevrimdışı (offline brute force) kırmak amacıyla toplu servis bileti istemesini (Kerberoasting) 10 dakikalık pencerede bilet hacmiyle öne çıkarır.

**Ek alanlarla ne görebilirsin?** İstenen servis adını görmek için `GROK event.original """ServiceName="?(?<service_name>[^" ]+)"?"""` ile servis adını çıkarıp `STATS`a `sample_services = TOP(service_name, 5, "asc")` ekleyebilirsin. `BY`a `source.ip` eklemek aynı kullanıcının farklı makinelerden bilet istemesini ayırır.

**İncele:** İstekte bulunan kullanıcı hesabı, talep edilen servis adları ve sonrasındaki başarısız oturum denemeleri. Eski işletim sistemleri ve meşru eski servisler de RC4 kullanabilir; anormal olan, normal bir kullanıcı hesabının kısa sürede çok sayıda farklı servis hesabı için bilet çekmesidir.

---

### Q66 — AS-REP Roasting: Pre-Auth kapalı hesaplara bilet isteği [L2 · LAB · VERİ]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4768"
| GROK event.original """PreAuthType="?(?<pre_auth_type>[0-9]+|0x[0-9a-fA-F]+)"?"""
| GROK event.original """TicketEncryptionType="?(?<encryption_type>0x[0-9a-fA-F]+)"?"""
| WHERE (pre_auth_type IN ("0", "0x0")) AND encryption_type == "0x17"
| EVAL account = TO_LOWER(user.name)
| WHERE NOT (account LIKE "*$" OR account LIKE "health*")
| STATS event_count = COUNT(*), last_seen = MAX(@timestamp) BY user.name, source.ip, host.name
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** "Do not require Kerberos preauthentication" seçeneği işaretlenmiş hesaplara yönelik Kerberos TGT taleplerini (Event 4768) yakalar. Bu hesaplar için KDC, kullanıcının parola karmasıyla şifrelenmiş bilet döndürür ve saldırgan bu bilet hash'ini çevrimdışı kırabilir (AS-REP Roasting).

**Ek alanlarla ne görebilirsin?** `STATS`a `first_seen = MIN(@timestamp)` ve `sample_ips = TOP(source.ip, 5, "asc")` ekleyerek isteğin nereden başladığını görebilirsin. Kaynak IP istemciyi, `host.name` isteği karşılayan Domain Controller'ı gösterir.

**Sınır / Önkoşul:** Windows Security Event 4768 denetiminin DC üzerinde aktif olması ve ham kayıttan `PreAuthType` alanının ayrıştırılması gerekir. Eski servis hesapları meşru olarak Pre-Auth kapalı olabilir; ancak kullanıcı hesaplarında görülmesi yüksek risklidir.

---

### Q67 — DCSync: Yetkisiz Directory Replikasyon erişimi [L2 · LAB · VERİ]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4662"
| EVAL raw = TO_LOWER(event.original)
| WHERE raw LIKE "*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*" OR raw LIKE "*1131f6ad-9c07-11d1-f79f-00c04fc2dcd2*" OR raw LIKE "*89e92790-be17-11d1-b79c-00805f48f7e6*"
| EVAL account = TO_LOWER(user.name)
| WHERE NOT (account LIKE "*$")
| STATS event_count = COUNT(*), last_seen = MAX(@timestamp) BY user.name, host.name
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** Saldırganın etki alanı yöneticisi veya güvenliği ihlal edilmiş ayrıcalıklı bir hesap üzerinden etki alanı denetleyicisi taklidi yaparak tüm Active Directory kimlik bilgilerini (NTLM hash'leri ve Kerberos anahtarlarını) uzaktan kopyalamasını (DCSync) tespit eder. Event 4662 içinde `DS-Replication-Get-Changes` GUID'lerinin meşru DC (makine hesabı `$`) dışındaki kullanıcı hesapları tarafından çağrılmasını arar.

**Ek alanlarla ne görebilirsin?** `KEEP` ile ham kaydı ve `_id` bilgisini alarak erişilen nesne adını (Object Server / Object Name) inceleyebilirsin. DC IP'si ve talepte bulunan istemci IP'si için Q05 pivotuna geç.

**Önem:** DCSync başarılı olursa saldırgan etki alanındaki tüm parolaları (krbtgt dahil) elde eder; derhal L3 seviyesinde olay müdahalesi ve kimlik dondurma prosedürü gerektirir.

---

### Q68 — Pass-the-Hash / Overpass-the-Hash: Logon Type 9 anomalisi [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code == "4624"
| GROK event.original """logontype="?%{INT:raw_logon_type}"?"""
| WHERE TO_LONG(raw_logon_type) == 9
| EVAL account = TO_LOWER(user.name)
| WHERE NOT (account LIKE "*$" OR account LIKE "health*")
| STATS login_count = COUNT(*), last_seen = MAX(@timestamp) BY user.name, host.name, source.ip
| SORT login_count DESC
| LIMIT 100
```

**Açıklama:** Windows oturum türü 9 (`NewCredentials` / `seclogo`), bir kullanıcının yerel süreç bağlamını korurken ağ üzerindeki kaynaklara farklı kimlik bilgileriyle erişmesini sağlar. Mimikatz `sekurlsa::pth` gibi Pass-the-Hash ve Overpass-the-Hash araçları bu oturum türünü tetikler.

**Ek alanlarla ne görebilirsin?** Oturumu başlatan çağıran süreci görmek için `GROK event.original """ProcessName="?(?<caller_process>[^" ]+)"?"""` ile çağıran exe'yi alıp `BY` listesine ekleyebilirsin. Normal şartlarda `RunAs /netonly` komutu da tip 9 üretir; FP kontrolünde bu komutun meşruiyetini incele.

**Yorum:** Tip 9 tek başına saldırı kanıtı değildir; ancak standart bir kullanıcı makinesinde aniden tip 9 oturumunu takiben yönetimsel paylaşımlara (Q74) erişim görülmesi yanal ilerleme göstergesidir.

---

### Q69 — Şüpheli yeni Windows servisi kurulumu [L2 · LAB]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code IN ("7045", "4697")
| EVAL raw = TO_LOWER(event.original)
| WHERE raw LIKE "*cmd.exe*" OR raw LIKE "*powershell*" OR raw LIKE "*temp*" OR raw LIKE "*appdata*" OR raw LIKE "*users*public*" OR raw LIKE "*rundll32*"
| SORT @timestamp DESC
| KEEP @timestamp, _id, host.name, user.name, event.code, event.original
| LIMIT 100
```

**Açıklama:** Sistemde yeni bir Windows servisinin kurulmasını (System Event 7045 veya Security Event 4697) denetler. İkili dosya yolunda `cmd.exe`, `powershell.exe`, betik çalıştırıcılar veya `Temp`, `AppData`, `Users\Public` gibi saldırganların sık kullandığı yazılabilir geçici dizinlerin bulunması kalıcılık ve SYSTEM seviyesinde yetki yükseltme belirtisidir.

**Ek alanlarla ne görebilirsin?** `event.original` içinden servis adını çıkarmak için `GROK event.original """ServiceName="?(?<service_name>[^" ]+)"?"""` kullanabilirsin. Servisi oluşturan kullanıcıyı doğrulamak için `user.name` alanını kontrol et.

**FP / İncele:** Meşru yazılım güncelleyicileri (updater) bazen Temp dizininden geçici servis kurabilir. Servis adı, ikili dosya yolu, imza durumu ve servisin kurulduğu saatteki ağ bağlantılarını (Q05) birlikte değerlendir.

---

### Q70 — UAC Bypass ve yüksek yetkili alt süreç başlatma [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL parent = TO_LOWER(process.parent.executable), child = TO_LOWER(process.executable)
| WHERE (parent LIKE "*fodhelper.exe" OR parent LIKE "*eventvwr.exe" OR parent LIKE "*sdclt.exe" OR parent LIKE "*computerdefaults.exe")
| WHERE (child LIKE "*cmd.exe" OR child LIKE "*powershell.exe" OR child LIKE "*pwsh.exe")
| SORT @timestamp DESC
| KEEP @timestamp, host.name, user.name, process.parent.executable, process.executable, process.command_line
| LIMIT 100
```

**Açıklama:** Windows Kullanıcı Hesabı Denetimini (UAC) kullanıcıya onay ekranı göstermeden aşmak için kullanılan otomatik yetki yükseltme (auto-elevate) özellikli sistem araçlarını denetler. `fodhelper.exe`, `eventvwr.exe` veya `sdclt.exe` gibi ikililerin komut kabuğu veya PowerShell başlatması tipik bir UAC Bypass tekniğidir.

**Ek alanlarla ne görebilirsin?** `KEEP`e `process.pid`, `process.parent.pid` ve komut argümanlarını (`process.command_line`) ekleyerek başlatılan kabuğun hangi komutları yürüttüğünü inceleyebilirsin.

**Sonraki adım:** Alt süreç olarak çalışan komut kabuğunun bütünlük düzeyini (integrity level) ve ardından çalıştırdığı keşif/indirme komutlarını (Q20, Q23, Q73) incele. Meşru yönetim senaryolarında bu ikililerin doğrudan `cmd.exe` veya `powershell.exe` türetmesi beklenmez.

---

### Q71 — Erişilebilirlik araçları arka kapısı (Sticky Keys suiistimali) [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL parent = TO_LOWER(process.parent.executable), child = TO_LOWER(process.executable)
| WHERE (parent LIKE "*sethc.exe" OR parent LIKE "*utilman.exe" OR parent LIKE "*magnify.exe" OR parent LIKE "*narrator.exe")
| WHERE (child LIKE "*cmd.exe" OR child LIKE "*powershell.exe" OR child LIKE "*pwsh.exe")
| SORT @timestamp DESC
| KEEP @timestamp, host.name, user.name, process.parent.executable, process.executable, process.command_line
| LIMIT 50
```

**Açıklama:** Saldırganların RDP veya yerel konsol kilit ekranındayken oturum açmadan SYSTEM yetkisiyle komut kabuğu elde etmek için Yapışkan Tuşlar (`sethc.exe`) veya Kolay Erişim (`utilman.exe`) dosyalarının yerine `cmd.exe` koyması (Image File Execution Options - IFEO veya ikili dosya değişimi) yöntemini arar. Bu araçların alt süreç olarak kabuk başlatması kesin bir arka kapı göstergesidir.

**Ek alanlarla ne görebilirsin?** `user.name` genellikle `NT AUTHORITY\SYSTEM` olacaktır. `KEEP` listesinde `process.command_line` ve `@timestamp` inceleyerek kabuğun ne zaman tetiklendiğini ve hangi komutların girildiğini görebilirsin.

**Karar:** Sıfır toleranslı yüksek öncelikli alarmdır. Kilit ekranında komut istemcisi açılması doğrudan bir uzlaşma (compromise) göstergesidir; derhal cihaz izolasyonu gerektirir.

---

### Q72 — Windows Defender ve güvenlik korumasını devre dışı bırakma [L2 · LAB]

```esql
FROM logs-security-* METADATA _id
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE (event.category == "process" AND process.command_line IS NOT NULL) OR event.code == "5001"
| EVAL cmd = TO_LOWER(process.command_line)
| WHERE (cmd LIKE "*set-mppreference*" AND (cmd LIKE "*-disablerealtimemonitoring*true*" OR cmd LIKE "*-disablebehaviorinventory*true*" OR cmd LIKE "*-disableioavprotection*true*")) OR (cmd LIKE "*stop*" AND cmd LIKE "*windefend*") OR event.code == "5001"
| SORT @timestamp DESC
| KEEP @timestamp, _id, host.name, user.name, event.code, process.executable, process.command_line
| LIMIT 100
```

**Açıklama:** Saldırganların fidye yazılımı (ransomware) veya ikincil zararlı yükleri çalıştırmadan önce uç nokta korumasını körleştirmek amacıyla PowerShell üzerinden `Set-MpPreference` ile gerçek zamanlı korumayı kapatması, Defender servisini durdurması veya Defender Event 5001 (Gerçek zamanlı koruma devre dışı bırakıldı) üretmesini yakalar.

**Ek alanlarla ne görebilirsin?** `process.parent.executable` ekleyerek bu kapatma komutunu hangi sürecin veya betiğin tetiklediğini bulabilirsin. `host.name` ile makinenin kritiklik düzeyini doğrula.

**İncele / Öncelik:** Yönetici tarafından onaylı bir test veya istisna çalışması yoksa, güvenlik korumasının kapatılması hemen öncesinde veya sonrasında gerçekleşen ikili dosya indirmeleri (Q45) ve gölge kopya silme girişimleriyle (Q24) birlikte yüksek öncelikle araştırılmalıdır.

---

### Q73 — Post-exploitation AD ve domain keşif komutları [L1/L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process" AND process.command_line IS NOT NULL
| EVAL cmd = TO_LOWER(process.command_line), exe = TO_LOWER(process.executable)
| EVAL is_recon = CASE(
    (exe LIKE "*whoami.exe" AND cmd LIKE "*/priv*") OR
    (exe LIKE "*net.exe" OR exe LIKE "*net1.exe") AND (cmd LIKE "*/domain*" OR cmd LIKE "*group*") OR
    exe LIKE "*nltest.exe*" OR
    exe LIKE "*dsquery.exe*" OR
    exe LIKE "*klist.exe*", 1, 0)
| WHERE is_recon == 1
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS recon_count = COUNT(*), sample_commands = TOP(process.command_line, 5, "asc"), last_seen = MAX(@timestamp) BY time_bucket, host.name, user.name
| WHERE recon_count >= 3
| SORT recon_count DESC
| LIMIT 100
```

**Açıklama:** Saldırganın bir uç noktayı ele geçirdikten hemen sonra ortamı tanımak amacıyla çalıştırdığı tipik Active Directory ve yetki keşif komutlarını (`whoami /priv`, `net user /domain`, `net group "domain admins" /domain`, `nltest /dclist`, `dsquery`, `klist`) tek bir kullanıcı ve makinede 10 dakikalık zaman penceresinde arar.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_parents = TOP(process.parent.executable, 3, "asc")` ekleyerek keşif komutlarının doğrudan interaktif bir CMD'den mi yoksa arka planda çalışan bir betikten/ajandan mı tetiklendiğini görebilirsin.

**FP / Sınır:** Sistem yöneticileri ve yardım masası personeli bu komutları manuel arıza tespitinde çalıştırabilir. Kullanıcı unvanı, oturum açma zamanı ve bu komutların ardından gelen ağ taraması (Q31-Q33) veya yanal ilerleme (Q74) aktiviteleri bağlamı belirler.

---

### Q74 — Yönetici paylaşımlarına ağ erişimi (ADMIN$, C$, IPC$) [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.winevent", "windows.security") AND event.code IN ("5140", "5145")
| EVAL raw = TO_LOWER(event.original)
| WHERE raw LIKE "*admin$*" OR raw LIKE "*c$*" OR raw LIKE "*ipc$*"
| EVAL account = TO_LOWER(user.name)
| WHERE NOT (account LIKE "*$" OR account LIKE "health*")
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS access_count = COUNT(*), target_hosts = COUNT_DISTINCT(host.name), sample_targets = TOP(host.name, 5, "asc"), last_seen = MAX(@timestamp) BY time_bucket, user.name, source.ip
| WHERE access_count >= 5
| SORT access_count DESC
| LIMIT 100
```

**Açıklama:** Windows Security Event 5140 / 5145 (A network share object was accessed) olaylarında yönetimsel gizli paylaşımlara (`ADMIN$`, `C$`, `IPC$`) yapılan erişimleri inceler. Yanal ilerleme araçları (PsExec, WMI, Impacket) hedef makinede servis çalıştırmadan önce ikili dosyaları bu paylaşımlar üzerinden kopyalar.

**Ek alanlarla ne görebilirsin?** `GROK event.original """ShareName="?(?<share_name>[^" ]+)"?"""` ile paylaşım adını, `RelativeTargetName` ile kopyalanan dosya adını görebilirsin. Kaynak IP ve kullanıcı adı ile Q11 oturum geçmişine pivot yap.

**FP:** SCCM, envanter tarayıcıları, yedekleme ajanları meşru olarak C$ veya ADMIN$'a erişir. Kaynak IP'nin onaylı BT yönetim makinesi olup olmadığını ve erişilen dosya uzantısını kontrol et.

---

### Q75 — WMI ve WinRM ile uzaktan komut çalıştırma [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL parent = TO_LOWER(process.parent.executable), child = TO_LOWER(process.executable)
| WHERE (parent LIKE "*wsmprovhost.exe" OR parent LIKE "*wmiprvse.exe")
| WHERE (child LIKE "*cmd.exe" OR child LIKE "*powershell.exe" OR child LIKE "*pwsh.exe")
| STATS event_count = COUNT(*), sample_commands = TOP(process.command_line, 5, "asc"), last_seen = MAX(@timestamp) BY host.name, user.name, process.parent.executable, process.executable
| SORT event_count DESC
| LIMIT 100
```

**Açıklama:** Saldırganların uzak makinelerde kod çalıştırmak için kullandığı WinRM (`wsmprovhost.exe`) veya WMI (`wmiprvse.exe`) servis sağlayıcı süreçlerinin alt süreç olarak komut satırı (`cmd.exe`, `powershell.exe`) başlatmasını tespit eder. Bu mekanizma Pass-the-Hash sonrası yanal yayılımın ana omurgasıdır.

**Ek alanlarla ne görebilirsin?** `sample_commands` içinde uzaktan çalıştırılan script veya argümanları doğrudan okuyabilirsin. Komutun geldiği kaynak IP'yi tespit etmek için aynı zaman dilimindeki tip 3 oturum açma kayıtlarına (Q12) pivot yap.

**İncele:** IT otomasyonu (Ansible, PowerShell DSC) da WinRM kullanır. Çalıştırılan komutun niteliği (keşif, indirme veya parola çekme mi yoksa bakım komutu mu) ayırt edicidir.

---

### Q76 — C2 periyodik sinyal (Beaconing) adayı [L2/L3 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.fgt", "fortinet.fortigate", "security.squid", "squid.access")
| WHERE source.ip IS NOT NULL AND destination.ip IS NOT NULL
| WHERE CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| EVAL hour_bucket = DATE_TRUNC(1 hour, @timestamp)
| STATS conn_count = COUNT(*), total_bytes = SUM(COALESCE(source.bytes, 0)) BY hour_bucket, source.ip, destination.ip, destination.port
| EVAL avg_bytes = ROUND(total_bytes / conn_count, 1)
| WHERE conn_count >= 30 AND avg_bytes <= 2048
| STATS active_hours = COUNT_DISTINCT(hour_bucket), total_conns = SUM(conn_count) BY source.ip, destination.ip, destination.port
| WHERE active_hours >= 6
| SORT total_conns DESC
| LIMIT 100
```

**Açıklama:** FortiGate veya Squid trafiğinde, aynı iç kaynak IP'den internetteki bir hedef IP'ye günün en az 6 farklı saatinde düzenli olarak gönderilen, saat başına yüksek bağlantı sayılı fakat çok düşük bayt boyutlu bağlantıları seçer. Komuta kontrol (C2) ajanlarının sunucularına periyodik olarak sinyal (beaconing/heartbeat) gönderme davranışını modeller.

**Ek alanlarla ne görebilirsin?** Squid verisinde URL veya User-Agent'ı inceleyerek trafiğin web hedefi veya UA yapısını görebilirsin. FortiGate için `destination.port` ve `network.application` alanlarını kontrol et.

**FP / Sınır:** NTP sunucuları, yazılım telemetrisi, canlı sohbet eklentileri ve işletim sistemi güncelleme kontrolleri periyodik sinyal üretebilir. Hedef IP'nin itibarını (threat intelligence), DNS adını (Q38) ve kaynak uç noktadaki süreçleri (Q20-Q23) inceleyerek korelasyon kur.

---

### Q77 — Bulut depolama ve veri paylaşım servislerine yükleme [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD:method} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*mega.nz*" OR u LIKE "*dropbox.com*" OR u LIKE "*wetransfer.com*" OR u LIKE "*anonfiles.com*" OR u LIKE "*discordapp.com/api/webhooks*" OR u LIKE "*pastebin.com*" OR u LIKE "*transfer.sh*"
| STATS request_count = COUNT(*), post_count = SUM(CASE(method == "POST", 1, 0)), last_seen = MAX(@timestamp) BY source.ip, destination.ip, raw_url
| SORT request_count DESC
| LIMIT 100
```

**Açıklama:** Squid proxy erişim loglarında, popüler bulut depolama, geçici dosya paylaşımı ve veri kaçırma amacıyla sıkça istismar edilen platformlara (Mega, Dropbox, WeTransfer, Anonfiles, Discord Webhooks, Pastebin vb.) yapılan istekleri arar. Özellikle HTTP POST isteklerinin yoğunlaşması veri sızıntısı şüphesini güçlendirir.

**Ek alanlarla ne görebilirsin?** Kimlik doğrulama açıksa `user.name`i `BY` listesine ekleyerek yüklemeyi yapan çalışanı tespit edebilirsin. Gönderilen bayt miktarını ölçmek için Squid genişletilmiş logundan yükleme boyutunu çıkar.

**İncele:** Meşru kurumsal dosya transferi mi yoksa gizli veri sızıntısı mı? İstemci IP'sinin DHCP/endpoint sahipliğini doğrula; aynı saatlerdeki arşivleme araçları (`7z.exe`, `rar.exe`) veya Powershell aktiviteleriyle (Q20) eşleştir.

---

### Q78 — DNS TXT ve büyük veri taşıyan sorgularla sızıntı [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.dns", "dnsense.query") AND dns.question.name IS NOT NULL
| EVAL raw = TO_LOWER(event.original)
| WHERE raw LIKE "* txt *" OR raw LIKE "*type=16*" OR raw LIKE "*qtype=txt*"
| EVAL fqdn = TO_LOWER(dns.question.name), name_length = LENGTH(dns.question.name)
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS txt_count = COUNT(*), avg_len = ROUND(AVG(name_length), 1), max_len = MAX(name_length) BY time_bucket, source.ip
| WHERE txt_count >= 20 AND avg_len >= 40
| SORT txt_count DESC
| LIMIT 100
```

**Açıklama:** Standart isim çözümleme dışında kısa sürede çok sayıda ve uzun alt alan adı içeren DNS TXT sorguları yapan kaynakları bulur. DNS tünelleme yazılımlarının (iodine, dnscat2 vb.) giden güvenlik duvarı kurallarını atlatmak için TXT kayıtlarını komuta kontrol ve veri sızdırma kanalı olarak kullanmasını hedefler.

**Ek alanlarla ne görebilirsin?** `STATS`a `sample_names = TOP(dns.question.name, 5, "asc")` ekleyerek sorgu adlarının base64 veya hex kodlu payload benzeri yapıda olup olmadığını kontrol edebilirsin.

**FP:** SPF/DKIM doğrulamaları yapan e-posta sunucuları yoğun TXT sorgusu üretebilir; iç mail sunucularını `source.ip` filtresiyle hariç tut. İstemci makinelerden dışarıya doğrudan TXT fırtınası görülmesi incelenmelidir.

---

### Q79 — Web shell çalıştırma: Web sunucusundan komut kabuğu türemesi [L2 · LAB]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.category == "process"
| EVAL parent = TO_LOWER(process.parent.executable), child = TO_LOWER(process.executable)
| WHERE (parent LIKE "*w3wp.exe" OR parent LIKE "*httpd.exe" OR parent LIKE "*nginx.exe" OR parent LIKE "*tomcat*.exe" OR parent LIKE "*java.exe")
| WHERE (child LIKE "*cmd.exe" OR child LIKE "*powershell.exe" OR child LIKE "*pwsh.exe" OR child LIKE "*whoami.exe" OR child LIKE "*net.exe" OR child LIKE "*net1.exe")
| SORT @timestamp DESC
| KEEP @timestamp, host.name, user.name, process.parent.executable, process.executable, process.command_line
| LIMIT 100
```

**Açıklama:** IIS (`w3wp.exe`), Apache (`httpd.exe`), Nginx (`nginx.exe`) veya Tomcat/Java süreçlerinin alt süreç olarak `cmd.exe`, `powershell.exe`, `whoami.exe` veya `net.exe` başlatmasını arar. Web sunucusuna yüklenen bir web shell üzerinden uzaktan komut çalıştırma (RCE) girişimlerini doğrudan ve kesin şekilde tespit eder.

**Ek alanlarla ne görebilirsin?** `KEEP` listesindeki `process.command_line` saldırganın web shell üzerinden gönderdiği komutları (örn: `whoami`, `systeminfo`, dosya indirme) gösterir. `host.name` hangi web sunucusunun ihlal edildiğini belirler.

**Önem:** Yüksek güvenirlikli (high-fidelity) bir alarmdır. Web sunucusu süreçlerinin doğrudan sistem kabuğu türetmesi olağan dışıdır ve sistemin uzaktan ele geçirildiğini gösterir; derhal adli bilişim ve izolasyon sürecini başlat.

---

### Q80 — Web zafiyet istismarı yoklamaları (SQLi, Path Traversal, XSS) [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*union*select*" OR u LIKE "*'%20or%20*" OR u LIKE "*' or *" OR u LIKE "*..%2f..*" OR u LIKE "*../../..*" OR u LIKE "*<script*" OR u LIKE "*%3cscript*" OR u LIKE "*base64_decode*"
| STATS probe_count = COUNT(*), last_seen = MAX(@timestamp) BY source.ip, destination.ip, raw_url, http.response.status_code
| SORT probe_count DESC
| LIMIT 100
```

**Açıklama:** Squid proxy veya web sunucu erişim loglarında SQL Enjeksiyonu (`UNION SELECT`, `' OR 1=1`), Dizin Gezinme / Path Traversal (`../../`), Siteler Arası Betik Çalıştırma (`<script>`) gibi yaygın web uygulama saldırı kalıplarını içeren istekleri arar.

**Ek alanlarla ne görebilirsin?** `http.response.status_code` yanıt kodunu kontrol ederek saldırının başarılı olup olmadığını (200 OK vs 403 Forbidden / 404 Not Found) değerlendirebilirsin. Saldırganın kaynak IP'si ve hedef sunucu IP'si pivot olarak kullanılabilir.

**Sınır / İncele:** Proxy URL'sinde bu kalıpların görülmesi uygulamanın zafiyet içerdiğini veya saldırının başarılı olduğunu kanıtlamaz. Hedef web sunucusunun yanıt içeriği, WAF kayıtları ve veritabanı logları ile saldırının etkisi doğrulanmalıdır.

---

### Q81 — SQL Injection (SQLi) genelden özele tarama ve istismar [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*union*select*" OR u LIKE "*order*by*" OR u LIKE "*' or '*" OR u LIKE "*' or 1=1*" OR u LIKE "*'%20or%20*" OR u LIKE "*\" or \"*" OR u LIKE "*--*" OR u LIKE "*/*" OR u LIKE "*waitfor*delay*" OR u LIKE "*sleep(*" OR u LIKE "*benchmark(*" OR u LIKE "*pg_sleep*" OR u LIKE "*; drop*"
| STATS total_attempts = COUNT(*), error_5xx = SUM(CASE(http.response.status_code >= 500, 1, 0)), success_2xx = SUM(CASE(http.response.status_code >= 200 AND http.response.status_code < 300, 1, 0)), distinct_urls = COUNT_DISTINCT(raw_url), sample_urls = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| WHERE total_attempts >= 3
| SORT error_5xx DESC, total_attempts DESC
| LIMIT 100
```

**Açıklama:** SQL Injection saldırılarını tek bir kalıba (`UNION SELECT`) hapsetmeden; mantıksal boolean ifadeleri (`' OR 1=1`), yorum satırları (`--`, `/*`), zaman tabanlı körleme fonksiyonları (`SLEEP`, `BENCHMARK`, `WAITFOR`) ve çoklu sorgu (`DROP`) denemelerini kapsayacak şekilde geniş bir ağla tarar. Kaynak IP ve hedef bazında hem genel deneme hacmini hem de veritabanı hata olasılığını (5xx) özetler.

**Ek alanlarla ne görebilirsin?** `destination.ip` web sunucusunu, `sample_urls` saldırganın kullandığı parametre örneklerini gösterir. Gerekirse `BY` listesine `http.request.method` eklenerek GET ve POST ayrımı yapılabilir.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** Listedeki en yüksek `total_attempts` ve özellikle `error_5xx > 0` olan kaynak IP'leri belirle. 5xx hatası, veritabanının sözdizimi hatası vererek saldırganın enjeksiyonuna tepki verdiğine işaret eder.
2. **Özele İniş:** Tespit edilen IP için Discover ekranında `source.ip == TO_IP("X.X.X.X") AND http.response.status_code >= 500` filtresi uygulayarak dönen yanıt gövdesini veya spesifik parametre değerini incele.

**False Negative Önlemi:** Farklı kodlama ve bypass teknikleri (`%20`, araya eklenen yorumlar vb.) geniş anahtar sözcük kümesi sayesinde kaçırılmaz.

---

### Q82 — Cross-Site Scripting (XSS) ve HTML enjeksiyonu avı [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*<script*" OR u LIKE "*%3cscript*" OR u LIKE "*%253cscript*" OR u LIKE "*onerror=*" OR u LIKE "*onload=*" OR u LIKE "*onclick=*" OR u LIKE "*onfocus=*" OR u LIKE "*javascript:*" OR u LIKE "*data:text/html*" OR u LIKE "*<svg*" OR u LIKE "*%3csvg*" OR u LIKE "*<iframe*" OR u LIKE "*alert(*" OR u LIKE "*document.cookie*"
| STATS xss_count = COUNT(*), distinct_payloads = COUNT_DISTINCT(raw_url), sample_payloads = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| SORT xss_count DESC
| LIMIT 100
```

**Açıklama:** XSS saldırılarında sadece `<script>` etiketini değil; modern saldırganların kullandığı olay yakalayıcıları (`onerror`, `onload`, `onclick`), pseudo-protokolleri (`javascript:`, `data:`), SVG/Iframe etiketlerini ve URL-encoded (`%3c`, `%253c`) türevlerini geniş kapsamda yakalar.

**Ek alanlarla ne görebilirsin?** `sample_payloads` içinde enjekte edilmeye çalışılan script bloklarını görebilirsin. Kaynak IP istemciyi, hedef IP erişilen web uygulamasını temsil eder.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** `distinct_payloads` değeri yüksek olan kaynak IP'leri sırala. Yüksek çeşitlilik otomatik bir XSS tarayıcısına (XSSer, Dalfox) veya manuel fuzzer çalışmasına işaret eder.
2. **Özele İniş:** Şüpheli istemci IP'sini sabitleyip `http.response.status_code == 200` olan istekleri filtrele. Web uygulamasının bu parametreyi HTML çıktısında escape etmeden geri döndürüp döndürmediğini (Reflected XSS) doğrula.

---

### Q83 — Path Traversal ve Local File Inclusion (LFI) [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*../*" OR u LIKE "*..%2f*" OR u LIKE "*..%5c*" OR u LIKE "*%2e%2e%2f*" OR u LIKE "*....//*" OR u LIKE "*..%252f*" OR u LIKE "*etc/passwd*" OR u LIKE "*etc/shadow*" OR u LIKE "*win.ini*" OR u LIKE "*boot.ini*" OR u LIKE "*proc/self*" OR u LIKE "*web.config*"
| STATS traversal_count = COUNT(*), distinct_files = COUNT_DISTINCT(raw_url), success_200 = SUM(CASE(http.response.status_code == 200, 1, 0)), sample_urls = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| SORT traversal_count DESC
| LIMIT 100
```

**Açıklama:** Dizin gezinme ve yerel dosya dahil etme (LFI) saldırılarını arar. Klasik `../` dizin çıkışlarının yanında çift kodlama (`%252f`), ters eğik çizgi kodlamaları (`%5c`) ve `/etc/passwd`, `win.ini`, `web.config` gibi doğrudan hedeflenen kritik sistem dosyalarını kapsar.

**Ek alanlarla ne görebilirsin?** `success_200` sayacı hedef sunucunun bu isteğe başarılı (200 OK) yanıt dönüp dönmediğini gösterir.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** `traversal_count` yüksek olan istemciler arasından `success_200 > 0` olan satırları filtrele.
2. **Özele İniş:** 200 dönen spesifik istek URL'sini alıp web sunucusu loglarında dönen yanıt boyutuna (`http.response.bytes`) bak; yanıt boyutu dosya boyutuna denk geliyorsa dosya içeriği sızdırılmıştır.

---

### Q84 — OS Command Injection (RCE) parametre anomalisi [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*;whoami*" OR u LIKE "*|whoami*" OR u LIKE "*&whoami*" OR u LIKE "*$(whoami)*" OR u LIKE "*;id*" OR u LIKE "*|id*" OR u LIKE "*&id*" OR u LIKE "*;cat *" OR u LIKE "*|cat *" OR u LIKE "*;curl *" OR u LIKE "*|curl *" OR u LIKE "*;wget *" OR u LIKE "*;powershell*" OR u LIKE "*|powershell*" OR u LIKE "*;cmd.exe*" OR u LIKE "*;ping *" OR u LIKE "*|ping *"
| STATS rce_attempts = COUNT(*), distinct_targets = COUNT_DISTINCT(destination.ip), sample_commands = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip
| SORT rce_attempts DESC
| LIMIT 100
```

**Açıklama:** Web parametreleri üzerinden işletim sistemi kabuğuna komut enjekte etme (RCE) girişimlerini arar. Komut ayırıcı karakterler (`;`, `|`, `&`, `$()`) ile birlikte `whoami`, `id`, `cat`, `curl`, `powershell`, `cmd.exe` gibi tipik post-exploitation araçlarının URL içindeki birlikteliğini tespit eder.

**Ek alanlarla ne görebilirsin?** `sample_commands` saldırganın sunucuda hangi komutları çalıştırmayı denediğini doğrudan gösterir.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** RCE kalıpları üreten kaynak IP'leri ve ulaştıkları sunucu sayısını (`distinct_targets`) gör.
2. **Özele İniş:** Komut enjeksiyonunun hedeflendiği web sunucusunda uç nokta süreç loglarına (Q79) pivot yap; web sunucusu sürecinin (`w3wp.exe`, `httpd`) alt süreç olarak `whoami`, `cmd` veya `powershell` başlatıp başlatmadığını teyit et.

---

### Q85 — Server-Side Request Forgery (SSRF) ve metadata yoklamaları [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*169.254.169.254*" OR u LIKE "*metadata.google.internal*" OR u LIKE "*127.0.0.1*" OR u LIKE "*localhost*" OR u LIKE "*0.0.0.0*" OR u LIKE "*::1*" OR u LIKE "*?*10.*" OR u LIKE "*?*192.168.*" OR u LIKE "*?*172.16.*"
| STATS ssrf_count = COUNT(*), sample_requests = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| SORT ssrf_count DESC
| LIMIT 100
```

**Açıklama:** Web sunucuları üzerinden bulut sağlayıcıların Instance Metadata Servislerine (`169.254.169.254`, `metadata.google.internal`) veya şirket içi özel IP bloklarına (RFC1918) istek yaptırma girişimlerini (SSRF) tarar. Saldırganların IAM rolleri, API anahtarları veya iç mikroservisleri ele geçirme çabalarını ortaya çıkarır.

**Ek alanlarla ne görebilirsin?** `sample_requests` saldırganın hangi parametre üzerinden (örn: `?url=`, `?dest=`, `?image_url=`) SSRF denediğini gösterir.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** Metadata veya iç IP çağıran dış istemcileri belirle.
2. **Özele İniş:** Hedef sunucunun giden ağ trafiğini (Q28, Q34) incele; web sunucusunun gerçekten `169.254.169.254` veya iç ağdaki başka bir sunucunun yönetim portuna bağlantı açıp açmadığını doğrula.

---

### Q86 — Remote File Inclusion (RFI) ve protokol wrapper yoklamaları [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE (u LIKE "*?*http://*" OR u LIKE "*?*https://*" OR u LIKE "*?*ftp://*" OR u LIKE "*?*smb://*") OR u LIKE "*php://input*" OR u LIKE "*php://filter*" OR u LIKE "*data:text/plain*" OR u LIKE "*expect://*" OR u LIKE "*phar://*"
| STATS rfi_count = COUNT(*), sample_urls = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| SORT rfi_count DESC
| LIMIT 100
```

**Açıklama:** Web uygulamalarına uzaktaki bir sunucudan zararlı dosya çektirme (RFI) veya PHP protokol sarmalayıcıları (`php://input`, `php://filter`, `data:`, `phar://`) ile bellekten doğrudan kod çalıştırma girişimlerini tespit eder.

**Ek alanlarla ne görebilirsin?** `sample_urls` saldırganın hedef aldığı parametreyi ve çekmeye çalıştığı uzak zararlı URL'yi ortaya koyar.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** RFI denemesi yapan kaynak IP'leri ve hedef web sunucularını listele.
2. **Özele İniş:** Web sunucusunun giden güvenlik duvarı loglarında (Q37), RFI parametresinde belirtilen harici adrese doğru bir bağlantı açılıp açılmadığını kontrol et.

---

### Q87 — Açık Yönlendirme (Open Redirect) ve oltalama zinciri [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE (u LIKE "*redirect=*http*" OR u LIKE "*url=*http*" OR u LIKE "*next=*http*" OR u LIKE "*return=*http*" OR u LIKE "*dest=*http*" OR u LIKE "*goto=*http*" OR u LIKE "*redirect=//*" OR u LIKE "*url=//*")
| STATS attempt_count = COUNT(*), success_3xx = SUM(CASE(http.response.status_code IN (301, 302, 303, 307, 308), 1, 0)), sample_urls = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| SORT attempt_count DESC
| LIMIT 100
```

**Açıklama:** Saldırganların kurumun güvenilir alan adını kimlik avı (phishing) e-postalarında yem olarak kullanıp, kullanıcıyı kurumsal siteden harici zararlı bir siteye aktarma (Open Redirect) açıklarını arar. `redirect`, `url`, `next` parametrelerinde `http://` veya protokol-bağıl (`//evil.com`) linkleri hedefler.

**Ek alanlarla ne görebilirsin?** `success_3xx` sayacı sunucunun kullanıcıyı gerçekten yönlendirip yönlendirmediğini (HTTP 301/302) gösterir.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** `success_3xx > 0` olan kayıtları filtrele.
2. **Özele İniş:** Yönlendirilen harici URL'yi çıkarıp VirusTotal / Tehdit İstihbaratı ile sorgula; kurumsal sitenin kimlik avı kampanyasında kullanılıp kullanılmadığını doğrula.

---

### Q88 — Hassas yönetim paneli, API ve gizli dosya keşfi (Dirbusting) [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| GROK raw_url """^(?:https?://[^/]+)?(?<raw_path>/[^?#]*)"""
| EVAL p = TO_LOWER(raw_path)
| WHERE p LIKE "*admin*" OR p LIKE "*actuator*" OR p LIKE "*swagger*" OR p LIKE "*graphql*" OR p LIKE "*api/v*" OR p LIKE "*.env*" OR p LIKE "*.git/*" OR p LIKE "*.sql*" OR p LIKE "*.bak*" OR p LIKE "*.old*" OR p LIKE "*.zip*" OR p LIKE "*phpinfo*" OR p LIKE "*config*"
| EVAL time_bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS probe_count = COUNT(*), distinct_paths = COUNT_DISTINCT(raw_path), not_found_404 = SUM(CASE(http.response.status_code == 404, 1, 0)), found_200 = SUM(CASE(http.response.status_code == 200, 1, 0)) BY time_bucket, source.ip, destination.ip
| WHERE distinct_paths >= 10
| SORT probe_count DESC
| LIMIT 100
```

**Açıklama:** Otomatize dizin tarayıcılarının (DirBuster, Gobuster, ffuf) yönetim panelleri, Swagger API belgeleri, Spring Actuator uç noktaları, `.env`, `.git` yapılandırmaları ve unutulmuş veritabanı yedeklerini (`.sql`, `.bak`) bulmak için yaptığı kaba kuvvet (brute-force) taramalarını yol çeşitliliğiyle (`distinct_paths`) tespit eder.

**Ek alanlarla ne görebilirsin?** `not_found_404` tarayıcının başarısız denemelerini, `found_200` ise sunucuda açık olan tehlikeli dosyaları gösterir.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** 10 dakikada en az 10 farklı hassas yol tarayan saldırgan IP'lerini belirle.
2. **Özele İniş:** `WHERE found_200 > 0` şartı ekleyerek saldırganın hangi gizli paneli veya yedek dosyasını 200 OK ile başarıyla keşfettiğini hemen raporla ve ilgili dosyanın erişimini kapat.

---

### Q89 — Zararlı dosya yükleme (Unrestricted File Upload) girişimleri [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD:raw_method} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE raw_method == "POST" AND (u LIKE "*upload*" OR u LIKE "*file*" OR u LIKE "*avatar*" OR u LIKE "*attach*" OR u LIKE "*.php*" OR u LIKE "*.asp*")
| WHERE u LIKE "*.php*" OR u LIKE "*.phtml*" OR u LIKE "*.phar*" OR u LIKE "*.jsp*" OR u LIKE "*.asp*" OR u LIKE "*.exe*" OR u LIKE "*.svg*"
| STATS upload_attempts = COUNT(*), success_2xx = SUM(CASE(http.response.status_code >= 200 AND http.response.status_code < 300, 1, 0)), sample_urls = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip, destination.ip
| SORT upload_attempts DESC
| LIMIT 100
```

**Açıklama:** Web uygulamalarının dosya yükleme formlarına POST metoduyla gönderilen betik ve yürütülebilir dosya uzantılarını (`.php`, `.phtml`, `.phar`, `.jsp`, `.asp`, `.exe`, zararlı XSS vektörü olan `.svg`) arar. Saldırganların web shell yerleştirme girişimlerini hedef alır.

**Ek alanlarla ne görebilirsin?** `success_2xx` yükleme işleminin web sunucusu tarafından kabul edilip edilmediğini gösterir.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** Yükleme uç noktalarına şüpheli uzantı gönderen kaynak IP'leri incele.
2. **Özele İniş:** `success_2xx > 0` ise yükleme zamanının hemen ardındaki 5 dakika içinde aynı IP'den gelen GET isteklerinde yüklenen dosyanın çağrılıp çağrılmadığını kontrol et; sunucuda web shell çalıştırıldıysa Q79 alarmına pivot yap.

---

### Q90 — XML External Entity (XXE) ve başlık manipülasyonu [L2 · HAM]

```esql
FROM logs-security-*
| WHERE @timestamp >= NOW() - 24 hours AND @timestamp < NOW()
| WHERE event.dataset IN ("security.squid", "squid.access")
| GROK event.original """^%{NUMBER} +%{INT} +%{IP} +%{NOTSPACE} +%{INT} +%{WORD} +%{NOTSPACE:raw_url} """
| EVAL u = TO_LOWER(raw_url)
| WHERE u LIKE "*<!entity*" OR u LIKE "*<!doctype*" OR u LIKE "*system%20*" OR u LIKE "*public%20*" OR u LIKE "*file:///*" OR u LIKE "*expect://*" OR u LIKE "*x-forwarded-for*" OR u LIKE "*x-originating-ip*"
| STATS xxe_count = COUNT(*), sample_urls = TOP(raw_url, 3, "asc"), last_seen = MAX(@timestamp) BY source.ip, destination.ip, http.response.status_code
| SORT xxe_count DESC
| LIMIT 100
```

**Açıklama:** XML tabanlı web servislerine ve API'lere yönelik XXE enjeksiyonu kalıplarını (`<!ENTITY`, `<!DOCTYPE`, `SYSTEM`, `file:///`) veya IP filtrelerini atlatmak için URL parametrelerinde taşınan sahte proxy başlıklarını (`X-Forwarded-For`) yakalar.

**Ek alanlarla ne görebilirsin?** `http.response.status_code` ile sunucunun XML ayrıştırıcı hatası (500 Error) mı yoksa başarılı sonuç mu verdiğini görebilirsin.

**Analist Adımı (Genelden Özele Pivot):**
1. **Genel Görünüm:** XXE anahtar sözcükleri içeren istekleri ve yanıt kodlarını listele.
2. **Özele İniş:** 500 hata kodu dönen isteklerde XML parser'ının patlayıp patlamadığını (Entity expansion / billion laughs), 200 dönenlerde ise yerel dosya içeriğinin sızıp sızmadığını doğrula.

<a id="operasyon"></a>
## 14. Alarm geliştirme ve vaka devri

### Alarmdan incelemeye kısa yol

| Gözlem | L1 ilk sorgular | L2 devamı | L3 sorusu |
|---|---|---|---|
| Giriş hatası | Q09, Q11 | Q12–Q16, Q06 | Kimlik ve oturum eşlemesi doğru mu? |
| Port tarama / SMB | Q28, Q35 | Q31–Q34, Q05 | Tarayıcı izin kapsamı ve ağ baseline'ı ne? |
| DNS şüphesi | Q38, Q43 | Q39–Q42, Q27 | Kaynak istemci mi resolver mı; Q58 baseline güvenilir mi? |
| Script / ransomware adayı | Q20, Q22 | Q21–Q26 | Süreç zinciri, imza ve EDR teyidi var mı? |
| Yüksek aktarım | Q30 | Q37, Q45–Q50 | Byte sayacı/yönü doğru mu; içerik kanıtı var mı? |
| VPN ülke değişimi | Q51 | Q52–Q53 | GeoIP/baseline ve cihaz kimliği, Q63 |
| E-posta | Q54 | Q55, Q45, Q21 | Mesaj/URL/host ilişkisi doğrulandı mı? |
| Kural sessiz | Q02–Q04 | Q44, Q60–Q61 | Veri kaybı, mapping ve kapsam sorunu var mı? |

### Hunt sorgusunu alarm kuralına dönüştürme

1. **Kapsam:** Veri kümesi ve zorunlu alan doluluk hedefini yaz. Aynı kaynağın iki kopyasını birlikte sayma.
2. **Zaman:** Örneğin 5 dakikalık davranış için her 1 dakikada çalıştırma ve gecikmeye göre ek lookback planla. `NOW()-24h` içeren hunt sorgusunu aynen 1 dakikalık kurala kopyalama. UI rule window ve sorgu zaman filtresinin kesişimini test et.
3. **Pencere:** Sabit `DATE_TRUNC` sınırları, geç gelen kayıtlar ve örtüşen çalıştırmalar test edilmelidir. Kapanmış pencereyi seçmek tekrarları azaltabilir ama ingest gecikmesini ayrıca ele almak gerekir.
4. **Tekrarlama:** Aggregate sorgular için `time_bucket + user/source/target` anahtarının alarm davranışını belirle. Aggregate olmayan 8.17 kurallarında `FROM ... METADATA _id, _index, _version` kullan; bu üç alanı KEEP/DROP ile sonuçtan çıkarma. Suppression kullanılabilirliği kurulum/lisansa göre doğrulanır; varsayılmaz.
5. **Alanlar:** Aggregate alarm yalnızca sorgunun döndürdüğü özet alanlarını taşır. `first_seen`, `last_seen` ve pivot anahtarlarını sonuçta bırak; kaynak kanıta erişimi sınamadan kuralı devretme.
6. **Limit:** Hunt için verilen `LIMIT 100`, kuralda en çok 100 aday satır bırakır. Alarm limiti ve sorgu sonucu limiti ayrı kontrol edilir. Yüksek kardinalitede alt sıradaki adayların kaybını test et.
7. **Test:** Pozitif örnek, benign örnek, boş alan, pencere sınırı, gecikmiş olay ve tekrar veriyle çalıştır. Önce gözlem modunda FP hacmini ölç, sonra üretim eşiğini seç.

Referans: [Elastic 8.17 detection rule creation](https://www.elastic.co/guide/en/security/8.17/rules-ui-create.html). Bu rehber sorgu kataloğudur; JSON detection rule paketi veya kurulu alarm seti değildir.

### Eskalasyon ve kapatma

| Kanıt | Önerilen karar |
|---|---|
| Tek hata, bilinen cihaz, doğrulanmış parola değişikliği | Nedeni ve doğrulamayı kaydet; benign kapatma değerlendir. |
| Çok hesap/kaynak, beklenmedik hedefler, ayrıcalıklı hesap | L2'ye kapsam incelemesi için aktar. |
| Şüpheli girişten sonra beklenmeyen süreç, görev veya veri aktarımı | Önceliği yükselt; L2/L3 ve olay müdahalesi akışını başlat. |
| Yalnızca eşik aşımı / nadirlik / ülke değişimi | Ek kanıt topla; tek başına ihlal ilan etme. |
| Kaynak/alan eksik veya zaman aralığı belirsiz | Sonucu belirsiz olarak kaydet; veri kalitesi işini aç. |

Containment, hesap kapatma veya izolasyon kararı kurumun olay müdahalesi prosedürü ve yetkileriyle verilir.

### Vaka devir şablonu

```markdown
## Vaka
- Vaka ID / analist / tarih:
- Tetikleyen alarm veya sorgu ID:
- Hipotez ve mevcut güven düzeyi:
- Mutlak zaman aralığı ve saat dilimi:
- Kullanılan zaman alanı (@timestamp / orijinal zaman):
- Etkilenen kullanıcı, domain/tenant, host, kaynak/hedef IP:
- Kaynak dataset ve veri/alan kapsamı:
- Çalıştırılan sorgunun tam metni:
- Özet sayı / eşik / ilk-son zaman:
- Kanıt belge kimlikleri (_index + _id), ham olay bağlantıları:
- Sıra veya nedensellik doğrulandı mı; nasıl:
- Kontrol edilen benign açıklamalar ve değişiklik kaydı:
- Eşlik eden endpoint / DNS / proxy / VPN kanıtı:
- Eksik telemetri ve belirsizlikler:
- Yapılan işlem, sorumlu, sonraki adım:
- Karar: açık / benign / doğrulanmış olay / veri yetersiz:
```

<a id="dogrulama"></a>
## 15. Hata çözümü ve doğrulama

### Hızlı hata tablosu

| Belirti | Olası neden | Yapılacak kontrol |
|---|---|---|
| `Unknown column` | Alan mapping'de yok ya da STATS/KEEP ile atıldı. | `_field_caps`, Q04, sorgu aşamaları. İki tanımsız alanı COALESCE içine almak çözmez. |
| `verification_exception` / tür uyuşmazlığı | Keyword sayı/IP, farklı indekslerde farklı tür. | Kapsamı daralt; tip dönüşümü veya ingest mapping düzeltmesi. |
| Sonuç sıfır | Zaman, yanlış dataset, boş alan, eksik telemetri veya gerçekten eşleşme yok. | Q02–Q04; eşiği ve filtreyi birer birer incele. |
| İşlem uyarısı / null sonuç | Çok değerli alana tek değerli fonksiyon, başarısız cast veya GROK. | API Warning header / Discover uyarıları; ham kayıt. |
| Beklenenden fazla sayım | İki ingest hattı, çok değerli gruplama, MV_EXPAND, session ara logları. | Kanonik kaynak ve Q61; belge sayısı ile değer sayısını ayır. |
| `RLIKE` tutmuyor | Tam string eşleşmesi, escape veya harf duyarlılığı. | `TO_LOWER`, gerektiğinde `.*`, küçük bir ROW örneği. |
| Sadece 100/1.000 satır | Açık/örtük LIMIT. | Özet öncesindeki LIMIT'i kaldır; sonuç ve alarm üst sınırını kontrol et. |
| `ENRICH` policy bulunamadı | Policy oluşturulmadı veya execute edilmedi. | Q62 hazırlık sözleşmesi ve yetkiler. |
| GeoIP boş | Enrichment yok; lab downloader kapalı. | Ham ülke etiketini bağımsız doğrulama gibi sunma. |

### Dev Tools ile salt okunur kontroller

Bu blok **ES|QL değil, Kibana Dev Tools REST sözdizimidir**. Yalnızca GET/arama işlemleridir:

```http
GET /

GET /logs-security-*/_field_caps?fields=@timestamp,event.*,source.ip,destination.ip,process.*,dns.*,url.*,siem.*

POST /_query
{
  "query": "FROM logs-security-* | WHERE @timestamp >= NOW() - 24 hours | STATS event_count = COUNT(*) BY event.dataset | SORT event_count DESC | LIMIT 20"
}
```

Gereken erişim: hedef veriler için okuma; `_field_caps` için uygun metadata görünürlüğü. `ENRICH` için ilgili policy/veri erişimleri ayrıca gerekir. Parolaları sorgu metnine veya vaka notuna yazma.

### Doğrulama kaydı

- **Kaynak bütünlüğü:** Orijinal TXT korunur. Başlangıç SHA-256: `B2449B170B884D26BD2CF959DB714016A5B758D746CBBABA798DB901FC45FD60`.
- **Sürüm / mapping:** Çalışan 8.17.4 kümesi ve `logs-security-*` field caps okundu.
- **Canlı sorgular:** 59 adet `esql` bloğunun tamamı çalışan 8.17.4 kümesine `POST /_query` ile gönderildi. Q58'de bulunan CASE `long/integer` uyuşmazlığı `TO_LONG(0)` ile düzeltildi ve yeniden çalıştırıldı; Q01'e açık LIMIT eklendi. Son hallerinde 59/59 başarılı, işlem uyarısı yok. Örnek IP/kullanıcı/host değerleri içeren sorguların boş dönmesi beklenir.
- **Ham ayrıştırma:** Q44 kontrolünde son 24 saatteki 1.731 Squid kaydının 1.731'inde URL ayrıştırıldı (%100). Bu anlık örnektir; farklı formatlarda kapsam garantisi değildir. Q27, Sysmon DNS olayı bulsa da `dns.question.name` dolu olmadığı için farklı sorgu sayısı sıfırdı; bu veri eksikliği ayrıca belirtildi.
- **Kontrollü örnekler:** Kalıcı indeks oluşturmadan ROW girdileriyle Q16'da doğru sıra, ters sıra, başarısız kalan girişler ve farklı host ayrımı sınandı. Yalnızca beklenen zincir eşleşti. Q58'de geçmiş ortalaması 2 iken son saati 60 olan örnek eşleşti, 2 olan örnek eşleşmedi. Q45, query-string/fragment içeren EXE adreslerini seçti; TXT ve `.exe.txt` örneklerini seçmedi.
- **Şablonlar:** Beş `esql-template` bloğu vardır. Q54/Q55/Q57'nin dönüşümleri yapay ROW verisiyle çalıştırıldı. Q62/Q63'te ENRICH yerine örnek çıktı kolonları verilerek sonraki mantık sınandı; policy eşleştirmesi ve gerçek entegrasyon bağlantısı test edilmedi. Ortamda indeks/policy/alarmlar oluşturulmadı.
- **Dosya yapısı:** 64 benzersiz sorgu başlığı, içindekiler bağlantıları, yerel dosya bağlantıları ve kod blokları kontrol edildi; orijinal TXT'nin SHA-256 değeri değişmedi.
- **1.1 açıklama güncellemesi:** 64 sorgunun tamamına amaç/çıktı açıklaması ve kaynağa göre ek alan önerileri eklendi. 59 sorgu + 5 şablonun kod blokları önceki sürümle aynı kaldı; önceki canlı test kaydı geçerlidir, bu güncellemede sorgular yeniden çalıştırılmadı. Ek alan önerileri koşullu uyarlamalardır; tüm varyantları canlı test edilmiş sorgular olarak değerlendirme.
- **1.2 sorgu dili güncellemesi:** Sorgulardaki özel kolon adları, GROK yakalama adları ve üretilen metin değerleri İngilizceye çevrildi; açıklamalar Türkçe korundu ve kod referansları güncellendi. 59 ES|QL sorgusu yeni adlarla canlı kümede yeniden çalıştırıldı: 59/59 başarılı, uyarı yok. Beş entegrasyon şablonunda yalnızca aynı adlandırma dönüşümü uygulandı; gerçek entegrasyon/policy testi yapılmadı.
- **1.3 tehdit avları güncellemesi:** 16 yeni gelişmiş av sorgusu (Q65–Q80) eklendi; Active Directory, Kerberos, Kalıcılık, Savunmayı Atlatma, Yanal İlerleme, C2 Beaconing, Veri Sızıntısı ve Web Shell senaryoları kapsandı.
- **1.4 web avları güncellemesi:** 10 yeni web saldırı tespiti (Q81–Q90) eklendi; False Negative durumlarını önlemek amacıyla genelden özele (funnel) mantığıyla SQLi, XSS, Path Traversal, RCE, SSRF, RFI, Open Redirect, Dirbusting, Dosya Yükleme ve XXE senaryoları kapsandı.
- **Sınır:** Sorgunun API'de çalışması; tespit doğruluğu, bütün saldırı varyantlarının kapsanması veya üretim performans testi anlamına gelmez. ŞABLON blokları için mevcut olmayan kaynak/policy üzerinde canlı tespit testi yapılamaz.

<a id="kaynaklar"></a>
## 16. Kaynak SPL kapsamı ve başvuru kaynakları

### Kaynak dosyadaki senaryoların karşılıkları

Tekrarlanan `table → stats → dedup`, eşik ve isim varyantları ilgili sorgunun açıklamasında birleştirildi. Kişi/host/IP örnekleri yeniden kullanılabilir örnek değerlerle değiştirildi.

| Kaynak SPL ailesi | Rehberde karşılığı |
|---|---|
| `tstats count/values(host/source)`, indeks/sourcetype envanteri, `head 1` | Q01–Q04, Q60 |
| Windows kullanıcı/host sayıları, servis hesabı ve `dedup host` | Q06–Q10 |
| 4624 / 4625, top/rare kullanıcı, IP/host pivotu | Q05–Q16 |
| Gelişmiş Authentication modeli, failure/success, severity ve servis hesapları | Q13–Q16, Q62 |
| EventCode açıklamaları, 4688/4689, Logon_Type 3/7/10, lower(user) | Q08, Q12, Q19 |
| Fortinet src/dest/port/action/app, rare dstip ve top action | Q28–Q29 |
| Fortinet sentbyte/rcvdbyte, MiB, iç/dış ağ | Q30, Q34, Q37 |
| Port çeşitliliği, 5m bin, SMB 445/139, known scanners | Q31–Q35, Q62 |
| FortiGate UTM URL / IPS ve bloklanan ülke | Q36, Q50'nin URL ayrıştırma ilkesi; GeoIP önkoşulu Q53/Q63 |
| DNS NX*, top query, tek istemci/domain, alt domain split/replace | Q38–Q43 |
| DNS data model, Sysmon 22, registered-domain ve NX baseline | Q27, Q38, Q40–Q42, Q58 |
| HTTP uzantıları, PowerShell UA, path çeşitliliği / status | Q44–Q50 |
| `/.passwd`, `/shadow`, `/wp-login.php` | Q48; olay anlamı düzeltildi. |
| PowerShell uzun komut, parent, kullanıcı ve bayraklar | Q20–Q23 |
| Exchange sender/recipient/domain, wildcard, delivered, dedup | Q54–Q55 |
| VPN user/src/assignip, auth failure/success, iplocation, LAST_LOGIN_GEO/outputlookup | Q51–Q53, Q63 |
| CrowdStrike / SentinelOne kullanıcı-host-site ve gürültü | Q56–Q57, Q62 |
| Squid status, 403, method, MIME, hedef istisnası, cab/exe | Q45, Q49–Q50 |
| Yeni eklenen savunma avları | Q15, Q17–Q18, Q23–Q26, Q32, Q43, Q59–Q61, Q64, Q65–Q90 |

### Kaynaktan taşınmayan mantık hataları

| Kaynaktaki sorun | Uygulanan düzeltme |
|---|---|
| 4624 sorgusunda `total_failure` adı | Başarılı oturum, `login_count/success_count` olarak adlandırıldı. |
| `dc(dest_port)` hesaplanıp tanımsız `count` üzerinde eşik | Açık `distinct_ports` alias'ı. |
| `bin _time` yapıp `_time`ı BY'a koymamak | Q13/Q31 gibi sorgularda pencere BY'a dahil. |
| Tam `_time` ile gruplama nedeniyle olayları tek tek parçalamak | Amaç özetse DATE_TRUNC penceresi; amaç kanıtsa ham zaman çizelgesi. |
| Hedef IP'yi hem `dc` hem BY'a koymak | Yatay/SMB sorgusunda hedefi BY'dan çıkarma. |
| `if(src=="10.*")` veya çıplak metinle CIDR | `CIDR_MATCH`; gerçek HOME_NET şartı. |
| `stats` sonrası kaybolan `no_profile` veya `user` alanı | Filtre/enrich işlemini alan kaybolmadan önce yapma ya da anahtarı grupta koruma. |
| Son iki DNS etiketi / URL'yi noktadan bölme | PSL tabanlı kayıtlı domain veya bilinen sonekle sınırlı ayrıştırma. |
| `stats latest` alanlarını bağımsız seçerek aynı olayı varsayma | Q07/Q63'te aynı kayıt kimliği ve zaman şartı. |
| Failure+success birlikteliğini kesin sıra sayma | Q16 zaman koşulu; Q52/Q64'te kapsam sınırı. |
| Sabit ülke / servis hesabı / tarayıcı istisnasını mutlak güven kabul etme | Bağlam, süre ve kapsam doğrulaması. |

### Başvuru kaynakları

- [ES|QL 8.17 syntax](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-syntax.html) — komut/sorgu yazımı.
- [ES|QL 8.17 commands](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-commands.html) — FROM, STATS, GROK, ENRICH ve pipeline.
- [ES|QL 8.17 functions and operators](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-functions-operators.html) — fonksiyonlar ve türler.
- [ES|QL 8.17 limitations](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-limitations.html) — null, çok değer, sonuç sınırları.
- [ES|QL 8.17 enrichment](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/esql-enrich-data.html) — policy yaşam döngüsü.
- [ECS DNS](https://www.elastic.co/guide/en/ecs/8.17/ecs-dns.html) ve [ECS Source](https://www.elastic.co/guide/en/ecs/8.17/ecs-source.html) — alan anlamları.
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) — Sysmon olayları ve kapsam.
- [Elastic Security 8.17 rule creation](https://www.elastic.co/guide/en/security/8.17/rules-ui-create.html) — sorgudan alarm kuralına geçiş.

Yerel kaynaklar: [`splunk_CheatSheat.txt`](splunk_CheatSheat.txt), [`SIEM lab README`](siem-lab/README.md), [`index template`](siem-lab/elasticsearch/config/index-template-logs-security.json), [`Windows profil`](siem-onboard/siem_onboard/profiles/windows-security.yml), [`FortiGate profil`](siem-onboard/siem_onboard/profiles/fortigate.yml), [`Squid profil`](siem-onboard/siem_onboard/profiles/squid.yml).
