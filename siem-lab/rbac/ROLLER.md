# SOC Rolleri ve Yetkileri

Bir şirkette SIEM'e kimin ne yetkiyle bağlanacağı.

**Neden ayrı bir konu:** SIEM, şirketteki herkesin verisini tutan tek yerdir,
kimin hangi siteye girdiği, kim ne zaman nereden bağlandı, hangi dosyayı açtı.
Aynı zamanda bir olay çıktığında **kanıtın** durduğu yerdir. Bu ikisi RBAC'i
sıradan bir "kim neyi görsün" sorusundan çıkarır:

- Yetki fazla verilirse SIEM'in kendisi bir gözetim aracına dönüşür.
- Yetki yanlış dağıtılırsa saldırgan (ya da içerideki biri) kendi izini silebilir.

---

## Roller

| Rol | Ne yapar | Neyi yapamaz |
|---|---|---|
| **L1: Triyaj** | Alarmları okur, ilk incelemeyi yapar, ticket açar, yanlış pozitifi işaretler | Kural yazamaz/değiştiremez, log silemez, yetki veremez |
| **L2: Olay Müdahale** | Araştırır, ham logda serbest sorgu yazar, case yönetir, kural **önerir** | Kuralı canlıya kendi alamaz, altyapıya dokunamaz |
| **L3: Tespit Mühendisi / Threat Hunter** | Kural yazar ve devreye alır, dashboard kurar, hunting yapar | Kullanıcı/rol yönetemez, saklama süresini değiştiremez |
| **SIEM Yöneticisi** | Küme, indeks şablonu, saklama politikası, boru hattı, kullanıcı ve roller |, (ama alarm triyajı işi değil) |
| **SOC Yöneticisi** | Dashboard ve rapor okur, metrik takip eder | Ham log okumaz, kural değiştirmez |
| **Denetim / Uyum (KVKK)** | Saklama politikalarını, denetim izini ve kimin neye eriştiğini görür | **Ham kişisel veriyi okumaz** |

### Neden L1 kural yazamaz

Alarm yorgunluğu gerçek bir sorundur ve en hızlı çözümü kuralı kapatmaktır.
L1'e kural yetkisi verilirse gürültülü kural, incelenmesi gereken kural olduğu
halde susturulur, ve bunu kimse fark etmez. Kural değişikliği ayrı bir rolde
olunca değişiklik bir talebe, dolayısıyla bir kayda dönüşür.

### Neden L3 yetki yönetemez

Tespit yazan kişi aynı zamanda kimin neyi göreceğine karar veremez. Bu klasik
**görevler ayrılığı** ilkesidir: bir kişi hem kanıtı üretecek kuralı hem de o
kanıta erişimi tek başına kontrol ederse denetlenemez hale gelir.

---

## Görevler ayrılığı: en kritik üç kural

**1. Logu üreten, logu silemez.**
Sunucu yöneticisi kendi sunucusunun loglarını SIEM'den silememeli. Silebiliyorsa
log tutmanın anlamı kalmaz.

**2. Kuralı yazan, alarmı tek başına kapatamaz.**
Ya da tersi. İkisi aynı kişideyse "alarm üretmeyen kural" yazmak mümkün olur.

**3. Kimse kendi hesabıyla saklama süresini kısaltamamalı.**
Saklama süresini değiştirmek delil karartma yeteneğidir. SIEM Yöneticisinde
olmalı ve değişiklik denetim izine düşmeli.

---

## Veri hassasiyeti: herkes her kaynağı görmemeli

SIEM'deki en hassas veri saldırı logları değil, **gezinme geçmişidir**. Proxy
ve DNS logları birleşince bir çalışanın hangi siteye ne zaman girdiği çıkar;
buradan sağlık, siyasi görüş, inanç gibi **özel nitelikli kişisel veri**
çıkarılabilir.

Bu yüzden erişim kaynak bazında kısıtlanabilmeli:

| Kaynak | Kim erişmeli |
|---|---|
| `logs-winevent-*`, `logs-syslog-*` | L1, L2, L3, olay incelemesinin çekirdeği |
| `logs-fortigate-*`, `logs-dns-*` | L1, L2, L3 |
| `logs-squid-*` (proxy / URL) | **Sadece L2+**, gerekçeli. L1 triyajı için genelde gerekmez |

> Bu labda indeksler kaynağa göre ayrıldığı için bu kısıtlama teknik olarak
> mümkün. Tek indekste olsaydı "ya hepsi ya hiçbiri" demek zorunda kalırdık,
> kaynak başına indeksin üç gerekçesinden biri buydu.

---

## Elastic karşılıkları

Elastic'te yetki iki katmandır ve **ikisi de gerekir**:

- **Elasticsearch**: hangi indekse erişilecek (`indices`, `cluster`)
- **Kibana**: hangi uygulama kullanılacak (`feature_*`)

Sadece Kibana yetkisi verirsen ekran açılır ama veri gelmez; sadece
Elasticsearch yetkisi verirsen veri vardır ama ekran yoktur.

| Rol | ES indeks | ES cluster | Kibana özellikleri |
|---|---|---|---|
| L1 | `read` → `logs-winevent-*`, `logs-syslog-*`, `logs-fortigate-*`, `logs-dns-*`, `logs-other-*`, `.alerts-security.*` | `monitor` | `siem: read`, `securitySolutionCasesV2: all`, `dashboard: read`, `discover: read` |
| L2 | L1 + `logs-squid-*` | `monitor` | L1 + `discover: all`, `visualize: read`, `maps: read` |
| L3 | L2 (tüm `logs-*` read) | `monitor`, `read_ilm` | `siem: all`, `securitySolutionCasesV2: all`, `dashboard: all`, `discover: all`, `visualize: all`, `maps: all`, `dev_tools: all`, `indexPatterns: all`, `stackAlerts: all` |
| SIEM Yöneticisi | `all` → `logs-*` | `manage_ilm`, `manage_index_templates`, `manage_pipeline`, `manage_security`, `monitor` | tümü + `savedObjectsManagement: all`, `advancedSettings: all` |
| SOC Yöneticisi | `read` → `.alerts-security.*` | `monitor` | `dashboard: read`, `siem: read` |
| Denetim | `read` → **sadece** `.kibana-event-log-*` | `monitor`, `read_ilm` | `dashboard: read`, `savedObjectsManagement: read` |

**Alarm indeksi ayrıdır.** `.alerts-security.alerts-default-*` gizli bir
indekstir; log okuma yetkisi ona erişim vermez, ayrıca verilmelidir. L1 log
okuyamasa bile alarm okuyabilir, bazı kurumlar triyajı böyle kurar.

**Kural yazma yetkisi `siem: all` içindedir.** L1'i `siem: read` ile
sınırlamanın asıl sebebi budur; `all` verirsen kural silme yetkisini de vermiş
olursun.

---

## Break-glass: acil durum hesabı

Her SOC'ta tam yetkili bir hesap gerekir ama günlük kullanımda olmamalıdır.

- Ayrı bir hesap (`elastic` süper kullanıcısı **kişiye ait olmamalı**)
- Parola bir kasada, kullanımı iki kişi onayıyla
- Kullanıldığı anda alarm üretmeli, evet, SIEM kendi yönetici hesabını da izler
- Kullanım sonrası parola değişir

Bu labda şu an her şey `elastic` ile dönüyor; gerçek kurumda bu tek başına bir
bulgudur.

---

## Sık yapılan hatalar

| Hata | Sonucu |
|---|---|
| Herkese `superuser` vermek | Denetlenemez; kim ne yaptı belli olmaz |
| L1'e kural yetkisi vermek | Gürültülü kurallar sessizce kapatılır |
| Servis hesabına insan yetkisi vermek | Logstash'in yazma hesabı okuma da yapabiliyorsa, ele geçirilirse tüm veri okunur |
| Yetkiyi kişiye vermek, role değil | Kişi ayrılınca yetki kalır; devirde herkes birbirinin yetkisini alır |
| Alarm indeksini unutmak | Log yetkisi var, alarm görünmüyor, "SIEM bozuk" sanılır |
| Rolü verip test etmemek | Yetki eksikliği çoğu zaman boş ekran olarak görünür, hata olarak değil |

---

## Nasıl doğrulanır

```bash
python scripts/import-roles.py --test
```

Her rol için o rolün yetkileriyle sınırlı geçici bir API anahtarı üretip
izinli ve yasak işlemleri tek tek dener. Parola gerekmez, kullanıcı yaratılmaz.

### Yetki testinin en büyük tuzağı: joker desenler

**Yetkisiz bir joker desen sorgusu hata vermez.** Elasticsearch joker'i
kullanıcının yetkili olduğu indekslerle eşler, geriye boş küme kalır ve istek
başarıyla biter. Bu labda ölçüldü, `soc_l1` rolü proxy loguna yetkisiz:

```
logs-squid-*        ->  HTTP 200,  count = 0          sessizce boş
logs-squid-default  ->  HTTP 403,  security_exception
```

İlk satıra bakıp "kısıtlama çalışıyor" demek yanlıştır, aynı sonucu veri
gerçekten yokken de alırsın. Testi **jokersiz** indeks adıyla yaz.

Kesin cevap için yetkinin kendisini sor:

```bash
POST /_security/user/_has_privileges
{ "index": [{ "names": ["logs-squid-default"], "privileges": ["read"] }] }
```

Aynı sorun Kibana'da da vardır: yetki eksikse panel **boş görünür, hata
vermez**. "Panel boş" ile "yetki yok" ayrımı elle yapılmalıdır.

---

*Bu labdaki uygulaması: `rbac/roles/*.json` (6 rol) · `scripts/import-roles.py`*
