#!/usr/bin/env bash
# =============================================================================
#  AGENT: "Elasticsearch Setup"  --  tek seferlik bootstrap
# -----------------------------------------------------------------------------
#  Bu script es-setup container'i icinde calisir ve isini bitirince kapanir.
#    1. Elasticsearch'in hazir olmasini bekler
#    2. kibana_system parolasini ayarlar     (Kibana bu kullanici ile baglanir)
#    3. Logstash icin KISITLI yazma rolu + kullanicisi olusturur
#    4. HER KAYNAK ICIN saklama politikasi (ILM) yukler
#    5. Ortak bilesen sablonlarini (mapping + settings) yukler
#    6. HER KAYNAK ICIN ayri index template ve veri akisi olusturur
#    7. Hepsini kapsayan 'logs-security-all' alias'ini baglar
#  Idempotent'tir: tekrar tekrar calistirilabilir.
#
#  NEDEN KAYNAK BASINA AYRI INDEKS
#  Tek indekste her sorgu tum veriyi tarar; Windows kurali guvenlik duvari
#  loglarini da okur. Ayirinca uc sey kazanilir:
#    - sorgu sadece ilgili kaynagi tarar (hiz)
#    - kaynaga ozel saklama suresi verilebilir (maliyet)
#    - yetki kaynak bazinda kisitlanabilir (guvenlik)
#  Kaynak listesi: sources.conf
# =============================================================================
set -euo pipefail

ES_URL="${ES_URL:-http://siem-elasticsearch:9200}"
AUTH="elastic:${ELASTIC_PASSWORD}"

log()  { echo "[es-setup] $*"; }
fail() { echo "[es-setup][HATA] $*" >&2; exit 1; }

# --- 1) Elasticsearch hazir mi? ---------------------------------------------
log "Elasticsearch bekleniyor: ${ES_URL}"
for i in $(seq 1 60); do
  if curl -fsS -u "${AUTH}" "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=5s" >/dev/null 2>&1; then
    log "Elasticsearch hazir (deneme ${i})."
    break
  fi
  [ "${i}" -eq 60 ] && fail "Elasticsearch 60 denemede hazir olmadi."
  sleep 3
done

# --- 2) kibana_system parolasi ----------------------------------------------
log "kibana_system parolasi ayarlaniyor..."
curl -fsS -u "${AUTH}" -X POST "${ES_URL}/_security/user/kibana_system/_password" \
  -H 'Content-Type: application/json' \
  -d "{\"password\":\"${KIBANA_SYSTEM_PASSWORD}\"}" >/dev/null \
  || fail "kibana_system parolasi ayarlanamadi."
log "  -> tamam"

# --- 3) Logstash yazma rolu + kullanicisi -----------------------------------
# Logstash superuser DEGILDIR; sadece kendi log indekslerine yazabilir.
# Kaynak basina indekse gecince desen de genisledi -- eski 'logs-security-*'
# yeni akislarin (logs-fortigate-* gibi) hicbirini kapsamiyordu.
log "'siem_writer' rolu olusturuluyor..."
curl -fsS -u "${AUTH}" -X PUT "${ES_URL}/_security/role/siem_writer" \
  -H 'Content-Type: application/json' -d '{
    "cluster": ["monitor", "manage_index_templates", "manage_ilm", "read_ilm"],
    "indices": [
      {
        "names": ["logs-*"],
        "privileges": [
          "write", "create", "create_doc", "create_index",
          "auto_configure", "view_index_metadata", "manage"
        ]
      }
    ]
  }' >/dev/null || fail "siem_writer rolu olusturulamadi."
log "  -> tamam"

log "'${LOGSTASH_ES_USER}' kullanicisi olusturuluyor..."
curl -fsS -u "${AUTH}" -X PUT "${ES_URL}/_security/user/${LOGSTASH_ES_USER}" \
  -H 'Content-Type: application/json' \
  -d "{\"password\":\"${LOGSTASH_ES_PASSWORD}\",\"roles\":[\"siem_writer\"],\"full_name\":\"SIEM Lab Logstash Writer\"}" >/dev/null \
  || fail "${LOGSTASH_ES_USER} kullanicisi olusturulamadi."
log "  -> tamam"

# --- 4) Kaynak basina saklama politikasi (ILM) ------------------------------
# Her kaynagin saklama suresi farkli; sure sources.conf'un 4. kolonundan gelir.
#
# NEDEN FARKLI SURELER
# KVKK'nin amacla sinirlilik ilkesi: kisisel veri, islendigi amac icin gerekli
# olan sureden uzun tutulamaz. Proxy/DNS loglari gezinme gecmisi tasidigi icin
# en kisa, kimlik dogrulama ve surec loglari adli iz gerektirdigi icin en uzun
# surede saklanir. Gerekce dokumantasyonu: sources.conf basligi.
#
# ROLLOVER SURESININ ANLAMI
# 'delete' fazindaki min_age, belgenin yasindan degil indeksin ROLLOVER
# ettigi andan sayilir. 7 gunde bir devreden bir indekste 30 gunluk silme
# kurali, en eski belgenin 37 gun yasamasi demektir. Bu yuzden kisa saklamali
# kaynaklarda gunluk devir kullaniyoruz ve silme esiginden devir suresini
# dusuyoruz -- boylece azami belge yasi tam olarak beyan edilen sure oluyor.
log "kaynak saklama politikalari yukleniyor..."
while read -r DATASET EVDS OBSERVER SAKLAMA REST; do
  case "${DATASET}" in ''|\#*) continue ;; esac

  if [ "${SAKLAMA}" -le 30 ]; then DEVIR=1; else DEVIR=7; fi
  SIL=$(( SAKLAMA - DEVIR ))

  curl -fsS -u "${AUTH}" -X PUT "${ES_URL}/_ilm/policy/logs-${DATASET}-ilm" \
    -H 'Content-Type: application/json' -d "{
      \"policy\": {
        \"_meta\": {
          \"managed_by\": \"siem-lab\",
          \"aciklama\": \"${SAKLAMA} gun saklama (rollover ${DEVIR}g + silme ${SIL}g)\"
        },
        \"phases\": {
          \"hot\": { \"min_age\": \"0ms\", \"actions\": {
            \"rollover\": { \"max_age\": \"${DEVIR}d\", \"max_primary_shard_size\": \"5gb\" }
          }},
          \"delete\": { \"min_age\": \"${SIL}d\", \"actions\": { \"delete\": {} } }
        }
      }
    }" >/dev/null || fail "logs-${DATASET}-ilm yuklenemedi."
  log "  logs-${DATASET}-ilm  ${SAKLAMA} gun"
done < /setup/sources.conf
log "  -> tamam"

# --- 5) Ortak bilesen sablonlari --------------------------------------------
# Mapping'ler ve ayarlar TEK yerde durur; kaynak sablonlari bunlari birlestirir.
# Bir ECS alani eklemek gerektiginde alti dosya degil, bir dosya degisir.
log "bilesen sablonlari yukleniyor..."
for COMP in mappings settings; do
  curl -fsS -u "${AUTH}" -X PUT "${ES_URL}/_component_template/siem-logs-${COMP}" \
    -H 'Content-Type: application/json' \
    --data-binary "@/setup/component-template-siem-logs-${COMP}.json" >/dev/null \
    || fail "siem-logs-${COMP} bileseni yuklenemedi."
done
log "  -> tamam"

# --- 6) Kaynak basina index template + veri akisi ---------------------------
# Kaynak listesi sources.conf'tan okunuyor; yorum ve bos satirlar atlanir.
# Her kaynak icin AYRI template var cunku saklama suresi kaynaga gore degisiyor:
# sablon kendi ILM policy'sini gosteriyor. Ortak olan her sey (ECS alanlari,
# shard sayisi) bilesenlerden geliyor, sadece fark eden kisim burada.
log "kaynak indeksleri kuruluyor..."
ALIAS_ACTIONS=""
while read -r DATASET EVDS OBSERVER SAKLAMA REST; do
  case "${DATASET}" in ''|\#*) continue ;; esac

  # Sablonun KENDI template blogu, composed_of bilesenlerini EZER: ortak
  # ayarlar bilesenden gelir, saklama suresi buradan.
  curl -fsS -u "${AUTH}" -X PUT "${ES_URL}/_index_template/siem-logs-${DATASET}" \
    -H 'Content-Type: application/json' -d "{
      \"index_patterns\": [\"logs-${DATASET}-*\"],
      \"data_stream\": {},
      \"priority\": 500,
      \"composed_of\": [\"siem-logs-mappings\", \"siem-logs-settings\"],
      \"template\": { \"settings\": {
        \"index.lifecycle.name\": \"logs-${DATASET}-ilm\"
      }},
      \"_meta\": { \"managed_by\": \"siem-lab\", \"kaynak\": \"${DATASET}\",
                   \"saklama_gun\": \"${SAKLAMA}\" }
    }" >/dev/null || fail "logs-${DATASET} template yuklenemedi."

  # Veri akisini SIMDI olustur. Beklemezsek akis ilk belge gelene kadar
  # var olmaz, alias ona baglanamaz ve o ana kadar 'logs-security-*'
  # sorgulari o kaynagi hic gormez.
  curl -fsS -u "${AUTH}" -X PUT "${ES_URL}/_data_stream/logs-${DATASET}-default" >/dev/null 2>&1 || true

  ALIAS_ACTIONS="${ALIAS_ACTIONS}{\"add\":{\"index\":\"logs-${DATASET}-default\",\"alias\":\"logs-security-all\"}},"
  log "  logs-${DATASET}-default   saklama ${SAKLAMA} gun"
done < /setup/sources.conf
log "  -> tamam"

# --- 7) Hepsini kapsayan alias ----------------------------------------------
# 'logs-security-all' adi bilincli secildi: joker desen 'logs-security-*' bu
# alias'i da cozer. Boylece kaynak bazina bolunmeden once yazilmis butun
# sorgular, kurallar ve dashboard'lar hic degismeden calismaya devam eder.
log "'logs-security-all' alias'i baglaniyor..."
curl -fsS -u "${AUTH}" -X POST "${ES_URL}/_aliases" \
  -H 'Content-Type: application/json' \
  -d "{\"actions\":[${ALIAS_ACTIONS%,}]}" >/dev/null \
  || fail "alias baglanamadi."
log "  -> tamam"

# --- Ozet -------------------------------------------------------------------
log "----------------------------------------------------------------"
log "Kurulum tamamlandi."
log "  Kullanicilar : elastic (superuser), kibana_system, ${LOGSTASH_ES_USER}"
log "  Rol          : siem_writer -> logs-*"
log "  Saklama      : kaynak basina ILM (sources.conf 4. kolon)"
log "  Bilesen      : siem-logs-mappings, siem-logs-settings"
log "  Indeksler    : logs-<kaynak>-default   (sources.conf)"
log "  Alias        : logs-security-all -> hepsi ('logs-security-*' bunu bulur)"
log "----------------------------------------------------------------"
