#!/usr/bin/env bash
# =============================================================================
#  Phase 11 -- Bilesen dogrulama (Linux/macOS)
#  Kullanim:  ./scripts/health-check.sh
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a

ES_URL="http://localhost:${ES_PORT}"
KB_URL="http://localhost:${KIBANA_PORT}"
AUTH="elastic:${ELASTIC_PASSWORD}"

echo "=== 1) Container durumlari ==="
docker compose ps

echo
echo "=== 2) Kafka -- broker & topic ==="
docker exec siem-kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server siem-kafka:29092 --list
echo "-- topic offset'leri:"
docker exec siem-kafka /opt/kafka/bin/kafka-get-offsets.sh \
  --bootstrap-server siem-kafka:29092 --topic "${KAFKA_TOPIC}"
echo "-- consumer group LAG:"
docker exec siem-kafka /opt/kafka/bin/kafka-consumer-groups.sh \
  --bootstrap-server siem-kafka:29092 --describe --group logstash-siem

echo
echo "=== 3) Elasticsearch ==="
curl -s -u "${AUTH}" "${ES_URL}/_cluster/health?pretty"
# 'logs-security-*' burada kullanilmaz: o bir ALIAS (logs-security-all),
# alias ise veri akisi degildir -- sorgu bos doner ve "akis yok" izlenimi verir.
# Sayim alias uzerinden dogru; yanlis olan sadece bu listeydi.
echo "-- data stream:"
curl -s -u "${AUTH}" "${ES_URL}/_data_stream/logs-*" \
  | python -c "import sys,json;[print('   ',d['name'],d['status'],'backing='+str(len(d['indices']))) for d in json.load(sys.stdin)['data_streams']]" 2>/dev/null \
  || curl -s -u "${AUTH}" "${ES_URL}/_data_stream/logs-*?pretty" | head -40
echo "-- indekslenmis olay sayisi:"
curl -s -u "${AUTH}" "${ES_URL}/logs-security-*/_count?pretty"

echo
echo "=== 4) Logstash pipeline ==="
docker exec siem-logstash curl -s "http://localhost:9600/_node/stats/pipelines/security" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin)["pipelines"]["security"]["events"]; print(d)' 2>/dev/null \
  || docker exec siem-logstash curl -s "http://localhost:9600/_node/stats/pipelines/security"

echo
echo "=== 5) Kibana ==="
curl -s "${KB_URL}/api/status" | head -c 300; echo
