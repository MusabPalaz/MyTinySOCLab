#!/usr/bin/env bash
# =============================================================================
#  Uctan uca test -- sentetik guvenlik olayini Kafka'ya gonderir (Linux/macOS)
#  Kullanim:  ./scripts/send-test-event.sh [adet]
# =============================================================================
set -euo pipefail

COUNT="${1:-1}"
TOPIC="${KAFKA_TOPIC:-security-events}"
HOSTNAME_V="${HOSTNAME_V:-test-workstation}"
USERNAME_V="${USERNAME_V:-test-user}"
SRC_IP="${SRC_IP:-192.168.1.50}"
EVENT_TYPE="${EVENT_TYPE:-failed_login}"
ACTION="${ACTION:-failure}"

echo "[test] ${COUNT} olay '${TOPIC}' topic'ine gonderiliyor..."

{
  for _ in $(seq 1 "${COUNT}"); do
    TS="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
    printf '{"timestamp":"%s","hostname":"%s","username":"%s","src_ip":"%s","event_type":"%s","action":"%s","source":"manual-test"}\n' \
      "${TS}" "${HOSTNAME_V}" "${USERNAME_V}" "${SRC_IP}" "${EVENT_TYPE}" "${ACTION}"
  done
} | docker exec -i siem-kafka /opt/kafka/bin/kafka-console-producer.sh \
      --bootstrap-server siem-kafka:29092 --topic "${TOPIC}"

echo "[test] Gonderildi. 5-10 sn sonra ./scripts/health-check.sh ile dogrulayin."
