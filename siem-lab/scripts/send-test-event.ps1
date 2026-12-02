# =============================================================================
#  Uctan uca test -- tek bir sentetik guvenlik olayini Kafka'ya gonderir.
#  Boru hatti: Producer -> Kafka -> Logstash -> Elasticsearch -> Kibana
#  Hicbir bileseni ATLAMAZ.
#
#  Kullanim:
#     .\scripts\send-test-event.ps1
#     .\scripts\send-test-event.ps1 -Username alice -SrcIp 10.0.0.7 -Count 3
# =============================================================================
param(
    [string] $Hostname  = "test-workstation",
    [string] $Username  = "test-user",
    [string] $SrcIp     = "192.168.1.50",
    [string] $EventType = "failed_login",
    [string] $Action    = "failure",
    [int]    $Count     = 1,
    [string] $Topic     = "security-events"
)

$ErrorActionPreference = 'Stop'

# --- BOM'suz UTF-8 -----------------------------------------------------------
# PowerShell 5.1 native bir programa pipe ederken varsayilan olarak basa
# U+FEFF (BOM) koyar. Kafka'ya giden JSON'un basinda cop karakter olmamasi icin
# cikti kodlamasini BOM'suz UTF-8'e sabitliyoruz.
$OutputEncoding         = New-Object System.Text.UTF8Encoding $false
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false


$lines = @()
for ($i = 1; $i -le $Count; $i++) {
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $evt = [ordered]@{
        timestamp  = $ts
        hostname   = $Hostname
        username   = $Username
        src_ip     = $SrcIp
        event_type = $EventType
        action     = $Action
        source     = "manual-test"
    }
    $lines += ($evt | ConvertTo-Json -Compress)
}

Write-Host "[test] $Count olay '$Topic' topic'ine gonderiliyor..." -ForegroundColor Cyan
$lines | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }

# Olaylar Kafka container'i icindeki console-producer ile uretilir.
# Boylece host'a ek bir Kafka istemcisi kurmaya gerek kalmaz.
$payload = ($lines -join "`n")
$payload | docker exec -i siem-kafka /opt/kafka/bin/kafka-console-producer.sh `
    --bootstrap-server siem-kafka:29092 --topic $Topic

if ($LASTEXITCODE -ne 0) { throw "Kafka producer basarisiz (exit $LASTEXITCODE)" }

Write-Host "[test] Gonderildi. 5-10 sn sonra dogrulayin:" -ForegroundColor Green
Write-Host '  .\scripts\health-check.ps1' -ForegroundColor Yellow
