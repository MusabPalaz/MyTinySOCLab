# =============================================================================
#  Phase 10 -- Brute force senaryosu simulasyonu
#  Ayni kullanici + kisa surede cok sayida basarisiz giris uretir.
#  Amac: Kibana'daki "Possible Brute Force" kuralini tetiklemek.
#
#  Kullanim:
#     .\scripts\simulate-brute-force.ps1
#     .\scripts\simulate-brute-force.ps1 -Username admin -Count 15 -SrcIp 10.10.10.66
# =============================================================================
param(
    [string] $Username = "victim-user",
    [string] $Hostname = "dc01",
    [string] $SrcIp    = "203.0.113.77",
    [int]    $Count    = 12,
    [string] $Topic    = "security-events"
)

$ErrorActionPreference = 'Stop'

# --- BOM'suz UTF-8 -----------------------------------------------------------
# PowerShell 5.1 native bir programa pipe ederken varsayilan olarak basa
# U+FEFF (BOM) koyar. Kafka'ya giden JSON'un basinda cop karakter olmamasi icin
# cikti kodlamasini BOM'suz UTF-8'e sabitliyoruz.
$OutputEncoding         = New-Object System.Text.UTF8Encoding $false
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false


Write-Host "[brute-force] '$Username' icin $Count basarisiz giris uretiliyor (kaynak: $SrcIp)" -ForegroundColor Cyan

$lines = @()
for ($i = 1; $i -le $Count; $i++) {
    $ts = (Get-Date).ToUniversalTime().AddSeconds(-($Count - $i)).ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $evt = [ordered]@{
        timestamp  = $ts
        hostname   = $Hostname
        username   = $Username
        src_ip     = $SrcIp
        src_port   = 40000 + $i
        event_type = "failed_login"
        action     = "failure"
        process    = "sshd"
        source     = "brute-force-sim"
    }
    $lines += ($evt | ConvertTo-Json -Compress)
}

# Kontrol grubu: ayni kullanicidan 1 basarili giris (kural bunu saymamali)
$tsOk = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
$lines += ([ordered]@{
    timestamp  = $tsOk
    hostname   = $Hostname
    username   = $Username
    src_ip     = $SrcIp
    event_type = "successful_login"
    action     = "success"
    process    = "sshd"
    source     = "brute-force-sim"
} | ConvertTo-Json -Compress)

($lines -join "`n") | docker exec -i siem-kafka /opt/kafka/bin/kafka-console-producer.sh `
    --bootstrap-server siem-kafka:29092 --topic $Topic

if ($LASTEXITCODE -ne 0) { throw "Kafka producer basarisiz (exit $LASTEXITCODE)" }

Write-Host "[brute-force] $($lines.Count) olay gonderildi ($Count failure + 1 success)." -ForegroundColor Green
Write-Host "[brute-force] Kibana > Alerts icinde kuralin tetiklenmesini bekleyin (~1 dk)." -ForegroundColor Yellow
