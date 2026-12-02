# =============================================================================
#  Phase 11 -- Bilesen dogrulama
#  "Container ayakta" YETMEZ. Her katmanin girdisini/ciktisini dogrular.
#
#  Kullanim:  .\scripts\health-check.ps1
# =============================================================================
$ErrorActionPreference = 'Continue'

# --- .env oku ---------------------------------------------------------------
$envPath = Join-Path $PSScriptRoot '..\.env'
if (-not (Test-Path $envPath)) { throw ".env bulunamadi: $envPath" }
$cfg = @{}
Get-Content $envPath | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') { $cfg[$Matches[1]] = $Matches[2].Trim() }
}
$esUrl   = "http://localhost:$($cfg['ES_PORT'])"
$kbUrl   = "http://localhost:$($cfg['KIBANA_PORT'])"
$topic   = $cfg['KAFKA_TOPIC']
$esAuth  = "elastic:$($cfg['ELASTIC_PASSWORD'])"
$esHdr   = @{ Authorization = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($esAuth)) }

function Row($svc, $status, $port, $inp, $outp, $health) {
    [pscustomobject]@{ Service=$svc; Status=$status; Port=$port; Input=$inp; Output=$outp; Health=$health }
}
$rows = @()

Write-Host "`n=== 1) Container durumlari ===" -ForegroundColor Cyan
docker compose ps --format 'table {{.Name}}\t{{.Service}}\t{{.Status}}' | Out-String | Write-Host

# --- Kafka ------------------------------------------------------------------
Write-Host "`n=== 2) Kafka -- broker & topic ===" -ForegroundColor Cyan
$topics = docker exec siem-kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server siem-kafka:29092 --list 2>$null
$kafkaOk = $LASTEXITCODE -eq 0 -and ($topics -contains $topic)
if ($kafkaOk) { Write-Host "[OK] broker cevap veriyor, '$topic' topic mevcut" -ForegroundColor Green }
else          { Write-Host "[FAIL] Kafka broker veya topic sorunlu" -ForegroundColor Red }

Write-Host "-- topic offset'leri (uretilen toplam olay sayisi):"
docker exec siem-kafka /opt/kafka/bin/kafka-get-offsets.sh `
    --bootstrap-server siem-kafka:29092 --topic $topic 2>$null | Out-String | Write-Host

Write-Host "-- consumer group gecikmesi (LAG = islenmemis olay):"
docker exec siem-kafka /opt/kafka/bin/kafka-consumer-groups.sh `
    --bootstrap-server siem-kafka:29092 --describe --group logstash-siem 2>$null | Out-String | Write-Host
$rows += Row 'Kafka' $(if($kafkaOk){'UP'}else{'DOWN'}) '9092 (LAN) / 29092 (ic)' 'Fluent Bit' 'Logstash' $(if($kafkaOk){'OK'}else{'FAIL'})

# --- Elasticsearch ----------------------------------------------------------
Write-Host "`n=== 3) Elasticsearch -- cluster & data stream ===" -ForegroundColor Cyan
try {
    $h = Invoke-RestMethod -Uri "$esUrl/_cluster/health" -Headers $esHdr -TimeoutSec 10
    Write-Host "[OK] cluster='$($h.cluster_name)' status='$($h.status)' nodes=$($h.number_of_nodes)" -ForegroundColor Green
    $esOk = $true
} catch { Write-Host "[FAIL] Elasticsearch'e ulasilamadi: $($_.Exception.Message)" -ForegroundColor Red; $esOk = $false }

if ($esOk) {
    try {
        # DIKKAT: 'logs-security-*' burada KULLANILMAZ. O bir ALIAS
        # (logs-security-all) ve alias bir veri akisi DEGILDIR -- sorgu bos
        # doner, script de "henuz data stream yok" diye yaniltici bir sey
        # yazardi. Sayim alias uzerinden dogru geliyordu, sadece bu liste
        # yanlisti. Kaynak basina akislar 'logs-<kaynak>-default' adinda.
        $ds = Invoke-RestMethod -Uri "$esUrl/_data_stream/logs-*" -Headers $esHdr -TimeoutSec 10
        foreach ($d in ($ds.data_streams | Sort-Object name)) { Write-Host "  data stream: $($d.name)  status=$($d.status)  backing=$($d.indices.Count)" }
        if (-not $ds.data_streams) { Write-Host "  (henuz data stream yok -- hic olay gelmemis olabilir)" -ForegroundColor Yellow }
        else { Write-Host "  toplam $($ds.data_streams.Count) veri akisi" -ForegroundColor Green }
    } catch { Write-Host "  (data stream sorgulanamadi)" -ForegroundColor Yellow }

    try {
        $cnt = Invoke-RestMethod -Uri "$esUrl/logs-security-*/_count" -Headers $esHdr -TimeoutSec 10
        Write-Host "  indekslenmis olay sayisi: $($cnt.count)" -ForegroundColor Green
    } catch { Write-Host "  indekslenmis olay sayisi: 0" -ForegroundColor Yellow }
}
$rows += Row 'Elasticsearch' $(if($esOk){'UP'}else{'DOWN'}) '9200' 'Logstash' 'Kibana' $(if($esOk){'OK'}else{'FAIL'})

# --- Logstash ---------------------------------------------------------------
Write-Host "`n=== 4) Logstash -- pipeline istatistikleri ===" -ForegroundColor Cyan
$lsJson = docker exec siem-logstash curl -fsS http://localhost:9600/_node/stats/pipelines/security 2>$null
if ($LASTEXITCODE -eq 0 -and $lsJson) {
    $ls = $lsJson | ConvertFrom-Json
    $p  = $ls.pipelines.security.events
    Write-Host "[OK] in=$($p.'in')  filtered=$($p.filtered)  out=$($p.'out')" -ForegroundColor Green
    $lsOk = $true
} else { Write-Host "[FAIL] Logstash API'ye ulasilamadi" -ForegroundColor Red; $lsOk = $false }
$rows += Row 'Logstash' $(if($lsOk){'UP'}else{'DOWN'}) '9600 (sadece ic ag)' 'Kafka' 'Elasticsearch' $(if($lsOk){'OK'}else{'FAIL'})

# --- Kibana -----------------------------------------------------------------
Write-Host "`n=== 5) Kibana ===" -ForegroundColor Cyan
try {
    $k = Invoke-RestMethod -Uri "$kbUrl/api/status" -TimeoutSec 15
    Write-Host "[OK] Kibana durumu: $($k.status.overall.level)  ($kbUrl)" -ForegroundColor Green
    $kbOk = $true
} catch { Write-Host "[FAIL] Kibana'ya ulasilamadi: $($_.Exception.Message)" -ForegroundColor Red; $kbOk = $false }
$rows += Row 'Kibana' $(if($kbOk){'UP'}else{'DOWN'}) '5601' 'Elasticsearch' 'SOC Analyst' $(if($kbOk){'OK'}else{'FAIL'})

# --- Ozet -------------------------------------------------------------------
Write-Host "`n=== OZET ===" -ForegroundColor Cyan
$rows | Format-Table -AutoSize | Out-String | Write-Host
