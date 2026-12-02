# =============================================================================
#  CSV replay producer -- kaydirilmis .jsonl dosyasini Kafka'ya basar.
# -----------------------------------------------------------------------------
#  Bu script bir COLLECTOR taklididir. Canliya gecince yerini Fluent Bit alacak,
#  boru hattinin geri kalani (Kafka -> Logstash -> ES -> Kibana) hic degismeyecek.
#
#  ONEMLI: Burada normalizasyon YAPILMAZ. Kolon adlari oldugu gibi gider.
#          SrcIP -> source.ip donusumu Logstash'in isidir (Adim 3).
#
#  Kullanim:
#     .\scripts\push-to-kafka.ps1 -Limit 10 -DryRun     # once bak
#     .\scripts\push-to-kafka.ps1 -Limit 10             # kucuk parti gonder
#     .\scripts\push-to-kafka.ps1                       # hepsini gonder
# =============================================================================
param(
    # Bos birakilirsa en yeni all_logs_shifted_*.jsonl dosyasi secilir.
    [string] $JsonlPath = '',
    # 0 = hepsi
    [int]    $Limit     = 0,
    [string] $Topic     = 'security-events',
    [string] $Container = 'siem-kafka',
    [string] $Bootstrap = 'siem-kafka:29092',
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'

# --- BOM'suz UTF-8 -----------------------------------------------------------
# PowerShell 5.1 native bir programa pipe ederken basa U+FEFF koyar.
# Bu daha once Logstash'te "message" alaninin basina cop karakter olarak dustu.
$OutputEncoding           = New-Object System.Text.UTF8Encoding $false
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false

# --- Girdi dosyasini bul -----------------------------------------------------
if ([string]::IsNullOrWhiteSpace($JsonlPath)) {
    $root = Split-Path $PSScriptRoot -Parent
    $cand = Get-ChildItem -LiteralPath $root -Filter 'all_logs_shifted_*.jsonl' |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $cand) { throw "all_logs_shifted_*.jsonl bulunamadi. Once tools	ime-Editor.ps1 calistir." }
    $JsonlPath = $cand.FullName
}
$JsonlPath = (Resolve-Path -LiteralPath $JsonlPath).ProviderPath
Write-Host "[push] Kaynak : $JsonlPath" -ForegroundColor Cyan

# --- Satirlari oku -----------------------------------------------------------
$lines = @(Get-Content -LiteralPath $JsonlPath -Encoding UTF8 | Where-Object { $_.Trim() -ne '' })
if ($lines.Count -eq 0) { throw 'Dosya bos.' }

if ($Limit -gt 0 -and $Limit -lt $lines.Count) {
    $lines = $lines[0..($Limit - 1)]
}
Write-Host "[push] Gonderilecek: $($lines.Count) olay -> topic '$Topic'" -ForegroundColor Cyan

# --- Saglik kontrolu: hedef gercekten ayakta mi? -----------------------------
# Kayip log = kor nokta. Broker kapaliyken "gonderdim" demektense burada dururuz.
$health = docker inspect -f '{{.State.Health.Status}}' $Container 2>$null
if ($LASTEXITCODE -ne 0) { throw "Container '$Container' bulunamadi. 'docker compose up -d' calistir." }
if ($health -ne 'healthy') { throw "Container '$Container' saglikli degil (durum: $health)." }

# --- DryRun: Kafka'ya dokunmadan ilk 3 kaydi goster --------------------------
if ($DryRun) {
    Write-Host "[push] DRY RUN -- Kafka'ya hicbir sey gonderilmiyor.`n" -ForegroundColor Yellow
    # Satirlar HAM haliyle basiliyor: ConvertFrom-Json ile round-trip YAPMIYORUZ.
    # Sebep: PowerShell'in JSON parser'i anahtarlari buyuk/kucuk harf duyarsiz
    # okur, kaynakta 'Foo' ve 'foo' varsa "duplicated keys" hatasi verir --
    # halbuki JSON da Elasticsearch de bunu kabul eder. Dry run'in isi telde
    # ne gidecegini GOSTERMEK; onu bir parser'dan gecirip degistirmek degil.
    $i = 0
    $lines | Select-Object -First 3 | ForEach-Object {
        $i++
        Write-Host "--- kayit $i ---" -ForegroundColor DarkGray
        # Write-Host: cikti akisina birakirsak PowerShell tamponlar ve satirlar
        # Write-Host mesajlarindan SONRA toplu basilir -- sira karisir.
        Write-Host $_
        Write-Host ''
    }
    Write-Host "[push] Toplam $($lines.Count) satir gonderilmeye hazir." -ForegroundColor Yellow
    return
}

# --- Gonder ------------------------------------------------------------------
# Tek pipe: satir basina bir docker exec DEGIL. 2223 process acmak dakikalar surer;
# gercek collector'lar da batch gonderir.
$before = Get-Date
($lines -join "`n") | docker exec -i $Container `
    /opt/kafka/bin/kafka-console-producer.sh --bootstrap-server $Bootstrap --topic $Topic

if ($LASTEXITCODE -ne 0) { throw "Kafka producer basarisiz (exit $LASTEXITCODE)" }
$sure = (Get-Date) - $before

Write-Host "`n[push] TAMAM  $($lines.Count) olay gonderildi ($([math]::Round($sure.TotalSeconds,1)) sn)" -ForegroundColor Green
Write-Host "[push] Dogrula:" -ForegroundColor Yellow
Write-Host "  docker exec $Container /opt/kafka/bin/kafka-get-offsets.sh --bootstrap-server $Bootstrap --topic $Topic"
Write-Host "  powershell -ExecutionPolicy Bypass -File .\scripts\health-check.ps1"
