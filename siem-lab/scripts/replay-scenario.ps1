# =============================================================================
#  Senaryo tekrar oynatici -- kural testi icin olaylari SU ANA tasir.
# -----------------------------------------------------------------------------
#  NEDEN VAR
#  Kibana kurallari "simdi"den geriye kayan bir pencereye bakar. Elimizdeki veri
#  gecmise ait oldugu icin sorgu dogru olsa bile kural asla atesLEMEZ. Bu script
#  secilen senaryonun olaylarini simdiye kaydirip boru hattina yeniden basar.
#
#  SENARYO SECIMI: ground_truth.csv
#  Olaylar 'Event' adina gore degil, ureticinin yazdigi ScenarioID'ye gore
#  secilir. Event adi sentetik bir etiket; ScenarioID ise hangi olayin hangi
#  saldiri zincirine ait oldugunun kesin kaydi. Ayni olay adi birden fazla
#  senaryoda gecebilir -- ground truth bunu ayirir.
#
#  IKI ZAMAN MODU  (senaryolar 1 dakika ile 18 saat arasi suruyor)
#
#   1) varsayilan                    TAM SADAKAT
#      Tek bir ofset: en yeni olay "simdi"ye tasinir, digerleri ayni goreli
#      mesafeyle geride kalir. Olaylar arasi ritim birebir korunur.
#      SONUC: sadece senaryonun SONUNDAKI olaylar kural penceresine duser.
#      18 saatlik bir senaryonun basindaki asama 18 saat once gorunur ve
#      6 dakikalik pencereli kural onu goremez. Gercekci olan budur.
#
#   2) -Compress <dakika>            HIZLI DUMAN TESTI
#      Senaryonun tum suresi son N dakikaya oranlanarak sikistirilir. Sira ve
#      goreli mesafeler korunur, sadece OLCEK degisir. Boylece zincirin her
#      asamasi ayni pencereye duser ve senaryoya ait TUM kurallar atesler.
#      DIKKAT: bu HIZI bozar. 8 saate yayilmis 200 DNS sorgusu 5 dakikaya
#      sikisinca "yavas beacon" degil "flood" gibi gorunur. Kuralin calistigini
#      dogrulamak icin uygundur; ESIK OLCMEK ICIN KULLANILMAZ.
#
#  BORU HATTI
#      ground_truth.csv --(ScenarioID)--> secim
#      all_logs.csv     --(filtrele)----> gecici csv
#                       --(siem-onboard)-> Kafka[security-events-ecs]
#                       --> Logstash[passthrough] --> Elasticsearch --> kural
#
#  KULLANIM
#     .\scripts\replay-scenario.ps1 -List
#     .\scripts\replay-scenario.ps1 -Scenario 9 -DryRun
#     .\scripts\replay-scenario.ps1 -Scenario 9
#     .\scripts\replay-scenario.ps1 -Scenario 1 -Compress 5
#     .\scripts\replay-scenario.ps1 -Scenario all -Compress 10
# =============================================================================
param(
    [string] $Scenario  = '',
    [switch] $List,
    [switch] $DryRun,
    [int]    $Compress  = 0,          # 0 = sikistirma yok (tam sadakat)
    [int]    $Limit     = 0,
    [string] $Source    = '',         # AttackOnly_* dizini; bos = en yenisi
    [string] $Mapping   = '',
    [string] $Topic     = 'security-events-ecs',
    [string] $Container = 'siem-kafka',
    [string] $Bootstrap = 'siem-kafka:29092',
    [string] $Python    = 'python'
)

$ErrorActionPreference = 'Stop'
$OutputEncoding           = New-Object System.Text.UTF8Encoding $false
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false

$labRoot  = Split-Path $PSScriptRoot -Parent
$repoRoot = Split-Path $labRoot -Parent
$toolDir  = Join-Path $repoRoot 'siem-onboard'
if ([string]::IsNullOrWhiteSpace($Mapping)) {
    $Mapping = Join-Path $toolDir 'examples\all_logs.mapping.yml'
}

# =============================================================================
#  Kaynak dizini bul -- en yeni AttackOnly_* uretimi
# =============================================================================
if ([string]::IsNullOrWhiteSpace($Source)) {
    $root = Join-Path $labRoot 'attack-logs'
    if (-not (Test-Path -LiteralPath $root)) {
        throw "attack-logs dizini yok. Once senaryolari uret (sentetik log ureteci ile):`n" +
              "  python attack_only_generator.py --all --no-ti-refresh --output-root `"$root`""
    }
    $cand = Get-ChildItem -LiteralPath $root -Directory -Filter 'AttackOnly_*' |
            Sort-Object Name -Descending | Select-Object -First 1
    if (-not $cand) { throw "attack-logs altinda AttackOnly_* dizini bulunamadi." }
    $Source = $cand.FullName
}
$csvPath = Join-Path $Source 'all_logs.csv'
$gtPath  = Join-Path $Source 'ground_truth.csv'
foreach ($p in @($csvPath, $gtPath, $Mapping, $toolDir)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "Bulunamadi: $p" }
}

# =============================================================================
#  SENARYO -> BEKLENEN KURAL
# -----------------------------------------------------------------------------
#  Test ederken beklentin bu. Listedeki kural atesLEMEZSE ya kural bozuktur ya
#  da o asama pencereye dusmemistir (-Compress ile dene).
# =============================================================================
$Expected = @{
    '1'  = @{ Name = 'Phishing & C2 Beacon';   Rules = 'Obfuscated Command Line, Scheduled Task, DNS Tunneling' }
    '2'  = @{ Name = 'Port / IP Scanning';     Rules = 'Horizontal Scan' }
    '3'  = @{ Name = 'Brute Force';            Rules = 'Brute Force per Account, Password Spraying' }
    '4'  = @{ Name = 'ARP Poisoning / MITM';   Rules = 'ARP Spoofing, MITM Tool Execution, Anti-Forensics' }
    '5'  = @{ Name = 'APT Kill-Chain';         Rules = 'UAC Bypass, LSASS Memory Dump, Horizontal Scan' }
    '6'  = @{ Name = 'Volumetric DDoS';        Rules = 'Volumetric Flood' }
    '7'  = @{ Name = 'Web Application Attack'; Rules = 'Web Application Attack (IPS)' }
    '8'  = @{ Name = 'Unwanted DNS Request';   Rules = 'Persistent Blocked DNS' }
    '9'  = @{ Name = 'Ransomware';             Rules = 'Shadow Copy Deletion, Security Tooling Disabled, Mass File Access' }
    '10' = @{ Name = 'Data Exfiltration';      Rules = 'DNS Tunneling, Cloud Upload, Mass File Access' }
    '11' = @{ Name = 'Kerberoasting';          Rules = 'Kerberoasting (TGS)' }
    '12' = @{ Name = 'VPN Anomaly';            Rules = 'VPN Logins from Multiple Locations' }
    '13' = @{ Name = 'Insider Threat';         Rules = 'Removable Storage, Mass File Access' }
    '17' = @{ Name = 'Cryptojacking';          Rules = 'Cryptojacking Miner' }
}

# =============================================================================
#  ground_truth.csv -> senaryo bazli olay listesi
# =============================================================================
$gt = @(Import-Csv -LiteralPath $gtPath -Encoding UTF8)
$byScenario = @{}
foreach ($row in $gt) {
    $sid = $row.ScenarioID
    if (-not $byScenario.ContainsKey($sid)) { $byScenario[$sid] = New-Object System.Collections.ArrayList }
    [void]$byScenario[$sid].Add($row)
}

if ($List -or [string]::IsNullOrWhiteSpace($Scenario)) {
    Write-Host ''
    Write-Host "  SENARYOLAR   kaynak: $(Split-Path $Source -Leaf)" -ForegroundColor Cyan
    Write-Host ('  ' + ('-' * 76)) -ForegroundColor DarkGray
    foreach ($sid in ($byScenario.Keys | Sort-Object { [int]$_ })) {
        $rows  = $byScenario[$sid]
        $times = $rows | ForEach-Object { [datetime]::Parse($_.TimestampISO) } | Sort-Object
        $mins  = [math]::Round(($times[-1] - $times[0]).TotalMinutes)
        $meta  = $Expected[$sid]
        $name  = if ($meta) { $meta.Name } else { "(senaryo $sid)" }
        Write-Host ''
        Write-Host ("  {0,-3} {1,-26}" -f $sid, $name) -ForegroundColor Yellow -NoNewline
        Write-Host ("{0,5} olay   {1,5} dk" -f $rows.Count, $mins) -ForegroundColor White
        if ($meta) { Write-Host ("       beklenen: {0}" -f $meta.Rules) -ForegroundColor DarkGray }
    }
    Write-Host ''
    Write-Host '  -Scenario all ile hepsi birden basilir.' -ForegroundColor DarkGray
    Write-Host '  Uzun senaryolarda -Compress 5 kullan: tum asamalar ayni pencereye duser.' -ForegroundColor DarkGray
    Write-Host ''
    return
}

# =============================================================================
#  Secim
# =============================================================================
if ($Scenario -eq 'all') {
    $wanted = $gt
    $label  = 'TUM SENARYOLAR'
} else {
    if (-not $byScenario.ContainsKey($Scenario)) {
        throw "Senaryo '$Scenario' ground truth'ta yok. Listelemek icin: -List"
    }
    $wanted = $byScenario[$Scenario]
    $meta   = $Expected[$Scenario]
    $label  = if ($meta) { "$Scenario - $($meta.Name)" } else { "senaryo $Scenario" }
}

$uids = @{}
foreach ($row in $wanted) { $uids[$row.EventUID] = $true }

Write-Host "[replay] Senaryo : $label" -ForegroundColor Cyan
Write-Host "[replay] Kaynak  : $(Split-Path $Source -Leaf)" -ForegroundColor DarkGray

$all = @(Import-Csv -LiteralPath $csvPath -Encoding UTF8)
$sel = @($all | Where-Object { $uids.ContainsKey($_.EventUID) })
if ($sel.Count -eq 0) { throw "Secim bos -- ground truth ile all_logs.csv eslesmiyor." }

$sel = @($sel | Sort-Object { [datetime]::Parse($_.TimestampISO) })
if ($Limit -gt 0 -and $Limit -lt $sel.Count) {
    $sel = @($sel | Select-Object -Last $Limit)
    Write-Host "[replay] Limit   : $Limit (en yeni)" -ForegroundColor DarkGray
}

$t0 = [datetime]::Parse($sel[0].TimestampISO)
$t1 = [datetime]::Parse($sel[-1].TimestampISO)
$spanMin = [math]::Round(($t1 - $t0).TotalMinutes, 1)
Write-Host "[replay] Secilen : $($sel.Count) olay   yayilim $spanMin dk" -ForegroundColor Cyan

$sel | Group-Object Device | Sort-Object Count -Descending | ForEach-Object {
    Write-Host ("             {0,5}  {1}" -f $_.Count, $_.Name) -ForegroundColor DarkGray
}

# =============================================================================
#  -Compress : tum senaryoyu son N dakikaya oranla
# -----------------------------------------------------------------------------
#  Zaman damgalari burada yeniden yaziliyor. Sonrasinda siem-onboard'un 'replay'
#  modu en yeni olayi yine "simdi"ye cekmek isteyecek -- ama en yeni olay zaten
#  simdiye yakin oldugu icin o ofset birkac saniye cikar ve bir sey bozmaz.
# =============================================================================
if ($Compress -gt 0) {
    Write-Host "[replay] SIKISTIRMA: $spanMin dk -> $Compress dk" -ForegroundColor Yellow
    Write-Host "             Sira ve goreli mesafeler korunur, HIZ bozulur." -ForegroundColor DarkYellow
    Write-Host "             Kural dogrulamak icin uygundur, esik olcmek icin DEGIL." -ForegroundColor DarkYellow

    $endAt    = [datetime]::UtcNow.AddSeconds(-5)     # gelecege tarih atma
    $startAt  = $endAt.AddMinutes(-$Compress)
    $totalSec = ($t1 - $t0).TotalSeconds
    foreach ($row in $sel) {
        $orig = [datetime]::Parse($row.TimestampISO)
        $frac = if ($totalSec -gt 0) { ($orig - $t0).TotalSeconds / $totalSec } else { 1.0 }
        $new  = $startAt.AddSeconds($frac * $Compress * 60)
        $row.TimestampISO = $new.ToString('yyyy-MM-ddTHH:mm:ss.fff') + '+00:00'
    }
}

# =============================================================================
#  Gecici CSV -- BOM'suz
# =============================================================================
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("replay-s{0}-{1}.csv" -f $Scenario, (Get-Date -Format 'yyyyMMddHHmmss'))
[System.IO.File]::WriteAllLines($tmp, ($sel | ConvertTo-Csv -NoTypeInformation),
                                (New-Object System.Text.UTF8Encoding $false))

try {
    if (-not $DryRun) {
        $health = docker inspect -f '{{.State.Health.Status}}' $Container 2>$null
        if ($LASTEXITCODE -ne 0) { throw "Container '$Container' bulunamadi." }
        if ($health -ne 'healthy') { throw "Container '$Container' saglikli degil ($health)." }
    }

    Push-Location $toolDir
    try {
        $argv = @('-m', 'siem_onboard.cli', 'load', $tmp, '-m', $Mapping)
        if ($DryRun) {
            $argv += '--dry-run'
            Write-Host "`n[replay] DRY RUN -- Kafka'ya hicbir sey gonderilmiyor.`n" -ForegroundColor Yellow
        } else {
            $argv += @('--to', 'kafka', '--topic', $Topic, '--bootstrap', $Bootstrap, '--container', $Container)
            Write-Host "`n[replay] Hedef: Kafka topic '$Topic'`n" -ForegroundColor Cyan
        }
        & $Python @argv 2>&1 | Out-String | Write-Host
        if ($LASTEXITCODE -ne 0) { throw "siem-onboard basarisiz (exit $LASTEXITCODE)" }
    }
    finally { Pop-Location }
}
finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

if ($DryRun) { return }

Write-Host ''
Write-Host "[replay] TAMAM  $($sel.Count) olay gonderildi." -ForegroundColor Green
if ($Expected[$Scenario]) {
    Write-Host ''
    Write-Host "  Beklenen kurallar: $($Expected[$Scenario].Rules)" -ForegroundColor Yellow
}
if ($Compress -eq 0 -and $spanMin -gt 10) {
    Write-Host ''
    Write-Host "  NOT: senaryo $spanMin dakikaya yayilmis." -ForegroundColor DarkYellow
    Write-Host "       Kural pencereleri 6-30 dakika oldugu icin sadece SON asama" -ForegroundColor DarkYellow
    Write-Host "       hemen atesler. Tum zinciri gormek icin: -Compress 5" -ForegroundColor DarkYellow
}
Write-Host ''
Write-Host '  Dogrulama:' -ForegroundColor Cyan
Write-Host '    Kibana -> Security -> Alerts   (son 15 dakika)'
Write-Host '    python scripts\check-alerts.py'
Write-Host ''
