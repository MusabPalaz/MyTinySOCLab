# =============================================================================
#  Kural yukleyici -- detection/*.json dosyalarini Kibana'ya basar.
# -----------------------------------------------------------------------------
#  DETECTION-AS-CODE
#  Kural GUI'de degil dosyada yasar. Kazandirdiklari:
#    * degisiklik diff'te gorunur, code review'dan gecer
#    * ayni dosya baska bir Elastic kurulumuna aynen basilir
#    * dropdown yanlis secilmez, alan sessizce bos kalmaz
#
#  IKI FARKLI KURAL SISTEMI VAR -- script ikisini de tanir:
#
#    Security detection rule        Stack rule
#    ----------------------------   -------------------------------
#    JSON'da "rule_id" var          JSON'da "rule_type_id" var
#    /api/detection_engine/rules    /api/alerting/rule
#    Alarm -> Security > Alerts     Alarm -> Stack Management > Alerts
#    Timeline, Cases, risk skoru    Sadece kural listesi
#
#  KIMLIK
#  Security kurallarinda "rule_id" SENIN verdigin kalici kimliktir; ayni dosyayi
#  tekrar basmak kopya olusturmaz, gunceller. Kibana'nin urettigi "id" ise her
#  kurulumda farklidir ve dosyada TUTULMAZ.
#
#  Kullanim:
#     .\scripts\import-rules.ps1 -DryRun     # ne gonderilecek, once bak
#     .\scripts\import-rules.ps1             # hepsini yukle
#     .\scripts\import-rules.ps1 -File detection\port-scan-horizontal.json
#     .\scripts\import-rules.ps1 -Disabled   # yukle ama kapali birak
# =============================================================================
param(
    [string] $File     = '',
    [string] $Dir      = '',
    [string] $KibanaUrl = 'http://localhost:5601',
    [string] $User     = 'elastic',
    [string] $Password = '',
    [switch] $Disabled,
    [switch] $IncludeStack,
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'
$labRoot = Split-Path $PSScriptRoot -Parent
if ([string]::IsNullOrWhiteSpace($Dir)) { $Dir = Join-Path $labRoot 'detection' }

# --- Parola: parametre yoksa .env'den oku -----------------------------------
if ([string]::IsNullOrWhiteSpace($Password)) {
    $envFile = Join-Path $labRoot '.env'
    if (-not (Test-Path -LiteralPath $envFile)) { throw ".env bulunamadi, -Password ile ver." }
    $line = Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^ELASTIC_PASSWORD=' } | Select-Object -First 1
    if (-not $line) { throw ".env icinde ELASTIC_PASSWORD yok." }
    $Password = $line -replace '^ELASTIC_PASSWORD=', ''
}
$auth = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${User}:${Password}"))
$headers = @{ Authorization = $auth; 'kbn-xsrf' = 'true' }

# --- Dosyalari topla ---------------------------------------------------------
if (-not [string]::IsNullOrWhiteSpace($File)) {
    $files = @(Get-Item -LiteralPath $File)
} else {
    $files = @(Get-ChildItem -LiteralPath $Dir -Filter '*.json' | Sort-Object Name)
}
if ($files.Count -eq 0) { throw "Hic .json bulunamadi: $Dir" }

Write-Host ''
Write-Host "  KURAL YUKLEYICI  ($($files.Count) dosya)" -ForegroundColor Cyan
Write-Host "  hedef: $KibanaUrl" -ForegroundColor DarkGray
Write-Host ''

$ok = 0; $fail = 0

foreach ($f in $files) {
    # Ham metni gonderiyoruz: ConvertFrom-Json -> ConvertTo-Json round-trip'i
    # ic ice objeleri belli bir derinlikten sonra string'e cevirir ve
    # threat[].technique[].subtechnique[] sessizce bozulur.
    $raw = [System.IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)
    $doc = $raw | ConvertFrom-Json

    if ($doc.PSObject.Properties.Name -contains 'rule_type_id') {
        # Stack rules API'sinde upsert YOK: POST her seferinde YENI kural yaratir.
        # Security tarafindaki PUT gibi "varsa guncelle" davranisi olmadigi icin
        # varsayilan olarak atliyoruz -- aksi halde her calistirmada kopya birikir.
        if (-not $IncludeStack) {
            Write-Host ("  ATLANDI  {0}" -f $f.Name) -ForegroundColor DarkYellow
            Write-Host  "           stack rule -- POST upsert yapmaz, kopya olusur."
            Write-Host  "           Yine de yuklemek icin: -IncludeStack"
            Write-Host ''
            continue
        }
        $kind = 'stack'
        $uri  = "$KibanaUrl/api/alerting/rule"
        $verb = 'POST'
        $name = $doc.name
        $ident = $doc.rule_type_id
    } elseif ($doc.PSObject.Properties.Name -contains 'rule_id') {
        # Detection engine'de tek adimda upsert YOK:
        #   POST -> olusturur, kural zaten varsa 409 Conflict doner
        #   PUT  -> gunceller, kural yoksa 404 Not Found doner
        # Bu yuzden once POST deneyip 409 alinca PUT'a dusuyoruz. Boylece ayni
        # dosya hem ilk kurulumda hem sonraki calistirmalarda dogru davranir.
        $kind = 'security'
        $uri  = "$KibanaUrl/api/detection_engine/rules"
        $verb = 'POST'
        $name = $doc.name
        $ident = $doc.rule_id
    } else {
        Write-Host ("  ATLANDI  {0}" -f $f.Name) -ForegroundColor DarkYellow
        Write-Host  "           ne 'rule_id' ne 'rule_type_id' var -- kural dosyasi degil"
        continue
    }

    if ($Disabled -and $kind -eq 'security') {
        $raw = $raw -replace '"enabled"\s*:\s*true', '"enabled": false'
    }

    Write-Host ("  [{0,-8}] {1}" -f $kind, $f.Name) -ForegroundColor Yellow
    Write-Host ("             {0}" -f $name) -ForegroundColor Gray
    Write-Host ("             {0} {1}" -f $verb, $ident) -ForegroundColor DarkGray

    if ($DryRun) { Write-Host '             DRY RUN -- gonderilmedi' -ForegroundColor DarkYellow; continue }

    try {
        $body = [Text.Encoding]::UTF8.GetBytes($raw)
        $action = 'olusturuldu'
        try {
            $res = Invoke-RestMethod -Uri $uri -Method $verb -Headers $headers `
                                     -ContentType 'application/json; charset=utf-8' -Body $body
        } catch {
            $code = $null
            if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            if ($kind -eq 'security' -and $code -eq 409) {
                # Kural zaten var -> guncelle
                $res = Invoke-RestMethod -Uri $uri -Method 'PUT' -Headers $headers `
                                         -ContentType 'application/json; charset=utf-8' -Body $body
                $action = 'guncellendi'
            } else { throw }
        }
        $state = if ($res.enabled) { 'acik' } else { 'kapali' }
        Write-Host ("             OK  {0} -> {1}" -f $action, $state) -ForegroundColor Green
        $ok++
    } catch {
        $msg = $_.Exception.Message
        # Kibana'nin gercek hata govdesi Message'da degil, response stream'inde.
        if ($_.ErrorDetails.Message) { $msg = $_.ErrorDetails.Message }
        Write-Host ("             HATA: {0}" -f $msg.Substring(0, [Math]::Min(300, $msg.Length))) -ForegroundColor Red
        $fail++
    }
    Write-Host ''
}

if ($DryRun) { return }

Write-Host ("  TAMAM  basarili={0}  hata={1}" -f $ok, $fail) -ForegroundColor $(if ($fail) { 'Yellow' } else { 'Green' })
Write-Host ''
Write-Host '  Dogrulama:' -ForegroundColor Cyan
Write-Host '    Kibana -> Security -> Rules -> Detection rules (SIEM)'
Write-Host '    Test   : .\scripts\replay-scenario.ps1 -Scenario arp-spoof'
Write-Host ''
