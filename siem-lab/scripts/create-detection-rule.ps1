# =============================================================================
#  Phase 10 -- "Possible Brute Force" tespit kuralini Kibana'ya yukler.
#
#  Kural mantigi:
#     ayni user.name  +  10 basarisiz kimlik dogrulama  +  5 dakika
#        =  Possible Brute Force  (MITRE ATT&CK T1110)
#
#  Kullanim:  .\scripts\create-detection-rule.ps1
# =============================================================================
$ErrorActionPreference = 'Stop'

$root    = Split-Path $PSScriptRoot -Parent
$envPath = Join-Path $root '.env'
$rulePath = Join-Path $root 'detection\brute-force-rule.json'

$cfg = @{}
Get-Content $envPath | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') { $cfg[$Matches[1]] = $Matches[2].Trim() }
}
$kbUrl = "http://localhost:$($cfg['KIBANA_PORT'])"
$pair  = "elastic:$($cfg['ELASTIC_PASSWORD'])"
$hdr   = @{
    Authorization = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
    'kbn-xsrf'    = 'true'
}

$body = Get-Content $rulePath -Raw

Write-Host "[rule] Kibana'ya yukleniyor: $kbUrl/api/alerting/rule" -ForegroundColor Cyan
try {
    $r = Invoke-RestMethod -Uri "$kbUrl/api/alerting/rule" -Method Post `
         -Headers $hdr -ContentType 'application/json' -Body $body
    Write-Host "[rule] OLUSTURULDU" -ForegroundColor Green
    Write-Host "  id      : $($r.id)"
    Write-Host "  name    : $($r.name)"
    Write-Host "  enabled : $($r.enabled)"
    Write-Host "  Kibana  : $kbUrl/app/management/insightsAndAlerting/triggersActions/rule/$($r.id)"
}
catch {
    $resp = $_.Exception.Response
    if ($resp) {
        $reader = New-Object IO.StreamReader($resp.GetResponseStream())
        $detail = $reader.ReadToEnd()
        Write-Host "[rule] HATA ($($resp.StatusCode)): $detail" -ForegroundColor Red
    } else {
        Write-Host "[rule] HATA: $($_.Exception.Message)" -ForegroundColor Red
    }
    exit 1
}
