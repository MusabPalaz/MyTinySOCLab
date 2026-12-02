# =============================================================================
#  Phase 7 -- Kibana Data View olusturur:  logs-security-*
#  Data View olmadan Discover'da olaylari goremezsiniz.
#
#  Kullanim:  .\scripts\create-data-view.ps1
# =============================================================================
$ErrorActionPreference = 'Stop'

$root    = Split-Path $PSScriptRoot -Parent
$cfg     = @{}
Get-Content (Join-Path $root '.env') | ForEach-Object {
    if ($_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') { $cfg[$Matches[1]] = $Matches[2].Trim() }
}
$kbUrl = "http://localhost:$($cfg['KIBANA_PORT'])"
$pair  = "elastic:$($cfg['ELASTIC_PASSWORD'])"
$hdr   = @{
    Authorization = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
    'kbn-xsrf'    = 'true'
}

$body = @{
    data_view = @{
        title         = 'logs-security-*'
        name          = 'SIEM - Security Events'
        timeFieldName = '@timestamp'
    }
    override = $true
} | ConvertTo-Json -Depth 5

Write-Host "[data-view] 'logs-security-*' olusturuluyor..." -ForegroundColor Cyan
try {
    $r = Invoke-RestMethod -Uri "$kbUrl/api/data_views/data_view" -Method Post `
         -Headers $hdr -ContentType 'application/json' -Body $body
    Write-Host "[data-view] OLUSTURULDU  id=$($r.data_view.id)  title=$($r.data_view.title)" -ForegroundColor Green
    Write-Host "  Discover: $kbUrl/app/discover" -ForegroundColor Yellow
}
catch {
    $resp = $_.Exception.Response
    if ($resp) {
        $reader = New-Object IO.StreamReader($resp.GetResponseStream())
        Write-Host "[data-view] HATA ($($resp.StatusCode)): $($reader.ReadToEnd())" -ForegroundColor Red
    } else {
        Write-Host "[data-view] HATA: $($_.Exception.Message)" -ForegroundColor Red
    }
    exit 1
}
