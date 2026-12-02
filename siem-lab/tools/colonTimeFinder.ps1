$rows = @(Import-Csv .\all_logs.csv)

if ($rows.Count -eq 0) {
    throw "CSV dosyası boş."
}

$cols = $rows[0].PSObject.Properties.Name

# Zamanla ilişkili kolon adları.
$namePattern = '(?i)(time|date|epoch|utc|tarih|saat)'

# Yaygın tarih/saat biçimleri:
# 2026-09-05T14:30:12.123Z
# 2026-09-05 14:30:12+03:00
# 05.09.2026 14:30:12
# 14:30:12
$valuePattern = @'
(?x)
(?<!\d)
(?:
    \d{4}[-/]\d{2}[-/]\d{2}
    (?:[Tt\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?
       (?:[Zz]|[+-]\d{2}:?\d{2})?)?
  |
    \d{2}[./-]\d{2}[./-]\d{4}
    (?:\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)?
  |
    \d{2}:\d{2}:\d{2}(?:[.,]\d+)?
    (?:[Zz]|[+-]\d{2}:?\d{2})?
)
(?!\d)
'@

foreach ($g in ($rows | Group-Object Device)) {
    $found = @(
        foreach ($c in $cols) {
            $nameHit = $c -match $namePattern
            $contentHits = 0
            $firstValue = $null
            $timeExample = $null

            foreach ($r in $g.Group) {
                $value = [string]$r.$c

                if ([string]::IsNullOrWhiteSpace($value)) {
                    continue
                }

                if ($null -eq $firstValue) {
                    $firstValue = $value
                }

                $match = [regex]::Match($value, $valuePattern)

                if ($match.Success) {
                    $contentHits++

                    if ($null -eq $timeExample) {
                        $timeExample = $match.Value
                    }
                }
            }

            # Bu cihazda tamamen boş olan kolonları atla.
            if ($null -eq $firstValue) {
                continue
            }

            if ($nameHit -or $contentHits -gt 0) {
                $reason = if ($nameHit -and $contentHits -gt 0) {
                    "Kolon adı + içerik"
                } elseif ($nameHit) {
                    "Kolon adı"
                } else {
                    "İçerik"
                }

                $example = if ($null -ne $timeExample) {
                    $timeExample
                } else {
                    $firstValue
                }

                if ($example.Length -gt 100) {
                    $example = $example.Substring(0, 100) + "..."
                }

                [PSCustomObject]@{
                    Kolon             = $c
                    Tespit            = $reason
                    TarihSaatliSatir   = $contentHits
                    Ornek             = $example
                }
            }
        }
    )

    "`n=== {0} ({1} olay) ===" -f $g.Name, $g.Count
    "Zaman kolonu adayları ({0}): {1}" -f `
        $found.Count, ($found.Kolon -join ', ')

    $found | Format-Table -AutoSize -Wrap
}