param(
    [string]$InputCsv = '.\all_logs.csv'
)

$ErrorActionPreference = 'Stop'
$culture = [System.Globalization.CultureInfo]::InvariantCulture
$inputPath = (Resolve-Path -LiteralPath $InputCsv).ProviderPath
$rows = @(Import-Csv -LiteralPath $inputPath -Encoding UTF8)

if ($rows.Count -eq 0) { throw 'CSV dosyasi bos.' }

$cols = @($rows[0].PSObject.Properties.Name)
foreach ($requiredColumn in @('Timestamp', 'TimestampISO')) {
    if ($cols -cnotcontains $requiredColumn) {
        throw ('{0} kolonu bulunamadi.' -f $requiredColumn)
    }
}
if ($cols -ccontains 'timestamp' -or $cols -ccontains 'original_timestamp') {
    throw 'Eklenecek timestamp veya original_timestamp kolonu zaten mevcut.'
}

# Once tum tarihleri dogrula ve gercek zaman sirasina gore en yenisini bul.
$parsed = [DateTimeOffset[]]::new($rows.Count)
$max = [DateTimeOffset]::MinValue

for ($i = 0; $i -lt $rows.Count; $i++) {
    $value = [string]$rows[$i].TimestampISO
    $dt = [DateTimeOffset]::MinValue

    if ($value -notmatch '(?:Z|[+-]\d{2}:\d{2})$' -or
        -not [DateTimeOffset]::TryParse(
            $value, $culture,
            [System.Globalization.DateTimeStyles]::None, [ref]$dt
        )) {
        throw ('CSV kaydi {0}: gecersiz veya saat dilimi eksik TimestampISO: {1}' -f ($i + 1), $value)
    }

    $parsed[$i] = $dt
    if ($dt -gt $max) { $max = $dt }
}

# Makine zamanini ve ortak kaydirma farkini yalnizca bir kez hesapla.
$now = [DateTimeOffset](Get-Date)

# Offset'i TAM SANIYEYE yuvarla (asagi). Iki sebep:
#   1) Yuvarlanmazsa her olay $now'in salise kesrini miras alir ve 2223 olayin
#      hepsi ayni ".5931718" ile biter -- sentetik oldugu bakar bakmaz belli olur.
#   2) Asagi yuvarlama son olayin gelecege kaymayacagini garanti eder.
$offset = [TimeSpan]::FromSeconds([Math]::Floor(($now - $max).TotalSeconds))

# Her calistirmada kaynak CSV'nin yaninda yeni bir dosya olustur.
$fileName = '{0}_shifted_{1}_{2}.jsonl' -f
    [System.IO.Path]::GetFileNameWithoutExtension($inputPath),
    $now.ToString('yyyyMMdd_HHmmss'),
    [Guid]::NewGuid().ToString('N')
$outputPath = Join-Path ([System.IO.Path]::GetDirectoryName($inputPath)) $fileName

# CreateNew mevcut bir dosyanin uzerine yazilmasini engeller.
$stream = [System.IO.File]::Open(
    $outputPath, [System.IO.FileMode]::CreateNew,
    [System.IO.FileAccess]::Write, [System.IO.FileShare]::None
)
$writer = $null

try {
    $writer = [System.IO.StreamWriter]::new(
        $stream, [System.Text.UTF8Encoding]::new($false)
    )

    for ($i = 0; $i -lt $rows.Count; $i++) {
        $row = $rows[$i]

        # Timestamp ve timestamp birbirinden farkli anahtarlar olarak tutulur.
        $record = [System.Collections.Specialized.OrderedDictionary]::new(
            [System.StringComparer]::Ordinal
        )
        # Iki kural birden uygulaniyor:
        #
        # 1) Bos alanlari JSON'a KOYMA. 36 kolonun ~14'u her satirda bos; bunlari
        #    gondermek Elasticsearch'te binlerce bos keyword degeri yaratir ve
        #    dashboard'larda her grafigin altina dev bir "" dilimi olarak duser.
        #
        # 2) Timestamp ve TimestampISO kolonlarini ATLA. Ikisi de asagida
        #    uretilen 'timestamp' alaniyla AYNI ani gosteriyor. Ucunu birden
        #    gondermek:
        #      - PowerShell'de 'Timestamp' / 'timestamp' cakismasi yaratir
        #        (ConvertFrom-Json anahtarlari buyuk/kucuk harf duyarsiz okur),
        #      - Elasticsearch'te ayni gercegin uc kopyasi olarak indekslenir;
        #        ikisi keyword olarak maplenir, tarih araligi sorgusuna girmez.
        #    Zaman bilgisi iki alanda tutulur ve yeter: timestamp (kaydirilmis,
        #    boru hattinin sozlesmesi) + original_timestamp (adli referans).
        $atla = @('Timestamp', 'TimestampISO')
        foreach ($property in $row.PSObject.Properties) {
            if ($atla -contains $property.Name) { continue }
            if ($null -ne $property.Value -and [string]$property.Value -ne '') {
                $record.Add($property.Name, $property.Value)
            }
        }

        # Kaydirma TimestampISO uzerinden yapilir; kaydin saat dilimi korunur.
        $shifted = $parsed[$i].Add($offset)
        $record.Add('timestamp', $shifted.ToString('o', $culture))
        $record.Add('original_timestamp', [string]$row.TimestampISO)

        $json = ConvertTo-Json -InputObject $record -Depth 10 -Compress
        $writer.WriteLine($json)
    }
}
finally {
    if ($null -ne $writer) { $writer.Dispose() }
    $stream.Dispose()
}

[PSCustomObject]@{
    KayitSayisi       = $rows.Count
    EskiEnYeniZaman   = $max.ToString('o', $culture)
    YeniEnYeniZaman   = $now.ToString('o', $culture)
    Kaydirma          = $offset.ToString()
    CiktiDosyasi      = $outputPath
}