$rows = Import-Csv .\all_logs.csv
$cols = $rows[0].PSObject.Properties.Name
$ortak = @($cols)

foreach ($g in ($rows | Group-Object Device)) {
    $dolu = New-Object System.Collections.Generic.List[string]

    foreach ($c in $cols) {
        foreach ($r in $g.Group) {
            if (-not [string]::IsNullOrEmpty($r.$c)) {
                $dolu.Add($c)
                break
            }
        }
    }

    # Yalnızca bu cihazda da dolu olan ortak kolonları tut.
    $ortak = @($ortak | Where-Object { $dolu.Contains($_) })

    "`n=== {0} ({1} olay) ===" -f $g.Name, $g.Count
    "  Dolu kolonlar ({0}): {1}" -f $dolu.Count, ($dolu -join ', ')
}

"`n=== Tüm cihazlarda ortak dolu kolonlar ==="
"  Ortak kolonlar ({0}): {1}" -f $ortak.Count, ($ortak -join ', ')