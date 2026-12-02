@echo off
REM  Yuksek siddetli alarmlari ozet e-posta olarak gonderir.
REM
REM  NEDEN ZAMANLANMIS GOREV
REM  Kibana'nin Email connector'u GOLD istiyor; Basic'te kapali (olculdu).
REM  Kibana maili itemedigi icin biz cekiyoruz: alarm indeksini checkpoint'ten
REM  itibaren okuyup smtplib ile gonderiyoruz. Lisans maliyeti sifir.
REM
REM  TICKET FORWARDER'DAN FARKI -- DIKKAT
REM  alert-forwarder.py tekrar calissa zararsizdir: Black Ticket
REM  (source, externalId) ciftinde tekilligi KENDISI saglar, kopya ticket
REM  acilmaz. E-postada boyle bir koruma YOKTUR. Checkpoint dosyasi silinir
REM  veya --since ile atlanirsa AYNI ALARMLAR TEKRAR MAILLENIR.
REM  Tek koruma checkpoint: var\state\.alert-mail-state.json
REM
REM  ARALIK
REM  5 dakika. Daha sik calistirmak ozetleri boler: ayni olayin alarmlari
REM  ayri maillere dagilir ve ozet mantigi anlamini yitirir.
cd /d "%~dp0.."
"C:\Python313\python.exe" "%~dp0alert-mail.py" >> "%~dp0..\var\log\alert-mail.log" 2>&1
