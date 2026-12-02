@echo off
REM  Elastic alarmlarini Black Ticket'a aktarir.
REM
REM  NEDEN ZAMANLANMIS GOREV
REM  Basic lisansta Kibana'nin Webhook connector'u yok (Gold istiyor). Alarmi
REM  Kibana itemedigi icin biz cekiyoruz: bu script alarm indeksini checkpoint'ten
REM  itibaren okuyup ticket API'sine POST eder.
REM
REM  TEKRAR CALISMASI ZARARSIZ
REM  Black Ticket (source, externalId) ciftinde tekilligi kendisi sagliyor.
REM  Gorev iki kez calissa da, checkpoint kaybolsa da kopya ticket acilmaz.
cd /d "%~dp0.."
"C:\Python313\python.exe" "%~dp0alert-forwarder.py" >> "%~dp0..\var\log\alert-forwarder.log" 2>&1
