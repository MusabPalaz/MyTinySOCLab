@echo off
REM  Keycloak kimlik olaylarini ECS'e cevirip Kafka'ya basar.
REM
REM  NEDEN CEKME
REM  Keycloak olaylari disari itmez; kendi veritabaninda tutup Admin API'den
REM  sunar. Bu script checkpoint'ten itibaren okur.
REM
REM  ONEMLI: Keycloak'ta olay kaydi varsayilan olarak KAPALIDIR. Kapaliysa
REM  API bos dizi doner -- hata degil, sessizce bos. keycloak-setup.py acar.
cd /d "%~dp0.."
"C:\Python313\python.exe" "%~dp0keycloak-feed.py" >> "%~dp0..\var\log\keycloak-feed.log" 2>&1
