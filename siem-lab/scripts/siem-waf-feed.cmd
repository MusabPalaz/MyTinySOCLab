@echo off
REM  ModSecurity denetim kayitlarini ECS'e cevirip Kafka'ya basar.
REM
REM  RelevantOnly ayari yuzunden sadece 4xx/5xx (404 haric) kaydedilir:
REM  bu kaynak "gecen trafigi" degil, GUVENLIK OLAYINI gosterir.
REM  Kac istek geldi sorusu nginx erisim logunun isi.
cd /d "%~dp0.."
"C:\Python313\python.exe" "%~dp0waf-feed.py" >> "%~dp0..\var\log\waf-feed.log" 2>&1
