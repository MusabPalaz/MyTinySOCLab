@echo off
REM  Her dakika calisir: gunluk log setinden simdiki dakikayi Kafka'ya basar.
cd /d "%~dp0.."
"C:\Python313\python.exe" "%~dp0live-feed.py" >> "%~dp0..\var\log\live-feed.log" 2>&1
