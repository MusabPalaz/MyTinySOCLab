@echo off
REM  SIEM'in kendi konteyner loglarini ECS'e cevirip Kafka'ya basar.
REM
REM  NEDEN GEREKLI
REM  Elastic'in denetim logu Platinum lisans istiyor; Basic'te konteyner
REM  stdout'u elimizdeki tek kaynak. Kibana arayuzunden basarisiz giris
REM  buraya duser -- ES API'sine dogrudan erisim ise HICBIR YERE dusmez.
REM
REM  Satirlarin buyuk kismi elenir (kendi kurallarimizin calisma kaydi);
REM  o veri .kibana-event-log-* icinde yapili halde zaten duruyor.
cd /d "%~dp0.."
"C:\Python313\python.exe" "%~dp0platform-feed.py" >> "%~dp0..\var\log\platform-feed.log" 2>&1
