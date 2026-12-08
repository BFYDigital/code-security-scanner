@echo off
rem SecScan arayüzünü başlatır ve tarayıcıda açar (http://127.0.0.1:5199). Kapatmak için bu pencereyi kapatın.
cd /d "%~dp0"
title SecScan
dotnet run --project src\SecScan.Web -c Release
pause
