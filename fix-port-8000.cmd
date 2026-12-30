@echo off
set "PS1=%~dp0fix-port-8000.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$q=[char]34; Start-Process powershell.exe -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File ' + $q + $env:PS1 + $q)"
