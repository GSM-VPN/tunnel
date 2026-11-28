@echo off
rem Restarts the server five seconds after it ends.
cd /d "%~dp0"
:run
gsm-vpn-server.exe >> vpn-server.log 2>&1
ping -n 6 127.0.0.1 > nul
goto run
