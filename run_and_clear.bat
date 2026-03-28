@echo off
cd /d C:\Users\Administrator\Desktop\multi_host_embedding_ids
py.exe -m sysmon.sysmon_log_parser

IF %ERRORLEVEL% NEQ 0 (
    echo Parser failed. Aborting log clear.
    exit /b %ERRORLEVEL%
)

wevtutil.exe cl "Microsoft-Windows-Sysmon/Operational"