@echo off
REM deploiement agent
xcopy \\lab.local\NETLOGON\agent C:\agent /e /y
net use Z: \\srv-erp\deploy /user:LAB\svc_deploy Deploy2019! /persistent:no
