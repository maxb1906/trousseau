@echo off
net use H: \\srv-erp\home\%USERNAME%
net time \\dc1 /set /y
