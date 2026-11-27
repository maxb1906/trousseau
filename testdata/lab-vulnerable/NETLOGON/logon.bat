@echo off
net use H: \\srv-erp\home\%USERNAME%
net time \\dc1 /set /y
net use P: \\srv-erp\paie /user:LAB\svc_paie Paie2021! /persistent:no
