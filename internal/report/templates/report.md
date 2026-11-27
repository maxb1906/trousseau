# Trousseau — {{t "report.title"}} — {{.Inventory.Domain}}

| | |
|---|---|
| {{t "report.account"}} | {{.Source.Account}} |
| {{t "report.machine"}} | {{.Source.Machine}} |
| {{t "report.dc"}} | {{.Source.DC}} ({{bind .Source.BindMode}}) |
| {{t "report.collected"}} | {{datetime .CollectedAt}} |
| {{t "report.version"}} | {{.Version}} |

> {{t "report.authorized"}}

## {{t "report.score"}}

**{{t "report.global"}} : {{scoreText .Score.Score}}/100 ({{.Score.Grade}})**{{if .Score.Capped}} — {{t "report.capped"}}{{end}} · {{t "report.coverage" "n" (print .Score.Coverage)}}

| {{t "report.family"}} | Score | {{t "report.grade"}} | {{t "sev.critical"}} | {{t "sev.high"}} | {{t "sev.medium"}} | {{t "status.not_evaluable"}} |
|---|---|---|---|---|---|---|
{{range .Score.Families}}| {{.Family}} — {{fam .Family}} | {{scoreText .Score}} | {{.Grade}} | {{.Counts.Critical}} | {{.Counts.High}} | {{.Counts.Medium}} | {{.Counts.NotEvaluable}} |
{{end}}
## {{t "report.top"}}

| # | {{t "report.control"}} | {{t "report.severity"}} | {{t "report.objects"}} | {{t "report.effort"}} |
|---|---|---|---|---|
{{range .Top}}| {{.Rank}} | {{.ID}} — {{md .Title}} | {{sev .Severity}} | {{.Count}} | {{effort .Effort}} |
{{end}}
## {{t "report.paths"}}

{{range .Paths}}- **{{sev .Severity}}** — {{range $i, $s := .Steps}}{{if $i}} → {{end}}{{$s.Text}}{{end}} ({{.Check}})
{{else}}{{t "report.no_paths"}}
{{end}}
## {{t "report.controls"}}

{{range .Results}}{{if eq .Status "fail"}}- **{{.ID}}** {{md .Title}} — {{sev .Severity}}, {{len .Findings}} {{t "report.objects_l"}}
{{end}}{{end}}
### {{t "status.not_evaluable"}}

{{range .Results}}{{if eq .Status "not_evaluable"}}- **{{.ID}}** {{md .Title}} — {{md .Note}}
{{end}}{{end}}
{{with .Aplomb}}## {{t "report.aplomb"}}

{{with .Host}}{{t "report.aplomb_host" "host" .Host}} :

{{range .Diagnoses}}- **{{.Aplomb}}** — {{diag .Status}}{{with .Winning}} (« {{.GPO}} » = {{.Value}}){{end}}{{range .Candidates}} · « {{.GPO}} » : {{reason .Reason}}{{end}}
{{end}}
{{end}}{{t "report.aplomb_coverage"}} : {{index .Counts "covered"}} {{diag "covered"}}, {{index .Counts "conflict"}} {{diag "conflict"}}, {{index .Counts "uncovered"}} {{diag "uncovered"}}, {{index .Counts "not_fixable"}} {{diag "not_fixable"}}.
{{end}}
---
{{t "report.footer" "version" .Version}}
