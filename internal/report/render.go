package report

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	texttemplate "text/template"
	"time"

	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/i18n"
)

//go:embed templates/*
var tmplFS embed.FS

// Logo is the Trousseau mark (a key ring), as inline SVG.
const Logo = `<svg width="38" height="38" viewBox="0 0 64 64" aria-hidden="true"><rect x="4" y="4" width="56" height="56" rx="14" fill="#2f6fde"/>` +
	`<circle cx="25" cy="25" r="11" fill="none" stroke="#fff" stroke-width="4"/>` +
	`<path d="M33 33 L49 49 M42 42 L47 37 M46 46 L51 41" stroke="#fff" stroke-width="4" stroke-linecap="round" fill="none"/></svg>`

const script = `(function(){
var bs=document.querySelectorAll('.filters button[data-f]');
bs.forEach(function(b){b.addEventListener('click',function(){
 bs.forEach(function(x){x.classList.remove('on')});b.classList.add('on');var f=b.dataset.f;
 document.querySelectorAll('details.ctl').forEach(function(d){d.style.display=(f==='all'||d.dataset.status===f)?'':'none'});});});
var e=document.getElementById('expand'),open=false;
if(e)e.addEventListener('click',function(){open=!open;document.querySelectorAll('details.ctl').forEach(function(d){d.open=open})});
})();`

func funcs(lang string) map[string]any {
	t := func(key string, pairs ...string) string { return i18n.S(lang, key, pairs...) }
	return map[string]any{
		"t":        t,
		"tr":       func(x i18n.T) string { return x.Get(lang) },
		"sev":      func(s string) string { return t("sev." + s) },
		"status":   func(s string) string { return t("status." + s) },
		"diag":     func(s string) string { return t("diag." + s) },
		"reason":   func(s string) string { return t("reason." + s) },
		"fam":      func(f string) string { return t("family." + f) },
		"bind":     func(m string) string { return t("bind." + m) },
		"effort":   func(n int) string { return t(fmt.Sprintf("effort.%d", n)) },
		"families": func() []string { return checks.Families },
		"join":     strings.Join,
		"date":     func(tm time.Time) string { return tm.Format("2006-01-02") },
		"datetime": func(tm time.Time) string { return tm.UTC().Format("2006-01-02 15:04 UTC") },
		"duration": func(ms int64) string { return (time.Duration(ms) * time.Millisecond).Round(time.Second).String() },
		"scoreText": func(n int) string {
			if n < 0 {
				return "—"
			}
			return fmt.Sprint(n)
		},
		"css":  func() template.CSS { b, _ := tmplFS.ReadFile("templates/report.css"); return template.CSS(b) },
		"js":   func() template.JS { return template.JS(script) },
		"logo": func() template.HTML { return template.HTML(Logo) },
	}
}

// HTML renders the self-contained HTML report.
func (r *Report) HTML() ([]byte, error) {
	src, err := tmplFS.ReadFile("templates/report.html")
	if err != nil {
		return nil, err
	}
	tp, err := template.New("report").Funcs(funcs(r.Lang)).Parse(string(src))
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := tp.Execute(&b, r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// JSON renders the versioned JSON report.
func (r *Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// Markdown renders the summary.
func (r *Report) Markdown() ([]byte, error) {
	src, err := tmplFS.ReadFile("templates/report.md")
	if err != nil {
		return nil, err
	}
	f := funcs(r.Lang)
	f["md"] = func(s string) string { return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s) }
	tp, err := texttemplate.New("md").Funcs(f).Parse(string(src))
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := tp.Execute(&b, r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Files are the paths written by Write.
type Files struct {
	HTML     string `json:"html"`
	JSON     string `json:"json"`
	Markdown string `json:"markdown"`
	Snapshot string `json:"snapshot,omitempty"`
}

// BaseName returns "trousseau-<domain>-<date>".
func (r *Report) BaseName() string {
	d := strings.NewReplacer(".", "-", " ", "-").Replace(r.Inventory.Domain)
	if d == "" {
		d = "domaine"
	}
	return "trousseau-" + d + "-" + r.CollectedAt.UTC().Format("20060102-1504")
}

// Write writes the HTML, JSON and Markdown reports in dir.
func (r *Report) Write(dir string) (Files, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Files{}, err
	}
	base := filepath.Join(dir, r.BaseName())
	files := Files{HTML: base + ".html", JSON: base + ".json", Markdown: base + ".md"}
	for path, render := range map[string]func() ([]byte, error){files.HTML: r.HTML, files.JSON: r.JSON, files.Markdown: r.Markdown} {
		b, err := render()
		if err != nil {
			return files, err
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return files, err
		}
	}
	return files, nil
}
