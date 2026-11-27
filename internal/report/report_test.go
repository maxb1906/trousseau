package report

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/maxb1906/trousseau/internal/aplomb"
	"github.com/maxb1906/trousseau/internal/testlab"
)

var rawKey = regexp.MustCompile(`\b(report|sev|status|diag|reason|family|bind|effort|gap)\.[a-z_]+\b`)

func TestRender(t *testing.T) {
	rep, err := aplomb.LoadReport("../../testdata/aplomb-pc-001.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"fr", "en"} {
		r := Build(testlab.Vulnerable().Snapshot, Options{Lang: lang, Version: "test", AplombReport: rep, Now: testlab.Now})
		if len(r.Results) != 37 || len(r.Top) != 10 || len(r.Paths) == 0 || r.Aplomb == nil || r.Aplomb.Host == nil {
			t.Fatalf("%s: incomplete report", lang)
		}
		h, err := r.HTML()
		if err != nil {
			t.Fatal(err)
		}
		md, err := r.Markdown()
		if err != nil {
			t.Fatal(err)
		}
		js, err := r.JSON()
		if err != nil {
			t.Fatal(err)
		}
		for name, b := range map[string][]byte{"html": h, "md": md, "json": js} {
			s := string(b)
			if strings.Contains(s, "RklYVFVSRS") {
				t.Errorf("%s/%s: cpassword value leaked", lang, name)
			}
			if name != "json" {
				if m := rawKey.FindString(s); m != "" && !strings.Contains(m, "report.json") {
					t.Errorf("%s/%s: untranslated key %q", lang, name, m)
				}
			}
		}
		if regexp.MustCompile(`(src|href)="https?:`).Match(h) {
			t.Errorf("%s: external resource in HTML", lang)
		}
		var back map[string]any
		if err := json.Unmarshal(js, &back); err != nil || back["schema"] != Schema {
			t.Fatal("json schema")
		}
		if os.Getenv("TRS_WRITE") != "" {
			if _, err := r.Write(os.Getenv("TRS_WRITE") + "/" + lang); err != nil {
				t.Fatal(err)
			}
		}
	}
}
