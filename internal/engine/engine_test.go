package engine

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/sysvol"
	"github.com/maxb1906/trousseau/internal/testlab"
)

// TestFixturesUpToDate: testdata/ matches the lab generator (go run ./tools/mklab).
func TestFixturesUpToDate(t *testing.T) {
	for name, lab := range map[string]*testlab.Lab{"vulnerable": testlab.Vulnerable(), "clean": testlab.Clean()} {
		want, _ := json.MarshalIndent(lab.Snapshot, "", " ")
		got, err := os.ReadFile("../../testdata/lab-" + name + ".json")
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("testdata/lab-%s.json is stale: run go run ./tools/mklab", name)
		}
		s, err := model.Load("../../testdata/lab-" + name + ".json")
		if err != nil || len(s.GPOs) == 0 {
			t.Fatal(err)
		}
		// The SYSVOL tree on disk parses to the same templates.
		root := filepath.Join("../../testdata", "lab-"+name, "SYSVOL")
		for _, g := range s.GPOs {
			gpt := sysvol.ReadGPT(os.DirFS(root), "lab.local/Policies/"+g.GUID, nil)
			if !gpt.Readable || !reflect.DeepEqual(gpt.Settings, g.GPT.Settings) || len(gpt.CPasswords) != len(g.GPT.CPasswords) {
				t.Errorf("%s %s: SYSVOL tree differs", name, g.DisplayName)
			}
		}
	}
}

func TestAnalyzeAndSave(t *testing.T) {
	s, err := model.Load("../../testdata/lab-vulnerable.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Analyze(s, AnalyzeOptions{Lang: "en", AplombPath: "../../testdata/aplomb-pc-001.json"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files, err := Save(r, s, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{files.HTML, files.JSON, files.Markdown, files.Snapshot} {
		if st, err := os.Stat(p); err != nil || st.Size() == 0 {
			t.Fatalf("%s: %v", p, err)
		}
	}
	if _, err := Analyze(s, AnalyzeOptions{AplombPath: "../../testdata/lab-clean.json"}); err == nil {
		t.Fatal("a snapshot is not an Aplomb report")
	}
}
