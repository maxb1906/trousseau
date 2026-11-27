package i18n

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCatalogsComplete(t *testing.T) {
	fr, en := Catalog("fr"), Catalog("en")
	for k := range fr {
		if en[k] == "" {
			t.Errorf("en: missing %s", k)
		}
	}
	for k := range en {
		if fr[k] == "" {
			t.Errorf("fr: missing %s", k)
		}
	}
	if S("en", "report.coverage", "n", "80") != "80% of controls evaluated" || S("fr", "nope") != "nope" {
		t.Fatal("S")
	}
}

// TestFrontendKeys: every literal t('…') key of the interface exists.
func TestFrontendKeys(t *testing.T) {
	re := regexp.MustCompile(`\bt\('([a-zA-Z0-9_.-]+)'`)
	fr := Catalog("fr")
	err := filepath.WalkDir("../../frontend/src", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".svelte") || strings.HasSuffix(p, ".ts")) {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if k := m[1]; !strings.HasSuffix(k, ".") && fr[k] == "" {
				t.Errorf("%s: unknown key %s", p, k)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
