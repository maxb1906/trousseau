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
	fr := Catalog("fr")
	for _, l := range []string{"nl", "en", "de"} {
		other := Catalog(l)
		for k, v := range fr {
			if other[k] == "" {
				t.Errorf("%s: missing %s", l, k)
			}
			for _, ph := range regexp.MustCompile(`\{[a-z_]+\}`).FindAllString(v, -1) {
				if !strings.Contains(other[k], ph) {
					t.Errorf("%s: %s lacks %s", l, k, ph)
				}
			}
		}
		for k := range other {
			if fr[k] == "" {
				t.Errorf("fr: missing %s (present in %s)", k, l)
			}
		}
	}
	if Normalize("nl-BE") != "nl" || (T{FR: "a", EN: "b"}).Get("nl") != "b" || (T{FR: "a", NL: "c", EN: "b"}).Get("nl") != "c" {
		t.Fatal("nl")
	}
	if Normalize("de-BE") != "de" || (T{FR: "a", EN: "b"}).Get("de") != "b" || S("de", "report.title") != "Active-Directory-Prüfung" {
		t.Fatal("de")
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
