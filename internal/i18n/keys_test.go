package i18n

import "testing"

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
