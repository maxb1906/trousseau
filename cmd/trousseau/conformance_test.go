package main

import (
	"path/filepath"
	"testing"

	"github.com/maxb1906/socle/v2/suite/conformance"
)

// TestSuiteConformance vérifie « trousseau suite » avec le kit du socle, en
// analyse hors ligne de l'inventaire du lab vulnérable (aucun annuaire requis).
func TestSuiteConformance(t *testing.T) {
	if testing.Short() {
		t.Skip("compile l'exe")
	}
	inv, err := filepath.Abs("../../testdata/lab-vulnerable.json")
	if err != nil {
		t.Fatal(err)
	}
	exe := conformance.Build(t, ".", "")
	r := conformance.Test(t, conformance.Options{Command: []string{exe}, Tool: "trousseau",
		Params: map[string]any{"inventaire": inv}})
	if len(r.Results) != 1 {
		t.Fatalf("résultat : %+v", r.Results)
	}
	res := r.Results[0]
	if res.Status != "fail" || len(res.Findings) == 0 || res.Score == nil || len(res.Artifacts) != 3 {
		t.Fatalf("résultat : statut %s, %d constats, %d artefacts", res.Status, len(res.Findings), len(res.Artifacts))
	}
}
