package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestOfflineAudit(t *testing.T) {
	dir := t.TempDir()
	code, out, errs := runCLI(t, "--lang", "en", "audit", "--inventaire", "../../testdata/lab-vulnerable.json",
		"--aplomb", "../../testdata/aplomb-pc-001.json", "--out", dir)
	if code != 2 { // contrat v2 : défauts critiques sur le lab vulnérable
		t.Fatalf("code %d: %s", code, errs)
	}
	if !strings.Contains(out, "lab.local: score ") || !strings.Contains(out, "/100, grade E") || !strings.Contains(out, "TRS-PKI-001") {
		t.Fatalf("summary: %s", out)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "*.html"))
	if len(m) != 1 {
		t.Fatal("no HTML report")
	}
	b, _ := os.ReadFile(m[0])
	if !strings.Contains(string(b), "Escalation paths") {
		t.Fatal("report not in English")
	}
}

func TestEffectiveCLI(t *testing.T) {
	code, out, _ := runCLI(t, "--lang", "fr", "gpo-effectives", "PC-001", "--inventaire", "../../testdata/lab-vulnerable.json")
	if code != 0 || !strings.Contains(out, "1. Securite-Globale") || !strings.Contains(out, "héritage bloqué (lab.local)") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := runCLI(t, "gpo-effectives", "NOPE", "--inventaire", "../../testdata/lab-vulnerable.json"); code != 3 {
		t.Fatal("unknown computer")
	}
	if code, _, _ := runCLI(t, "frobnicate"); code != 7 {
		t.Fatal("unknown command")
	}
}

func TestCleanAuditExit(t *testing.T) {
	code, out, errs := runCLI(t, "--lang", "nl", "audit", "--inventaire", "../../testdata/lab-clean.json", "--out", t.TempDir())
	if code > 1 || !strings.Contains(out, "beoordeling") {
		t.Fatalf("code %d: %s %s", code, out, errs)
	}
}
