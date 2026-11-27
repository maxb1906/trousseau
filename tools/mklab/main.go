// Command mklab writes the synthetic lab domains to testdata/: the
// snapshots (lab-vulnerable.json, lab-clean.json) and their SYSVOL and
// NETLOGON trees (real UTF-16 GptTmpl.inf, PReg Registry.pol, GPP XML).
//
//	go run ./tools/mklab
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing/fstest"

	"github.com/maxb1906/trousseau/internal/engine"
	"github.com/maxb1906/trousseau/internal/testlab"
)

func main() {
	if err := run("testdata"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(out string) error {
	for name, lab := range map[string]*testlab.Lab{"vulnerable": testlab.Vulnerable(), "clean": testlab.Clean()} {
		if err := engine.WriteSnapshot(lab.Snapshot, filepath.Join(out, "lab-"+name+".json")); err != nil {
			return err
		}
		root := filepath.Join(out, "lab-"+name)
		if err := os.RemoveAll(root); err != nil {
			return err
		}
		for share, files := range map[string]map[string][]byte{"SYSVOL": tree(lab.Sysvol), "NETLOGON": tree(lab.Netlogon)} {
			for p, data := range files {
				dst := filepath.Join(root, share, filepath.FromSlash(p))
				if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
					return err
				}
				if err := os.WriteFile(dst, data, 0o644); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func tree(m fstest.MapFS) map[string][]byte {
	out := map[string][]byte{}
	for p, f := range m {
		out[p] = f.Data
	}
	return out
}
