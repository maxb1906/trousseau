// Package engine orchestrates an audit for the CLI and the GUI: discovery,
// read-only collection, analysis and writing of the reports.
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/maxb1906/trousseau/internal/aplomb"
	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/collect"
	"github.com/maxb1906/trousseau/internal/ldapx"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/report"
	"github.com/maxb1906/trousseau/internal/winutil"
)

// Version is set by main (ldflags).
var Version = "dev"

// SlowDelay is the pause between LDAP pages in slow mode (--lent).
const SlowDelay = 400 * time.Millisecond

// CollectOptions drive a live collection.
type CollectOptions struct {
	DC       string                              `json:"dc"`
	Domain   string                              `json:"domain"`
	Slow     bool                                `json:"slow"`
	NoSysvol bool                                `json:"no_sysvol"`
	NoSchema bool                                `json:"no_schema"`
	Progress func(step string, index, total int) `json:"-"`
}

// Collect discovers a DC, binds with the session credentials and builds
// the snapshot. Nothing is ever written to the directory or the shares.
func Collect(ctx context.Context, o CollectOptions) (*model.Snapshot, error) {
	info, err := winutil.Discover(ctx, o.DC, o.Domain)
	if err != nil {
		return nil, err
	}
	if o.Progress != nil {
		o.Progress("discover", 0, len(collect.Steps))
	}
	conn, err := ldapx.Dial(info.DC)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", info.DC, err)
	}
	defer conn.Close()
	if o.Slow {
		conn.Delay = SlowDelay
	}
	opt := collect.Options{Progress: o.Progress, SkipSchema: o.NoSchema}
	if !o.NoSysvol {
		opt.OpenShare = func(root string) (fs.FS, error) {
			if _, err := os.Stat(root); err != nil {
				return nil, err
			}
			return os.DirFS(root), nil
		}
		if winutil.ACLSupported {
			opt.ReadACL = winutil.ReadNTFSSD
		}
	}
	snap, err := collect.Run(ctx, conn, opt)
	if err != nil {
		return nil, err
	}
	snap.Version = Version
	snap.Source = model.Source{Account: winutil.Account(), Machine: winutil.Machine(), DC: info.DC,
		Domain: info.Domain, Forest: info.Forest, BindMode: conn.Mode, Slow: o.Slow}
	if snap.Source.Domain == "" {
		snap.Source.Domain = snap.Domain.DNSName
	}
	return snap, nil
}

// AnalyzeOptions drive the analysis of a snapshot.
type AnalyzeOptions struct {
	Lang       string         `json:"lang"`
	Checks     checks.Options `json:"checks"`
	AplombPath string         `json:"aplomb_path"`
}

// Analyze builds the report of a snapshot.
func Analyze(s *model.Snapshot, o AnalyzeOptions) (*report.Report, error) {
	ro := report.Options{Lang: o.Lang, Version: Version, Checks: o.Checks}
	if o.AplombPath != "" {
		rep, err := aplomb.LoadReport(o.AplombPath)
		if err != nil {
			return nil, err
		}
		ro.AplombReport = rep
	}
	return report.Build(s, ro), nil
}

// Save writes the reports and the raw inventory (snapshot) into dir.
func Save(r *report.Report, s *model.Snapshot, dir string) (report.Files, error) {
	files, err := r.Write(dir)
	if err != nil {
		return files, err
	}
	if s != nil {
		p := filepath.Join(dir, r.BaseName()+"-inventaire.json")
		if err := WriteSnapshot(s, p); err != nil {
			return files, err
		}
		files.Snapshot = p
	}
	return files, nil
}

// WriteSnapshot writes the raw inventory JSON.
func WriteSnapshot(s *model.Snapshot, path string) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// DefaultOutDir is "rapport-<date>" next to the working directory.
func DefaultOutDir() string {
	return "rapport-" + time.Now().Format("20060102-150405")
}

// SnapshotName returns the default inventory file name for a domain.
func SnapshotName(s *model.Snapshot) string {
	d := strings.ReplaceAll(s.Domain.DNSName, ".", "-")
	return "trousseau-" + d + "-" + s.CollectedAt.UTC().Format("20060102-1504") + "-inventaire.json"
}
