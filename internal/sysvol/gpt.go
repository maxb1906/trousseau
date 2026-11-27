package sysvol

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/maxb1906/trousseau/internal/model"
)

// ACLReader returns the NTFS security descriptor of a file, given its path
// inside the FS. Nil when ACLs cannot be read (e.g. on Linux).
type ACLReader func(name string) ([]byte, error)

// ErrNoACL is returned by readers that cannot read NTFS ACLs on this platform.
var ErrNoACL = errors.New("NTFS ACLs not readable on this platform")

// Limits keep the scan cheap on large SYSVOLs.
const (
	maxFileSize   = 4 << 20
	maxGPTFiles   = 3000
	maxShareFiles = 5000
	maxDepth      = 8
)

func readLimited(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxFileSize))
}

// ReadGPT reads the policy folder dir (e.g. "lab.local/Policies/{GUID}") of fsys.
func ReadGPT(fsys fs.FS, dir string, acl ACLReader) *model.GPT {
	g := &model.GPT{Privileges: map[string][]string{}}
	var files []string
	err := fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err
			}
			return nil
		}
		if d.IsDir() {
			if strings.Count(strings.TrimPrefix(p, dir), "/") > maxDepth {
				return fs.SkipDir
			}
			return nil
		}
		if len(files) >= maxGPTFiles {
			return fs.SkipAll
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		g.Error = err.Error()
		return g
	}
	g.Readable = true
	g.Files = len(files)
	sort.Strings(files)
	for _, p := range files {
		rel := strings.TrimPrefix(strings.TrimPrefix(p, dir), "/")
		low := strings.ToLower(rel)
		base := path.Base(low)
		switch {
		case low == "gpt.ini":
			if b, err := readLimited(fsys, p); err == nil {
				if v, ok := ParseInf(DecodeText(b)).Get("General", "Version"); ok {
					if n, err := strconv.Atoi(v); err == nil {
						g.Version = &n
					}
				}
			}
		case low == "machine/microsoft/windows nt/secedit/gpttmpl.inf":
			if b, err := readLimited(fsys, p); err == nil {
				r := ParseGptTmpl(DecodeText(b), rel)
				g.Settings = append(g.Settings, r.Settings...)
				for k, v := range r.Privileges {
					g.Privileges[k] = v
				}
				g.GroupMembership = append(g.GroupMembership, r.GroupMembership...)
			}
		case low == "machine/registry.pol" || low == "user/registry.pol":
			if b, err := readLimited(fsys, p); err == nil {
				scope := "machine"
				if strings.HasPrefix(low, "user/") {
					scope = "user"
				}
				if entries, err := ParseRegistryPol(b); err == nil || len(entries) > 0 {
					g.Settings = append(g.Settings, PolSettings(entries, scope, rel)...)
				}
			}
		case strings.Contains(low, "/preferences/") && path.Ext(base) == ".xml":
			if b, err := readLimited(fsys, p); err == nil {
				scope := "machine"
				if strings.HasPrefix(low, "user/") {
					scope = "user"
				}
				if r, err := ParseGPP(b, rel, scope); err == nil {
					g.CPasswords = append(g.CPasswords, r.CPasswords...)
					g.Settings = append(g.Settings, r.Settings...)
					g.GroupMembership = append(g.GroupMembership, r.GroupMembership...)
				}
			}
		case strings.HasPrefix(low, "machine/scripts/") || strings.HasPrefix(low, "user/scripts/"):
			if base == "scripts.ini" || base == "psscripts.ini" {
				continue
			}
			g.Scripts = append(g.Scripts, readFile(fsys, p, acl, true))
		}
	}
	if len(g.Privileges) == 0 {
		g.Privileges = nil
	}
	return g
}

func readFile(fsys fs.FS, p string, acl ACLReader, scan bool) model.File {
	f := model.File{Path: p}
	if st, err := fs.Stat(fsys, p); err == nil {
		f.Size = st.Size()
	}
	if acl != nil {
		sd, err := acl(p)
		if err != nil {
			f.SDErr = err.Error()
		} else {
			f.SD = sd
		}
	}
	if scan && IsScript(p) && f.Size <= maxFileSize {
		if b, err := readLimited(fsys, p); err == nil {
			f.Hits = ScanCredentials(DecodeText(b))
		}
	}
	return f
}

// ReadShare scans a share (NETLOGON) for scripts: ACL of every file and
// clear-text credentials in text scripts.
func ReadShare(fsys fs.FS, root string, acl ACLReader) *model.Share {
	sh := &model.Share{Path: root}
	if acl != nil {
		if sd, err := acl(root); err == nil {
			sh.SD = sd
		}
	}
	count := 0
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil
		}
		if d.IsDir() {
			if strings.Count(strings.TrimPrefix(p, root), "/") > maxDepth {
				return fs.SkipDir
			}
			return nil
		}
		if count >= maxShareFiles {
			return fs.SkipAll
		}
		count++
		sh.Files = append(sh.Files, readFile(fsys, p, acl, true))
		return nil
	})
	if err != nil {
		sh.Error = err.Error()
	}
	return sh
}
