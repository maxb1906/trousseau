package sysvol

import (
	"path"
	"regexp"
	"strings"

	"github.com/maxb1906/trousseau/internal/model"
)

// scriptExts are the files scanned for clear-text credentials.
var scriptExts = map[string]bool{
	".bat": true, ".cmd": true, ".ps1": true, ".psm1": true, ".vbs": true, ".vbe": true, ".js": true,
	".kix": true, ".wsf": true, ".txt": true, ".ini": true, ".cfg": true, ".config": true, ".xml": true, ".au3": true,
}

// IsScript reports whether name is a text script worth scanning.
func IsScript(name string) bool { return scriptExts[strings.ToLower(path.Ext(name))] }

type credPattern struct {
	name string
	re   *regexp.Regexp
	// group is the sub-match holding the secret, masked in the excerpt.
	group int
}

var credPatterns = []credPattern{
	{"net use /user", regexp.MustCompile(`(?i)\bnet\s+use\b.*?/user:\s*\S+\s+("[^"]+"|[^\s/"]+)`), 1},
	{"password=", regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|pass|motdepasse|mot_de_passe|mdp)\s*[=:]\s*("[^"]*"|'[^']*'|\S+)`), 1},
	{"ConvertTo-SecureString -AsPlainText", regexp.MustCompile(`(?i)ConvertTo-SecureString\s+(?:-String\s+)?("[^"]+"|'[^']+')\s+-AsPlainText`), 1},
	{"psexec -p", regexp.MustCompile(`(?i)\bpsexec(?:64)?(?:\.exe)?\b.*?\s-p\s+("[^"]+"|\S+)`), 1},
	{"runas /savecred", regexp.MustCompile(`(?i)\brunas\b.*?/savecred()`), 1},
}

// ScanCredentials looks for clear-text credentials in a script. Each hit
// carries the line number and an excerpt where the secret is masked.
func ScanCredentials(text string) []model.CredHit {
	var hits []model.CredHit
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || isComment(trim) {
			continue
		}
		for _, p := range credPatterns {
			m := p.re.FindStringSubmatchIndex(line)
			if m == nil {
				continue
			}
			s, e := m[2*p.group], m[2*p.group+1]
			secret := strings.Trim(line[s:e], `"'`)
			if p.name != "runas /savecred" && !plausibleSecret(secret) {
				continue
			}
			excerpt := line[:s] + mask(line[s:e]) + line[e:]
			hits = append(hits, model.CredHit{Line: i + 1, Pattern: p.name, Excerpt: truncate(strings.TrimSpace(excerpt), 160)})
			break
		}
	}
	return hits
}

func isComment(l string) bool {
	low := strings.ToLower(l)
	return strings.HasPrefix(low, "rem ") || strings.HasPrefix(low, "::") || strings.HasPrefix(low, "#") ||
		strings.HasPrefix(low, "'") || strings.HasPrefix(low, ";") || strings.HasPrefix(low, "//")
}

// plausibleSecret filters out variables, prompts and empty values.
func plausibleSecret(s string) bool {
	if len(s) < 3 {
		return false
	}
	switch s[0] {
	case '%', '$', '*', '<', '(', '{', '[', '@':
		return false
	}
	low := strings.ToLower(s)
	for _, w := range []string{"read-host", "get-credential", "true", "false", "null", "none", "required", "prompt"} {
		if strings.HasPrefix(low, w) {
			return false
		}
	}
	return true
}

func mask(s string) string {
	q := ""
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
		q = s[:1]
	}
	if s == "" {
		return ""
	}
	return q + "********" + q
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
