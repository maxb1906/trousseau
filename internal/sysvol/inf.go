package sysvol

import (
	"strconv"
	"strings"

	"github.com/maxb1906/trousseau/internal/model"
)

// InfLine is a key = value line of an INF section.
type InfLine struct {
	Key   string
	Value string
}

// Inf is a parsed INI/INF file: sections in order, lines in order.
type Inf struct {
	Sections []string
	Lines    map[string][]InfLine // lower-case section name → lines
}

// ParseInf parses GptTmpl.inf, GPT.INI or scripts.ini (already decoded to UTF-8).
func ParseInf(text string) *Inf {
	inf := &Inf{Lines: map[string][]InfLine{}}
	cur := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			cur = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if _, ok := inf.Lines[cur]; !ok {
				inf.Sections = append(inf.Sections, cur)
				inf.Lines[cur] = nil
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			// [Service General Setting] lines have no '=' : "Spooler",4,"D:…"
			inf.Lines[cur] = append(inf.Lines[cur], InfLine{Value: line})
			continue
		}
		inf.Lines[cur] = append(inf.Lines[cur], InfLine{Key: strings.TrimSpace(k), Value: strings.TrimSpace(v)})
	}
	return inf
}

// Get returns the value of key in section (case-insensitive).
func (f *Inf) Get(section, key string) (string, bool) {
	for _, l := range f.Lines[strings.ToLower(section)] {
		if strings.EqualFold(l.Key, key) {
			return l.Value, true
		}
	}
	return "", false
}

// TemplateResult is what a GptTmpl.inf contributes to a GPT.
type TemplateResult struct {
	Settings        []model.Setting
	Privileges      map[string][]string
	GroupMembership []model.GroupMembership
}

// ParseGptTmpl extracts settings from a security template.
func ParseGptTmpl(text, file string) TemplateResult {
	inf := ParseInf(text)
	res := TemplateResult{Privileges: map[string][]string{}}
	add := func(kind, key, name, typ, val string) {
		res.Settings = append(res.Settings, model.Setting{
			Scope: "machine", Source: "gpttmpl", Kind: kind, Key: key, Name: name, Type: typ, Value: val, File: file,
		})
	}
	for _, l := range inf.Lines["system access"] {
		add("system_access", "System Access", l.Key, "", unquote(l.Value))
	}
	for _, l := range inf.Lines["kerberos policy"] {
		add("kerberos", "Kerberos Policy", l.Key, "", unquote(l.Value))
	}
	for _, l := range inf.Lines["event audit"] {
		add("event_audit", "Event Audit", l.Key, "", unquote(l.Value))
	}
	for _, l := range inf.Lines["registry values"] {
		// MACHINE\System\…\Parameters\RequireSecuritySignature=4,1
		full := l.Key
		typ, val, _ := strings.Cut(l.Value, ",")
		t, _ := strconv.Atoi(strings.TrimSpace(typ))
		val = unquote(strings.TrimSpace(val))
		if t == RegMultiSZ {
			val = strings.ReplaceAll(val, ",", "\n")
		}
		key, name := splitRegPath(full)
		add("registry", key, name, TypeName(uint32(t)), val)
	}
	for _, l := range inf.Lines["service general setting"] {
		// "Spooler",4,"D:AR(…)"
		fields := splitCSV(l.Value)
		if len(fields) >= 2 {
			add("service", "Service General Setting", unquote(fields[0]), "", strings.TrimSpace(fields[1]))
		}
	}
	for _, l := range inf.Lines["privilege rights"] {
		var who []string
		for _, s := range strings.Split(l.Value, ",") {
			if s = strings.TrimSpace(s); s != "" {
				who = append(who, s)
			}
		}
		res.Privileges[l.Key] = who
	}
	groups := map[string]*model.GroupMembership{}
	var order []string
	for _, l := range inf.Lines["group membership"] {
		k := l.Key
		var grp, rel string
		switch {
		case strings.HasSuffix(strings.ToLower(k), "__members"):
			grp, rel = k[:len(k)-len("__members")], "members"
		case strings.HasSuffix(strings.ToLower(k), "__memberof"):
			grp, rel = k[:len(k)-len("__memberof")], "memberof"
		default:
			continue
		}
		if rel != "members" {
			continue
		}
		g := groups[strings.ToLower(grp)]
		if g == nil {
			g = &model.GroupMembership{Group: grp, File: file, Action: "R"}
			groups[strings.ToLower(grp)] = g
			order = append(order, strings.ToLower(grp))
		}
		for _, m := range strings.Split(l.Value, ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.Members = append(g.Members, m)
			}
		}
	}
	for _, k := range order {
		res.GroupMembership = append(res.GroupMembership, *groups[k])
	}
	return res
}

// splitRegPath turns "MACHINE\Software\X\Name" into ("Software\X", "Name").
func splitRegPath(p string) (key, name string) {
	p = strings.TrimPrefix(p, `\`)
	for _, prefix := range []string{`MACHINE\`, `HKEY_LOCAL_MACHINE\`, `HKLM\`} {
		if len(p) >= len(prefix) && strings.EqualFold(p[:len(prefix)], prefix) {
			p = p[len(prefix):]
			break
		}
	}
	i := strings.LastIndexByte(p, '\\')
	if i < 0 {
		return "", p
	}
	return p[:i], p[i+1:]
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// splitCSV splits on commas outside double quotes.
func splitCSV(s string) []string {
	var out []string
	var cur strings.Builder
	q := false
	for _, r := range s {
		switch {
		case r == '"':
			q = !q
			cur.WriteRune(r)
		case r == ',' && !q:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(out, cur.String())
}
