package sysvol

import (
	"encoding/xml"
	"io"
	"strconv"
	"strings"

	"github.com/maxb1906/trousseau/internal/model"
)

// GPPResult is what a Group Policy Preferences XML file contributes.
type GPPResult struct {
	CPasswords      []model.CPassword
	Settings        []model.Setting // Registry.xml items
	GroupMembership []model.GroupMembership
}

// ParseGPP scans a GPP XML file (Groups.xml, Services.xml, ScheduledTasks.xml,
// DataSources.xml, Drives.xml, Printers.xml, Registry.xml…).
//
// cpassword: only whether the attribute is non-empty is recorded. Its value
// is dropped as soon as the tokenizer returns it and is never stored,
// decrypted nor logged.
func ParseGPP(data []byte, file, scope string) (GPPResult, error) {
	var res GPPResult
	dec := xml.NewDecoder(strings.NewReader(DecodeText(data)))
	// The text is already UTF-8, whatever the declaration says.
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	dec.Strict = false

	type frame struct {
		name    string
		attrs   map[string]string
		members []string
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			f := &frame{name: t.Name.Local, attrs: map[string]string{}}
			hasCPassword := false
			for _, a := range t.Attr {
				if strings.EqualFold(a.Name.Local, "cpassword") {
					// Never keep the value.
					if strings.TrimSpace(a.Value) != "" {
						hasCPassword = true
					}
					continue
				}
				f.attrs[strings.ToLower(a.Name.Local)] = a.Value
			}
			var parent *frame
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			if hasCPassword {
				cp := model.CPassword{File: file, Element: t.Name.Local}
				if parent != nil {
					cp.Element = parent.name
					cp.Name = parent.attrs["name"]
					cp.Changed = parent.attrs["changed"]
				}
				cp.UserName = firstNonEmpty(f.attrs["username"], f.attrs["accountname"], f.attrs["runas"], f.attrs["newname"])
				res.CPasswords = append(res.CPasswords, cp)
			}
			if t.Name.Local == "Member" && len(stack) >= 2 {
				// Groups.xml: Group > Properties > Members > Member
				if props := stack[len(stack)-2]; props.name == "Properties" {
					m := firstNonEmpty(f.attrs["sid"], f.attrs["name"])
					if f.attrs["sid"] != "" {
						m = "*" + f.attrs["sid"]
					}
					if strings.EqualFold(f.attrs["action"], "REMOVE") {
						m = "-" + m
					}
					props.members = append(props.members, m)
				}
			}
			stack = append(stack, f)
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if f.name != "Properties" || len(stack) == 0 {
				continue
			}
			parent := stack[len(stack)-1]
			switch parent.name {
			case "Group":
				g := model.GroupMembership{Group: firstNonEmpty(f.attrs["groupname"], parent.attrs["name"]), Members: f.members,
					Action: f.attrs["action"], File: file}
				if sid := f.attrs["groupsid"]; sid != "" {
					g.Group = "*" + sid
				}
				if f.attrs["deleteallusers"] == "1" || f.attrs["deleteallgroups"] == "1" {
					g.Action += "!" // members replaced
				}
				res.GroupMembership = append(res.GroupMembership, g)
			case "Registry":
				if s, ok := gppRegistry(f.attrs, scope, file); ok {
					res.Settings = append(res.Settings, s)
				}
			}
		}
	}
	return res, nil
}

func gppRegistry(a map[string]string, scope, file string) (model.Setting, bool) {
	hive := strings.ToUpper(a["hive"])
	switch hive {
	case "HKEY_LOCAL_MACHINE":
		scope = "machine"
	case "HKEY_CURRENT_USER":
		scope = "user"
	default:
		return model.Setting{}, false
	}
	s := model.Setting{Scope: scope, Source: "gpp_registry", Kind: "registry", File: file,
		Key: a["key"], Name: a["name"], Type: a["type"], Value: a["value"]}
	if a["default"] == "1" {
		s.Name = ""
	}
	if strings.EqualFold(a["action"], "D") {
		s.Delete, s.Value = true, ""
	}
	switch strings.ToUpper(s.Type) {
	case "REG_DWORD", "REG_QWORD":
		// GPP stores numbers in hexadecimal ("00000001").
		if v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s.Value), "0x"), 16, 64); err == nil {
			s.Value = strconv.FormatUint(v, 10)
		}
	}
	return s, true
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
