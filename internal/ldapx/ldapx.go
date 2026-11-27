// Package ldapx is Trousseau's read-only access to the directory: search
// only (no Add, Modify, Delete, ModifyDN or extended operation is exposed),
// paged searches, range retrieval of large multi-valued attributes, the
// SD_FLAGS control (owner, group, DACL — never the SACL) and a guard that
// refuses any request for secret attributes (LAPS passwords, hashes…).
package ldapx

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Scope of a search.
type Scope int

const (
	ScopeBase Scope = iota
	ScopeOne
	ScopeSub
)

// Request is a search request.
type Request struct {
	Base   string
	Scope  Scope
	Filter string
	Attrs  []string
	// SD asks for nTSecurityDescriptor with SD_FLAGS = owner|group|DACL.
	SD bool
}

// Entry is a search result entry. Attribute names are lower-case.
type Entry struct {
	DN    string
	Attrs map[string][][]byte
}

// Directory is the read-only directory interface used by the collector.
type Directory interface {
	Search(ctx context.Context, r Request) ([]*Entry, error)
}

// ErrForbiddenAttribute is returned for requests that could return a secret.
var ErrForbiddenAttribute = errors.New("ldapx: attribute refused by the read-only guard")

// forbidden lists attributes that are never requested, even if the account
// could read them: LAPS passwords, password hashes and credential material.
var forbidden = map[string]bool{
	"ms-mcs-admpwd":                       true,
	"mslaps-password":                     true,
	"mslaps-encryptedpassword":            true,
	"mslaps-encryptedpasswordhistory":     true,
	"mslaps-encrypteddsrmpassword":        true,
	"mslaps-encrypteddsrmpasswordhistory": true,
	"unicodepwd":                          true,
	"userpassword":                        true,
	"unixuserpassword":                    true,
	"dbcspwd":                             true,
	"ntpwdhistory":                        true,
	"lmpwdhistory":                        true,
	"supplementalcredentials":             true,
	"currentvalue":                        true, // secret objects
	"priorvalue":                          true,
	"msds-managedpassword":                true, // gMSA blob
	"trustauthincoming":                   true,
	"trustauthoutgoing":                   true,
	"msfve-recoverypassword":              true, // BitLocker recovery
	"msfve-keypackage":                    true,
	"mstpm-owner-information":             true,
	"mstpm-ownerinformation":              true,
}

// CheckAttrs rejects attribute lists that could return a secret: an empty
// list or "*" (all attributes), "+" and any forbidden attribute.
func CheckAttrs(attrs []string) error {
	if len(attrs) == 0 {
		return fmt.Errorf("%w: an explicit attribute list is required", ErrForbiddenAttribute)
	}
	for _, a := range attrs {
		base := strings.ToLower(strings.TrimSpace(a))
		if i := strings.IndexByte(base, ';'); i >= 0 {
			base = base[:i]
		}
		if base == "*" || base == "+" || base == "" || forbidden[base] {
			return fmt.Errorf("%w: %s", ErrForbiddenAttribute, a)
		}
	}
	return nil
}

// Has reports whether the attribute is present with at least one value.
func (e *Entry) Has(name string) bool { return len(e.Attrs[strings.ToLower(name)]) > 0 }

// Str returns the first value of an attribute as a string.
func (e *Entry) Str(name string) string {
	v := e.Attrs[strings.ToLower(name)]
	if len(v) == 0 {
		return ""
	}
	return string(v[0])
}

// Strs returns all values of an attribute as strings.
func (e *Entry) Strs(name string) []string {
	v := e.Attrs[strings.ToLower(name)]
	if len(v) == 0 {
		return nil
	}
	out := make([]string, len(v))
	for i, b := range v {
		out[i] = string(b)
	}
	return out
}

// Bytes returns the first value of a binary attribute.
func (e *Entry) Bytes(name string) []byte {
	v := e.Attrs[strings.ToLower(name)]
	if len(v) == 0 {
		return nil
	}
	return v[0]
}

// AllBytes returns all values of a binary attribute.
func (e *Entry) AllBytes(name string) [][]byte { return e.Attrs[strings.ToLower(name)] }

// Int returns an integer attribute (ok=false when absent or invalid).
func (e *Entry) Int(name string) (int, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(e.Str(name)), 10, 64)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

// IntOr returns an integer attribute or def.
func (e *Entry) IntOr(name string, def int) int {
	if n, ok := e.Int(name); ok {
		return n
	}
	return def
}

// Int64 returns a large integer attribute (FILETIME, intervals).
func (e *Entry) Int64(name string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(e.Str(name)), 10, 64)
	return n, err == nil
}

// GeneralizedTime parses whenCreated-style values ("20240101120000.0Z").
func (e *Entry) GeneralizedTime(name string) *time.Time {
	s := e.Str(name)
	if s == "" {
		return nil
	}
	for _, layout := range []string{"20060102150405.0Z", "20060102150405Z", "20060102150405.0-0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}
