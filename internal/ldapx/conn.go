package ldapx

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// PageSize is the number of entries per page (paged results control).
const PageSize = 500

// sdFlags: OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
// The SACL (0x8) is never requested: a standard user cannot read it.
const sdFlags = 0x7

// Conn is a read-only directory connection. Only Search is exposed.
type Conn struct {
	c *ldap.Conn
	// Delay is waited between pages and between searches (--lent).
	Delay time.Duration
	// Mode describes how the connection is protected (ldaps, starttls, ldap).
	Mode string
	// Requests counts the LDAP search operations sent.
	Requests int
}

// Wrap makes a read-only Conn from an authenticated go-ldap connection.
func Wrap(c *ldap.Conn, mode string) *Conn { return &Conn{c: c, Mode: mode} }

// Close closes the connection.
func (c *Conn) Close() error { return c.c.Close() }

func scopeOf(s Scope) int {
	switch s {
	case ScopeBase:
		return ldap.ScopeBaseObject
	case ScopeOne:
		return ldap.ScopeSingleLevel
	}
	return ldap.ScopeWholeSubtree
}

// Search runs a paged search, then completes ranged attributes.
func (c *Conn) Search(ctx context.Context, r Request) ([]*Entry, error) {
	if err := CheckAttrs(r.Attrs); err != nil {
		return nil, err
	}
	attrs := append([]string(nil), r.Attrs...)
	if r.SD {
		attrs = append(attrs, "nTSecurityDescriptor")
	}
	var controls []ldap.Control
	if r.SD {
		controls = append(controls, &ldap.ControlMicrosoftSDFlags{ControlValue: sdFlags})
	}
	var out []*Entry
	paging := ldap.NewControlPaging(PageSize)
	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		req := ldap.NewSearchRequest(r.Base, scopeOf(r.Scope), ldap.NeverDerefAliases, 0, 0, false,
			r.Filter, attrs, append(append([]ldap.Control(nil), controls...), paging))
		c.Requests++
		res, err := c.c.Search(req)
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				return out, nil
			}
			return out, err
		}
		for _, e := range res.Entries {
			out = append(out, convert(e))
		}
		pc, _ := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if pc == nil || len(pc.Cookie) == 0 {
			break
		}
		paging.SetCookie(pc.Cookie)
		c.wait(ctx)
	}
	for _, e := range out {
		if err := c.completeRanges(ctx, e); err != nil {
			return out, err
		}
	}
	c.wait(ctx)
	return out, nil
}

func (c *Conn) wait(ctx context.Context) {
	if c.Delay <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(c.Delay):
	}
}

func convert(e *ldap.Entry) *Entry {
	out := &Entry{DN: e.DN, Attrs: map[string][][]byte{}}
	for _, a := range e.Attributes {
		out.Attrs[strings.ToLower(a.Name)] = a.ByteValues
	}
	return out
}

var reRange = regexp.MustCompile(`^([^;]+);range=(\d+)-(\d+|\*)$`)

// RangeAttr parses "member;range=0-1499" into ("member", 0, 1499, false);
// last is true for "…-*".
func RangeAttr(name string) (attr string, lo, hi int, last, ok bool) {
	m := reRange.FindStringSubmatch(strings.ToLower(name))
	if m == nil {
		return "", 0, 0, false, false
	}
	lo, _ = strconv.Atoi(m[2])
	if m[3] == "*" {
		return m[1], lo, 0, true, true
	}
	hi, _ = strconv.Atoi(m[3])
	return m[1], lo, hi, false, true
}

// completeRanges fetches the remaining values of attributes returned with a
// range option (groups with more than ~1500 members).
func (c *Conn) completeRanges(ctx context.Context, e *Entry) error {
	for name, vals := range e.Attrs {
		attr, _, hi, last, ok := RangeAttr(name)
		if !ok {
			continue
		}
		delete(e.Attrs, name)
		all := append([][]byte(nil), vals...)
		for !last {
			next := fmt.Sprintf("%s;range=%d-*", attr, hi+1)
			req := ldap.NewSearchRequest(e.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
				"(objectClass=*)", []string{next}, nil)
			c.Requests++
			res, err := c.c.Search(req)
			if err != nil {
				return err
			}
			if len(res.Entries) == 0 {
				break
			}
			found := false
			for _, a := range res.Entries[0].Attributes {
				if n, _, h, l, ok := RangeAttr(a.Name); ok && n == attr {
					all = append(all, a.ByteValues...)
					hi, last, found = h, l, true
				}
			}
			if !found {
				break
			}
			c.wait(ctx)
		}
		e.Attrs[attr] = all
	}
	return nil
}

// IsInsufficientRights reports an LDAP access error.
func IsInsufficientRights(err error) bool {
	var le *ldap.Error
	if errors.As(err, &le) {
		return le.ResultCode == ldap.LDAPResultInsufficientAccessRights
	}
	return false
}
