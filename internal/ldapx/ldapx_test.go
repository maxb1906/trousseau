package ldapx

import (
	"errors"
	"testing"
)

func TestCheckAttrs(t *testing.T) {
	ok := [][]string{{"sAMAccountName", "userAccountControl"}, {"member;range=1500-*"}, {"msLAPS-PasswordExpirationTime"}, {"ms-Mcs-AdmPwdExpirationTime"}}
	for _, a := range ok {
		if err := CheckAttrs(a); err != nil {
			t.Errorf("%v refused: %v", a, err)
		}
	}
	bad := [][]string{nil, {"*"}, {"cn", "+"}, {"ms-Mcs-AdmPwd"}, {"msLAPS-Password"}, {"MSLAPS-ENCRYPTEDPASSWORD"},
		{"unicodePwd"}, {"supplementalCredentials"}, {"msDS-ManagedPassword"}, {"msFVE-RecoveryPassword"}, {"ms-mcs-admpwd;binary"}}
	for _, a := range bad {
		if err := CheckAttrs(a); !errors.Is(err, ErrForbiddenAttribute) {
			t.Errorf("%v accepted", a)
		}
	}
}

func TestRangeAttr(t *testing.T) {
	a, lo, hi, last, ok := RangeAttr("member;range=0-1499")
	if !ok || a != "member" || lo != 0 || hi != 1499 || last {
		t.Fatal("range")
	}
	if _, _, _, last, ok := RangeAttr("member;range=1500-*"); !ok || !last {
		t.Fatal("last range")
	}
	if _, _, _, _, ok := RangeAttr("member"); ok {
		t.Fatal("plain")
	}
}

func TestEntry(t *testing.T) {
	e := &Entry{Attrs: map[string][][]byte{"uac": {[]byte("514")}, "whencreated": {[]byte("20240102030405.0Z")}}}
	if n, ok := e.Int("UAC"); !ok || n != 514 {
		t.Fatal("int")
	}
	if tm := e.GeneralizedTime("whenCreated"); tm == nil || tm.Year() != 2024 || tm.Hour() != 3 {
		t.Fatal("time")
	}
	if e.Has("missing") || e.IntOr("missing", 7) != 7 {
		t.Fatal("missing")
	}
}
