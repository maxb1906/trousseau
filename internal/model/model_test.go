package model

import (
	"testing"
	"time"
)

func TestDN(t *testing.T) {
	dn := `CN=Dupont\, Jean,OU=Users, DC=lab,DC=local`
	if CN(dn) != "Dupont, Jean" {
		t.Fatalf("CN: %q", CN(dn))
	}
	if Parent(dn) != "OU=Users,DC=lab,DC=local" {
		t.Fatalf("Parent: %q", Parent(dn))
	}
	if !IsUnder(dn, "dc=LAB,dc=local") || IsUnder("DC=lab,DC=local", dn) {
		t.Fatal("IsUnder")
	}
	if !SameDN("OU=A, DC=x", "ou=a,dc=X") {
		t.Fatal("SameDN")
	}
}

func TestFileTime(t *testing.T) {
	ft := FileTime(133000000000000000)
	if ft == nil || ft.Year() != 2022 {
		t.Fatalf("%v", ft)
	}
	if FileTime(0) != nil || FileTime(0x7FFFFFFFFFFFFFFF) != nil {
		t.Fatal("never")
	}
	now := time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC)
	d := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if DaysSince(&d, now) != 10 || DaysSince(nil, now) != -1 {
		t.Fatal("DaysSince")
	}
	if Interval100ns(-36288000000000) != 42*24*time.Hour {
		t.Fatal("interval")
	}
}
