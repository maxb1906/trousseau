package sysvol

import (
	"encoding/binary"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf16"
)

func utf16le(s string) []byte {
	b := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func TestRegistryPolRoundTrip(t *testing.T) {
	in := []PolEntry{
		{Key: `Software\Policies\Microsoft\Windows NT\DNSClient`, Value: "EnableMulticast", Type: RegDWORD, Data: DWORD(0)},
		{Key: `Software\Policies\Microsoft\Windows\System`, Value: "Banner", Type: RegSZ, Data: SZ("Bonjour")},
		{Key: `Software\Policies\Microsoft\Windows Defender\Exclusions\Paths`, Value: "**del.C:\\Temp", Type: RegSZ, Data: SZ(" ")},
		{Key: `Software\Policies\X`, Value: "**delvals.", Type: RegSZ, Data: SZ(" ")},
	}
	b := EncodeRegistryPol(in)
	out, err := ParseRegistryPol(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 4 || out[0].Key != in[0].Key || out[1].Value != "Banner" {
		t.Fatalf("%+v", out)
	}
	s := PolSettings(out, "machine", "Machine/Registry.pol")
	if s[0].Value != "0" || s[0].Type != "REG_DWORD" || s[1].Value != "Bonjour" {
		t.Fatalf("%+v", s)
	}
	if !s[2].Delete || s[2].Name != `C:\Temp` || !s[3].Delete || s[3].Name != "*" {
		t.Fatalf("deletions: %+v", s[2:])
	}
	if _, err := ParseRegistryPol([]byte("nope")); err != ErrNotPReg {
		t.Fatal("signature")
	}
	for i := 8; i < len(b); i++ {
		ParseRegistryPol(b[:i]) // must not panic
	}
}

const gptTmpl = `[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 1
MinimumPasswordLength = 7
PasswordComplexity = 1
LockoutBadCount = 0
EnableGuestAccount = 0
[Kerberos Policy]
MaxTicketAge = 10
[Registry Values]
MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature=4,1
MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5
MACHINE\Software\Test\Multi=7,a,b
[Privilege Rights]
SeDebugPrivilege = *S-1-5-32-544
SeRemoteInteractiveLogonRight = *S-1-5-32-544,*S-1-5-21-1-2-3-513
[Service General Setting]
"Spooler",4,"D:AR(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
[Group Membership]
*S-1-5-32-544__Memberof =
*S-1-5-32-544__Members = *S-1-5-21-1-2-3-512,LAB\helpdesk
[Version]
signature="$CHICAGO$"
Revision=1
`

func TestParseGptTmpl(t *testing.T) {
	r := ParseGptTmpl(DecodeText(utf16le(gptTmpl)), "GptTmpl.inf")
	find := func(kind, name string) string {
		for _, s := range r.Settings {
			if s.Kind == kind && strings.EqualFold(s.Name, name) {
				return s.Value
			}
		}
		return "<absent>"
	}
	if find("system_access", "MinimumPasswordLength") != "7" || find("kerberos", "MaxTicketAge") != "10" {
		t.Fatal("system access / kerberos")
	}
	if find("registry", "RequireSecuritySignature") != "1" || find("registry", "LmCompatibilityLevel") != "5" {
		t.Fatal("registry values")
	}
	if find("registry", "Multi") != "a\nb" || find("service", "Spooler") != "4" {
		t.Fatal("multi / service")
	}
	for _, s := range r.Settings {
		if s.Name == "RequireSecuritySignature" && s.Key != `System\CurrentControlSet\Services\LanManServer\Parameters` {
			t.Fatalf("key %q", s.Key)
		}
	}
	if got := r.Privileges["SeRemoteInteractiveLogonRight"]; len(got) != 2 {
		t.Fatalf("privileges %v", got)
	}
	if len(r.GroupMembership) != 1 || r.GroupMembership[0].Group != "*S-1-5-32-544" || len(r.GroupMembership[0].Members) != 2 {
		t.Fatalf("groups %+v", r.GroupMembership)
	}
}

const groupsXML = `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
 <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrateur" changed="2019-03-01 10:00:00" uid="{X}">
  <Properties action="U" newName="" fullName="" description="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="Administrateur"/>
 </User>
 <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="vide" uid="{Y}">
  <Properties action="U" cpassword="" userName="vide"/>
 </User>
 <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" uid="{Z}">
  <Properties action="U" newName="" description="" deleteAllUsers="1" deleteAllGroups="1" removeAccounts="0" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
   <Members>
    <Member name="LAB\Domain Admins" action="ADD" sid="S-1-5-21-1-2-3-512"/>
    <Member name="LAB\helpdesk" action="ADD" sid=""/>
   </Members>
  </Properties>
 </Group>
</Groups>`

func TestParseGPPGroups(t *testing.T) {
	r, err := ParseGPP([]byte(groupsXML), "Machine/Preferences/Groups/Groups.xml", "machine")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.CPasswords) != 1 {
		t.Fatalf("cpasswords %+v", r.CPasswords)
	}
	cp := r.CPasswords[0]
	if cp.UserName != "Administrateur" || cp.Element != "User" || cp.Changed == "" {
		t.Fatalf("%+v", cp)
	}
	// The value must not leak anywhere in the result.
	if strings.Contains(strings.ToLower(strings.Join([]string{cp.File, cp.Element, cp.Name, cp.UserName, cp.Changed}, "|")), "j1uyj3") {
		t.Fatal("cpassword value leaked")
	}
	if len(r.GroupMembership) != 1 {
		t.Fatalf("%+v", r.GroupMembership)
	}
	g := r.GroupMembership[0]
	if g.Group != "*S-1-5-32-544" || len(g.Members) != 2 || g.Members[0] != "*S-1-5-21-1-2-3-512" || g.Action != "U!" {
		t.Fatalf("%+v", g)
	}
}

func TestParseGPPRegistry(t *testing.T) {
	x := `<?xml version="1.0" encoding="utf-8"?><RegistrySettings><Collection name="x">
<Registry name="RunAsPPL"><Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="SYSTEM\CurrentControlSet\Control\Lsa" name="RunAsPPL" type="REG_DWORD" value="00000001"/></Registry>
<Registry name="u"><Properties action="U" hive="HKEY_CURRENT_USER" key="Software\X" name="Y" type="REG_SZ" value="z"/></Registry>
</Collection></RegistrySettings>`
	r, err := ParseGPP(utf16le(x), "Machine/Preferences/Registry/Registry.xml", "machine")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Settings) != 2 || r.Settings[0].Value != "1" || r.Settings[0].Scope != "machine" || r.Settings[1].Scope != "user" {
		t.Fatalf("%+v", r.Settings)
	}
}

func TestScanCredentials(t *testing.T) {
	script := "@echo off\r\nREM password=commentaire\r\nnet use Z: \\\\srv\\data /user:LAB\\svc_backup S3cr3t!2024 /persistent:no\r\n" +
		"set PASSWORD=%1\r\n$pw = ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force\r\nnet use Y: \\\\srv\\x\r\n"
	hits := ScanCredentials(script)
	if len(hits) != 2 {
		t.Fatalf("%+v", hits)
	}
	if hits[0].Line != 3 || strings.Contains(hits[0].Excerpt, "S3cr3t") || !strings.Contains(hits[0].Excerpt, "********") {
		t.Fatalf("%+v", hits[0])
	}
	if hits[1].Line != 5 || strings.Contains(hits[1].Excerpt, "P@ssw0rd") {
		t.Fatalf("%+v", hits[1])
	}
}

func TestReadGPT(t *testing.T) {
	dir := "lab.local/Policies/{AAA}"
	fsys := fstest.MapFS{
		dir + "/GPT.INI": {Data: []byte("[General]\r\nVersion=65539\r\n")},
		dir + "/MACHINE/Microsoft/Windows NT/SecEdit/GptTmpl.inf": {Data: utf16le(gptTmpl)},
		dir + "/Machine/Registry.pol": {Data: EncodeRegistryPol([]PolEntry{
			{Key: `Software\Policies\Microsoft\Windows NT\DNSClient`, Value: "EnableMulticast", Type: RegDWORD, Data: DWORD(0)}})},
		dir + "/Machine/Preferences/Groups/Groups.xml": {Data: []byte(groupsXML)},
		dir + "/Machine/Scripts/Startup/boot.cmd":      {Data: []byte("net use Z: \\\\s\\d /user:LAB\\x Secret123\r\n")},
	}
	acl := func(name string) ([]byte, error) { return nil, ErrNoACL }
	g := ReadGPT(fsys, dir, acl)
	if !g.Readable || g.Version == nil || *g.Version != 65539 || g.Files != 5 {
		t.Fatalf("%+v", g)
	}
	if len(g.CPasswords) != 1 || len(g.Scripts) != 1 || len(g.Scripts[0].Hits) != 1 || g.Scripts[0].SDErr == "" {
		t.Fatalf("%+v", g)
	}
	var dns bool
	for _, s := range g.Settings {
		if s.Name == "EnableMulticast" && s.Value == "0" && s.Source == "registry_pol" {
			dns = true
		}
	}
	if !dns {
		t.Fatal("registry.pol not read")
	}
	if missing := ReadGPT(fsys, "lab.local/Policies/{BBB}", nil); missing.Readable || missing.Error == "" {
		t.Fatal("missing folder should be unreadable")
	}
	sh := ReadShare(fstest.MapFS{"lab.local/scripts/logon.bat": {Data: []byte("net use x: \\\\a\\b /user:a\\b pass1234\n")}}, "lab.local/scripts", nil)
	if len(sh.Files) != 1 || len(sh.Files[0].Hits) != 1 {
		t.Fatalf("%+v", sh)
	}
}

func TestDecodeText(t *testing.T) {
	if DecodeText(utf16le("Élevé")) != "Élevé" || DecodeText([]byte{0xC9, 't', 0xE9}) != "Été" || DecodeText([]byte("\xEF\xBB\xBFabc")) != "abc" {
		t.Fatal("decode")
	}
}
