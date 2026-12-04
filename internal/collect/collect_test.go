package collect

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/maxb1906/trousseau/internal/ldapx"
	"github.com/maxb1906/trousseau/internal/secdesc"
	"github.com/maxb1906/trousseau/internal/sysvol"
)

// fakeDir answers searches by base DN (and filter prefix), and enforces the
// read-only guard like the real connection.
type fakeDir struct {
	data     map[string][]*ldapx.Entry // key: lower(base) + "|" + filter
	requests []ldapx.Request
}

func (f *fakeDir) Search(_ context.Context, r ldapx.Request) ([]*ldapx.Entry, error) {
	if err := ldapx.CheckAttrs(r.Attrs); err != nil {
		return nil, err
	}
	f.requests = append(f.requests, r)
	return f.data[strings.ToLower(r.Base)+"|"+r.Filter], nil
}

func entry(dn string, kv ...any) *ldapx.Entry {
	e := &ldapx.Entry{DN: dn, Attrs: map[string][][]byte{}}
	for i := 0; i+1 < len(kv); i += 2 {
		k := strings.ToLower(kv[i].(string))
		switch v := kv[i+1].(type) {
		case string:
			e.Attrs[k] = append(e.Attrs[k], []byte(v))
		case []byte:
			e.Attrs[k] = append(e.Attrs[k], v)
		case []string:
			for _, s := range v {
				e.Attrs[k] = append(e.Attrs[k], []byte(s))
			}
		}
	}
	return e
}

func sid(s string) []byte { b, _ := secdesc.MarshalSID(secdesc.SID(s)); return b }

func TestRun(t *testing.T) {
	nc := "DC=lab,DC=local"
	cfg := "CN=Configuration," + nc
	dom := "S-1-5-21-1-2-3"
	pks := "CN=Public Key Services,CN=Services," + cfg
	sd, _ := secdesc.Marshal(&secdesc.SD{Owner: secdesc.SID(dom + "-512"), DACL: []secdesc.ACE{{Mask: secdesc.FullControl, SID: secdesc.LocalSystem}}})
	guid, _ := secdesc.MarshalGUID(secdesc.GUIDAttrMember)
	d := &fakeDir{data: map[string][]*ldapx.Entry{
		"|(objectClass=*)": {entry("", "defaultNamingContext", nc, "configurationNamingContext", cfg,
			"schemaNamingContext", "CN=Schema,"+cfg, "dnsHostName", "dc1.lab.local", "domainFunctionality", "7", "forestFunctionality", "7")},
		strings.ToLower(nc) + "|(objectClass=*)": {entry(nc, "objectSid", sid(dom), "ms-DS-MachineAccountQuota", "10",
			"minPwdLength", "7", "lockoutThreshold", "0", "nTSecurityDescriptor", sd, "gPLink", "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=lab,DC=local;0]")},
		strings.ToLower("CN=Partitions,"+cfg) + "|(&(objectClass=crossRef)(nCName=DC=lab,DC=local))": {entry("CN=LAB,CN=Partitions,"+cfg, "nETBIOSName", "LAB", "dnsRoot", "lab.local")},
		strings.ToLower(nc) + "|(&(objectCategory=person)(objectClass=user))": {
			entry("CN=svc_sql,OU=Services,"+nc, "sAMAccountName", "svc_sql", "objectSid", sid(dom+"-1105"), "userAccountControl", "66048",
				"servicePrincipalName", "MSSQLSvc/sql.lab.local:1433", "pwdLastSet", "133000000000000000", "mS-DS-ConsistencyGuid", []byte{1, 2}),
		},
		strings.ToLower(nc) + "|(objectCategory=computer)": {
			entry("CN=DC1,OU=Domain Controllers,"+nc, "sAMAccountName", "DC1$", "userAccountControl", "532480", "primaryGroupID", "516",
				"msLAPS-PasswordExpirationTime", "134000000000000000"),
			entry("CN=AZUREADSSOACC,CN=Computers,"+nc, "sAMAccountName", "AZUREADSSOACC$", "userAccountControl", "4096"),
		},
		strings.ToLower("CN=AZUREADSSOACC,CN=Computers,"+nc) + "|(objectClass=*)": {entry("CN=AZUREADSSOACC,CN=Computers,"+nc, "nTSecurityDescriptor", sd)},
		strings.ToLower(nc) + "|(objectClass=group)": {
			entry("CN=Domain Admins,CN=Users,"+nc, "sAMAccountName", "Domain Admins", "objectSid", sid(dom+"-512"),
				"member", []string{"CN=svc_sql,OU=Services," + nc}, "nTSecurityDescriptor", sd),
		},
		strings.ToLower(nc) + "|(|(objectClass=organizationalUnit)(gPLink=*))": {
			entry(nc, "gPLink", "x"),
			entry("OU=Services,"+nc, "name", "Services", "gPOptions", "1"),
		},
		strings.ToLower("CN=Policies,CN=System,"+nc) + "|(objectClass=groupPolicyContainer)": {
			entry("CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,"+nc, "cn", "{31b2f340-016d-11d2-945f-00c04fb984f9}",
				"displayName", "Default Domain Policy", "gPCFileSysPath", `\\lab.local\sysvol\lab.local\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}`,
				"versionNumber", "3"),
		},
		strings.ToLower("CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,"+cfg) + "|(objectClass=*)": {
			entry("CN=Recycle Bin Feature", "msDS-EnabledFeatureBL", "CN=NTDS Settings")},
		strings.ToLower("CN=Schema,"+cfg) + "|(schemaIDGUID=*)": {entry("CN=Member,CN=Schema", "lDAPDisplayName", "member", "schemaIDGUID", guid)},
		strings.ToLower(pks) + "|(objectClass=*)":               {entry(pks, "nTSecurityDescriptor", sd)},
		strings.ToLower("CN=Enrollment Services,"+pks) + "|(objectClass=pKIEnrollmentService)": {
			entry("CN=LAB-CA,CN=Enrollment Services,"+pks, "cn", "LAB-CA", "dNSHostName", "pki.lab.local", "certificateTemplates", []string{"User", "SAN"})},
		strings.ToLower("CN=Certificate Templates,"+pks) + "|(objectClass=pKICertificateTemplate)": {
			entry("CN=SAN,CN=Certificate Templates,"+pks, "cn", "SAN", "msPKI-Certificate-Name-Flag", "1", "msPKI-Template-Schema-Version", "2",
				"msPKI-Certificate-Application-Policy", "1.3.6.1.5.5.7.3.2", "nTSecurityDescriptor", sd)},
	}}
	shares := map[string]fs.FS{
		`\\lab.local\sysvol`: fstest.MapFS{
			"lab.local/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/GPT.INI": {Data: []byte("[General]\nVersion=3\n")},
		},
		`\\lab.local\netlogon`: fstest.MapFS{"logon.bat": {Data: []byte("net use z: \\\\a\\b /user:LAB\\x hunter22\n")}},
	}
	var steps []string
	snap, err := Run(context.Background(), d, Options{
		OpenShare: func(root string) (fs.FS, error) {
			if f, ok := shares[strings.ToLower(root)]; ok {
				return f, nil
			}
			return nil, errors.New("unreachable")
		},
		ReadACL:  func(string) ([]byte, error) { return sd, nil },
		Progress: func(s string, i, n int) { steps = append(steps, s) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != len(Steps) {
		t.Fatalf("steps %v", steps)
	}
	if snap.Domain.SID != dom || *snap.Domain.MachineAccountQuota != 10 || snap.Domain.NetBIOS != "LAB" || len(snap.Domain.SD) == 0 {
		t.Fatalf("domain %+v", snap.Domain)
	}
	if len(snap.Users) != 1 || !snap.Users[0].SyncAnchor || snap.Users[0].PwdLastSet == nil || len(snap.Users[0].SPNs) != 1 {
		t.Fatalf("users %+v", snap.Users[0])
	}
	if len(snap.Computers) != 2 || !snap.Computers[0].IsDC() || !snap.Computers[0].LAPSWindows || len(snap.Computers[1].SD) == 0 {
		t.Fatalf("computers")
	}
	if len(snap.OUs) != 1 || snap.OUs[0].GPOptions != 1 {
		t.Fatalf("ous %+v", snap.OUs)
	}
	g := snap.GPOs[0]
	if g.GUID != "{31B2F340-016D-11D2-945F-00C04FB984F9}" || g.GPT == nil || !g.GPT.Readable || *g.GPT.Version != 3 {
		t.Fatalf("gpo %+v %+v", g, g.GPT)
	}
	if snap.Netlogon == nil || len(snap.Netlogon.Files) != 1 || len(snap.Netlogon.Files[0].Hits) != 1 {
		t.Fatalf("netlogon %+v", snap.Netlogon)
	}
	if snap.RecycleBin == nil || !*snap.RecycleBin || snap.SchemaGUIDs[secdesc.GUIDAttrMember] != "member" {
		t.Fatal("config")
	}
	if p := snap.PKI; p == nil || !p.Present || p.Container == nil || len(p.CAs) != 1 || len(p.CAs[0].Templates) != 2 ||
		len(p.Certs) != 1 || p.Certs[0].NameFlag != 1 || p.Certs[0].Usages()[0] != "1.3.6.1.5.5.7.3.2" || len(p.Certs[0].SD) == 0 {
		t.Fatalf("pki %+v", snap.PKI)
	}
	if !snap.HasGap("pso") || !snap.HasGap("admin_sd_holder") {
		t.Fatalf("gaps %+v", snap.Gaps)
	}
	// No request may ask for a LAPS password.
	for _, r := range d.requests {
		for _, a := range r.Attrs {
			if strings.EqualFold(a, "ms-Mcs-AdmPwd") || strings.EqualFold(a, "msLAPS-Password") {
				t.Fatal("LAPS password requested")
			}
		}
	}
	_ = sysvol.ErrNoACL
}

func TestSplitUNC(t *testing.T) {
	r, rel, ok := SplitUNC(`\\lab.local\SysVol\lab.local\Policies\{X}`)
	if !ok || r != `\\lab.local\SysVol` || rel != "lab.local/Policies/{X}" {
		t.Fatal(r, rel)
	}
	if _, rel, ok := SplitUNC(`\\srv\share`); !ok || rel != "." {
		t.Fatal("root")
	}
	if _, _, ok := SplitUNC(`C:\x`); ok {
		t.Fatal("local path")
	}
}
