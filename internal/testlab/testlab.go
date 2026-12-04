// Package testlab builds synthetic, anonymised domains used by the tests and
// by testdata/: "vulnerable" mirrors the traps of the Proxmox lab (BadBlood/
// GOAD-style misconfigurations), "clean" is the same domain fixed, on which
// no check may fail. SYSVOL files are built as real bytes (UTF-16
// GptTmpl.inf, PReg Registry.pol, GPP XML) and parsed by internal/sysvol, so
// the whole chain is exercised.
package testlab

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing/fstest"
	"time"
	"unicode/utf16"

	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
	"github.com/maxb1906/trousseau/internal/sysvol"
)

// Now is the collection date of the lab snapshots.
var Now = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

const (
	NC      = "DC=lab,DC=local"
	DomSID  = "S-1-5-21-1111111111-2222222222-3333333333"
	DNSName = "lab.local"
)

// GPO GUIDs of the lab.
const (
	GUIDDefaultDomain = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
	GUIDDefaultDC     = "{6AC1786C-016F-11D2-945F-00C04FB984F9}"
	GUIDServeurs      = "{B1B1B1B1-0000-4000-8000-000000000001}"
	GUIDPostes        = "{C2C2C2C2-0000-4000-8000-000000000002}"
	GUIDAdmins        = "{D3D3D3D3-0000-4000-8000-000000000003}"
	GUIDGlobale       = "{E4E4E4E4-0000-4000-8000-000000000004}"
	GUIDOldTest       = "{F5F5F5F5-0000-4000-8000-000000000005}"
	GUIDCompta        = "{A6A6A6A6-0000-4000-8000-000000000006}"
)

func rid(n int) string { return fmt.Sprintf("%s-%d", DomSID, n) }

func ago(days int) *time.Time {
	t := Now.Add(-time.Duration(days) * 24 * time.Hour)
	return &t
}

func ace(sid string, mask uint32, objType string) secdesc.ACE {
	t := secdesc.AccessAllowed
	if objType != "" {
		t = secdesc.AccessAllowedObject
	}
	return secdesc.ACE{Type: t, Mask: mask, ObjectType: objType, SID: secdesc.SID(sid)}
}

func sd(owner string, aces ...secdesc.ACE) []byte {
	b, err := secdesc.Marshal(&secdesc.SD{Owner: secdesc.SID(owner), Group: secdesc.SID(rid(512)), DACL: aces})
	if err != nil {
		panic(err)
	}
	return b
}

const readMask = secdesc.RightReadProp | secdesc.RightListChildren | secdesc.RightListObject | secdesc.RightReadControl

// adminACEs are the expected full-control entries.
func adminACEs() []secdesc.ACE {
	return []secdesc.ACE{
		ace(string(secdesc.LocalSystem), secdesc.FullControl, ""),
		ace(rid(512), secdesc.FullControl, ""),
		ace(rid(519), secdesc.FullControl, ""),
		ace(string(secdesc.BuiltinAdmins), secdesc.FullControl&^(secdesc.RightDelete|secdesc.RightDeleteTree), ""),
		ace(string(secdesc.AuthenticatedUsers), readMask, ""),
	}
}

func objSD(extra ...secdesc.ACE) []byte {
	return sd(rid(512), append(adminACEs(), extra...)...)
}

func gpoSD(extra ...secdesc.ACE) []byte {
	aces := []secdesc.ACE{
		ace(string(secdesc.LocalSystem), secdesc.FullControl, ""),
		ace(rid(512), secdesc.FullControl&^secdesc.RightControlAccess|secdesc.RightControlAccess, ""),
		ace(rid(519), secdesc.FullControl, ""),
		ace(string(secdesc.EnterpriseDCs), readMask, ""),
	}
	return sd(rid(512), append(aces, extra...)...)
}

// applyAll: Authenticated Users read + Apply Group Policy.
func applyAll() []secdesc.ACE {
	return []secdesc.ACE{
		ace(string(secdesc.AuthenticatedUsers), readMask, ""),
		ace(string(secdesc.AuthenticatedUsers), secdesc.RightControlAccess, secdesc.GUIDApplyGroupPolicy),
	}
}

func utf16le(s string) []byte {
	b := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(strings.ReplaceAll(s, "\n", "\r\n"))) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// Lab is a generated domain: its snapshot and its SYSVOL/NETLOGON trees.
type Lab struct {
	Snapshot *model.Snapshot
	Sysvol   fstest.MapFS // paths relative to \\lab.local\SYSVOL
	Netlogon fstest.MapFS // paths relative to \\lab.local\NETLOGON
	// ACLs of SYSVOL/NETLOGON files, keyed by "sysvol:<path>" / "netlogon:<path>".
	ACLs map[string][]byte
}

// Vulnerable returns the trapped lab.
func Vulnerable() *Lab { return build(true) }

// Clean returns the same lab with every trap fixed.
func Clean() *Lab { return build(false) }

type builder struct {
	vuln bool
	s    *model.Snapshot
	lab  *Lab
}

func user(dn, sam string, r int, uac int, opts ...func(*model.User)) *model.User {
	u := &model.User{Account: model.Account{Object: model.Object{DN: dn, SID: rid(r), WhenCreated: ago(1500)},
		SAM: sam, UAC: uac, PrimaryGroupID: 513, PwdLastSet: ago(60), LastLogon: ago(2)}}
	u.UPN = sam + "@" + DNSName
	for _, o := range opts {
		o(u)
	}
	return u
}

func computer(dn, sam string, r int, os string, opts ...func(*model.Computer)) *model.Computer {
	c := &model.Computer{Account: model.Account{Object: model.Object{DN: dn, SID: rid(r), WhenCreated: ago(1000)},
		SAM: sam, UAC: model.UACWorkstationTrust, PrimaryGroupID: 515, PwdLastSet: ago(10), LastLogon: ago(3)},
		DNSHostName: strings.ToLower(strings.TrimSuffix(sam, "$")) + "." + DNSName, OS: os, LAPSWindows: true, LAPSExpiry: ago(-20)}
	for _, o := range opts {
		o(c)
	}
	return c
}

func group(dn, sam, sid string, members ...string) *model.Group {
	return &model.Group{Object: model.Object{DN: dn, SID: sid, SD: objSD()}, SAM: sam, GroupType: -2147483646, Members: members}
}

func build(vuln bool) *Lab {
	b := &builder{vuln: vuln, lab: &Lab{Sysvol: fstest.MapFS{}, Netlogon: fstest.MapFS{}, ACLs: map[string][]byte{}}}
	s := &model.Snapshot{
		Schema: model.SnapshotSchema, Tool: "trousseau", Version: "testlab", CollectedAt: Now, DurationMS: 4200,
		Source: model.Source{Account: `LAB\auditeur`, Machine: "PC-001", DC: "dc1.lab.local", Domain: DNSName, Forest: DNSName, BindMode: "ldaps"},
		RootDSE: model.RootDSE{DefaultNamingContext: NC, ConfigurationNamingContext: "CN=Configuration," + NC,
			SchemaNamingContext: "CN=Schema,CN=Configuration," + NC, RootDomainNamingContext: NC, DNSHostName: "dc1.lab.local",
			DomainFunctionality: 7, ForestFunctionality: 7, DCFunctionality: 7},
		ExtendedRights: map[string]string{
			secdesc.GUIDReplGetChanges: "Replicating Directory Changes", secdesc.GUIDReplGetChangesAll: "Replicating Directory Changes All",
			secdesc.GUIDForceChangePassword: "Reset Password", secdesc.GUIDApplyGroupPolicy: "Apply Group Policy",
		},
		SchemaGUIDs: map[string]string{secdesc.GUIDAttrMember: "member", secdesc.GUIDAttrGPLink: "gPLink"},
	}
	b.s = s
	b.lab.Snapshot = s
	pick := func(bad, good int) int {
		if vuln {
			return bad
		}
		return good
	}

	// Domain root.
	maq, minLen, hist, lockout, props := pick(10, 0), pick(7, 14), 24, pick(0, 10), 1
	maxAge, lockDur := int64(-0x7FFFFFFFFFFFFFFF), int64(-18000000000)
	if !vuln {
		maxAge = -31104000000000 // 360 days
	}
	rootACEs := []secdesc.ACE{
		ace(rid(516), secdesc.RightControlAccess, secdesc.GUIDReplGetChanges),
		ace(rid(516), secdesc.RightControlAccess, secdesc.GUIDReplGetChangesAll),
		ace(string(secdesc.EnterpriseDCs), secdesc.RightControlAccess, secdesc.GUIDReplGetChanges),
		ace(string(secdesc.BuiltinAdmins), secdesc.RightControlAccess, secdesc.GUIDReplGetChanges),
		ace(string(secdesc.BuiltinAdmins), secdesc.RightControlAccess, secdesc.GUIDReplGetChangesAll),
		ace(rid(498), secdesc.RightControlAccess, secdesc.GUIDReplGetChanges),
		ace(rid(1120), secdesc.RightControlAccess, secdesc.GUIDReplGetChanges), // MSOL connector (expected)
		ace(rid(1120), secdesc.RightControlAccess, secdesc.GUIDReplGetChangesAll),
	}
	if vuln {
		rootACEs = append(rootACEs,
			ace(rid(1130), secdesc.RightControlAccess, secdesc.GUIDReplGetChanges), // backup_sync: DCSync
			ace(rid(1130), secdesc.RightControlAccess, secdesc.GUIDReplGetChangesAll))
	}
	enforcedOpt := 2
	s.Domain = model.Domain{
		Object:  model.Object{DN: NC, SID: DomSID, WhenCreated: ago(2500), SD: objSD(rootACEs...)},
		DNSName: DNSName, NetBIOS: "LAB", MachineAccountQuota: &maq, MinPwdLength: &minLen, PwdHistoryLength: &hist,
		LockoutThreshold: &lockout, PwdProperties: &props, MaxPwdAge: &maxAge, LockoutDuration: &lockDur, FunctionalLevel: 7,
		GPLink: link(GUIDDefaultDomain, 0) + link(GUIDGlobale, enforcedOpt),
	}
	rb := !vuln
	s.RecycleBin = &rb

	// OUs.
	ouDC := "OU=Domain Controllers," + NC
	ouAdm := "OU=Admins," + NC
	ouSrv := "OU=Serveurs," + NC
	ouPostes := "OU=Postes," + NC
	ouSvc := "OU=Services," + NC
	ouUsers := "OU=Utilisateurs," + NC
	var srvExtra []secdesc.ACE
	if vuln {
		srvExtra = append(srvExtra, ace(rid(513), secdesc.RightWriteProp, "")) // Domain Users: GenericWrite on OU Serveurs
	}
	s.OUs = []*model.OU{
		{Object: model.Object{DN: ouDC, SD: objSD()}, Name: "Domain Controllers", GPLink: link(GUIDDefaultDC, 0)},
		{Object: model.Object{DN: ouAdm, SD: objSD()}, Name: "Admins", GPLink: link(GUIDAdmins, 0)},
		{Object: model.Object{DN: ouSrv, SD: objSD(srvExtra...)}, Name: "Serveurs", GPLink: link(GUIDServeurs, 0)},
		{Object: model.Object{DN: ouPostes, SD: objSD()}, Name: "Postes", GPOptions: 1, GPLink: link(GUIDCompta, 0) + link(GUIDPostes, 0)},
		{Object: model.Object{DN: ouSvc, SD: objSD()}, Name: "Services"},
		{Object: model.Object{DN: ouUsers, SD: objSD()}, Name: "Utilisateurs"},
	}

	// Users.
	priv := func(u *model.User) { u.AdminCount = 1 }
	noExpire := func(u *model.User) { u.UAC |= model.UACDontExpirePassword }
	pwdAge := func(d int) func(*model.User) { return func(u *model.User) { u.PwdLastSet = ago(d) } }
	logon := func(d int) func(*model.User) { return func(u *model.User) { u.LastLogon = ago(d) } }
	normal := model.UACNormalAccount
	adminOpts := []func(*model.User){priv, pwdAge(pick(400, 30))}
	if vuln {
		adminOpts = append(adminOpts, noExpire)
	}
	s.Users = []*model.User{
		user("CN=Administrator,CN=Users,"+NC, "Administrator", 500, normal, adminOpts...),
		user("CN=krbtgt,CN=Users,"+NC, "krbtgt", 502, normal|model.UACDisabled, pwdAge(pick(900, 120)), logon(0)),
		user("CN=adm.dupont,"+ouAdm, "adm.dupont", 1101, normal, priv, func(u *model.User) { u.SyncAnchor = vuln }),
		user("CN=old.admin,"+ouAdm, "old.admin", 1102, normal, priv, logon(pick(300, 5))),
		user("CN=svc_sql,"+ouSvc, "svc_sql", 1103, normal|pick(model.UACDontExpirePassword, 0), pwdAge(pick(1200, 200)),
			func(u *model.User) {
				if vuln {
					u.AdminCount = 1
				}
				u.SPNs = []string{"MSSQLSvc/srv-erp.lab.local:1433"}
				if !vuln {
					u.SPNs = nil // moved to a gMSA in the clean lab
				}
			}),
		user("CN=svc_web,"+ouSvc, "svc_web", 1104, normal, func(u *model.User) {
			if vuln {
				u.SPNs = []string{"HTTP/srv-web.lab.local"}
			}
		}),
		user("CN=Jean Martin,"+ouUsers, "j.martin", 1105, normal|pick(model.UACDontReqPreauth, 0)),
		user("CN=test.user,"+ouUsers, "test.user", 1106, normal|pick(model.UACPasswdNotReqd, 0)),
		user("CN=migr.user,"+ouUsers, "migr.user", 1107, normal, func(u *model.User) {
			if vuln {
				u.SIDHistory = []string{"S-1-5-21-9999999999-8888888888-7777777777-1500"}
			}
		}),
		user("CN=disabled.admin,"+ouUsers, "disabled.admin", 1108, normal|model.UACDisabled, logon(400)),
		user("CN=Helene Durand,"+ouUsers, "h.durand", 1109, normal),
		user("CN=MSOL_1a2b3c4d5e6f,CN=Users,"+NC, "MSOL_1a2b3c4d5e6f", 1120, normal|model.UACDontExpirePassword, pwdAge(30), func(u *model.User) {
			u.Description = "Account created by Microsoft Azure Active Directory Connect with installation identifier 1a2b3c4d5e6f running on computer AADC01 configured to synchronize to tenant labtenant.onmicrosoft.com."
		}),
		user("CN=backup_sync,"+ouSvc, "backup_sync", 1130, normal),
		user("CN=Guest,CN=Users,"+NC, "Guest", 501, normal|model.UACDisabled|model.UACPasswdNotReqd|model.UACDontExpirePassword, logon(0)),
	}
	// Guest has PASSWD_NOTREQD by default but is disabled: not a finding.
	for _, u := range s.Users {
		if u.LastLogon != nil && u.LastLogon.Equal(Now) {
			u.LastLogon = nil
		}
	}

	// Computers.
	dcUAC := model.UACServerTrust | model.UACTrustedForDeleg
	comps := []*model.Computer{
		computer("CN=DC1,"+ouDC, "DC1$", 1000, "Windows Server 2019 Standard", func(c *model.Computer) {
			c.UAC, c.PrimaryGroupID, c.LAPSWindows, c.LAPSExpiry = dcUAC, 516, false, nil
			c.SPNs = []string{"ldap/dc1.lab.local", "HOST/dc1.lab.local"}
			if vuln {
				c.RBCD = sd(string(secdesc.BuiltinAdmins), ace(rid(1201), secdesc.FullControl, "")) // SRV-WEB$ may act on DC1
			}
		}),
		computer("CN=SRV-ERP,"+ouSrv, "SRV-ERP$", 1200, pickS(vuln, "Windows Server 2012 R2 Standard", "Windows Server 2022 Standard"), func(c *model.Computer) {
			if vuln {
				c.UAC |= model.UACTrustedForDeleg
				c.LAPSWindows, c.LAPSExpiry = false, nil
			}
		}),
		computer("CN=SRV-WEB,"+ouSrv, "SRV-WEB$", 1201, "Windows Server 2022 Standard", func(c *model.Computer) {
			if vuln {
				c.UAC |= model.UACTrustedToAuthForDel
				c.AllowedToDelegateTo = []string{"ldap/dc1.lab.local", "ldap/DC1"}
			} else {
				c.AllowedToDelegateTo = []string{"MSSQLSvc/srv-erp.lab.local:1433"}
			}
		}),
		computer("CN=AADC01,"+ouSrv, "AADC01$", 1202, "Windows Server 2022 Standard"),
		computer("CN=PC-001,"+ouPostes, "PC-001$", 1300, "Windows 11 Entreprise", func(c *model.Computer) {
			c.LAPSWindows, c.LAPSLegacy = false, true
		}),
		computer("CN=PC-OLD,"+ouPostes, "PC-OLD$", 1301, pickS(vuln, "Windows 7 Professionnel", "Windows 11 Entreprise"), func(c *model.Computer) {
			if vuln {
				c.LastLogon = ago(200)
			}
		}),
		computer("CN=AZUREADSSOACC,CN=Computers,"+NC, "AZUREADSSOACC$", 1400, "", func(c *model.Computer) {
			c.PwdLastSet = ago(pick(400, 12))
			c.LAPSWindows, c.LAPSExpiry, c.LastLogon = false, nil, nil
			var extra []secdesc.ACE
			if vuln {
				extra = append(extra, ace(rid(513), secdesc.RightWriteProp, ""))
			}
			c.SD = objSD(extra...)
			c.Description = "Seamless SSO"
		}),
	}
	s.Computers = comps

	// Groups.
	cnU := func(n string) string { return "CN=" + n + ",CN=Users," + NC }
	cnB := func(n string) string { return "CN=" + n + ",CN=Builtin," + NC }
	userDN := func(sam string) string {
		for _, u := range s.Users {
			if u.SAM == sam {
				return u.DN
			}
		}
		panic(sam)
	}
	sqlAdmins := "CN=SQL Admins," + ouAdm
	daMembers := []string{userDN("Administrator"), userDN("adm.dupont"), userDN("old.admin")}
	if vuln {
		daMembers = append(daMembers, sqlAdmins)
	}
	protected := []string{userDN("j.martin")}
	if !vuln {
		protected = append(protected, userDN("adm.dupont"), userDN("old.admin"))
	}
	pre2k := []string{"CN=S-1-5-11,CN=ForeignSecurityPrincipals," + NC}
	if vuln {
		pre2k = append(pre2k, "CN=S-1-1-0,CN=ForeignSecurityPrincipals,"+NC)
	}
	var sqlExtra []secdesc.ACE
	if vuln {
		sqlExtra = append(sqlExtra, ace(string(secdesc.AuthenticatedUsers), secdesc.RightWriteProp, secdesc.GUIDAttrMember))
	}
	acctOps := []string{}
	if vuln {
		acctOps = append(acctOps, userDN("disabled.admin"))
	}
	s.Groups = []*model.Group{
		group(cnU("Domain Admins"), "Domain Admins", rid(512), daMembers...),
		group(cnU("Enterprise Admins"), "Enterprise Admins", rid(519), userDN("Administrator")),
		group(cnU("Schema Admins"), "Schema Admins", rid(518)),
		group(cnU("Domain Users"), "Domain Users", rid(513)),
		group(cnU("Domain Computers"), "Domain Computers", rid(515)),
		group(cnU("Domain Controllers"), "Domain Controllers", rid(516)),
		group(cnU("Group Policy Creator Owners"), "Group Policy Creator Owners", rid(520), userDN("Administrator")),
		group(cnU("Protected Users"), "Protected Users", rid(525), protected...),
		group(cnU("DnsAdmins"), "DnsAdmins", rid(1110), pickL(vuln, []string{userDN("h.durand")}, nil)...),
		group(cnB("Administrators"), "Administrators", string(secdesc.BuiltinAdmins), cnU("Domain Admins"), cnU("Enterprise Admins"), userDN("Administrator")),
		group(cnB("Account Operators"), "Account Operators", string(secdesc.AccountOperators), acctOps...),
		group(cnB("Backup Operators"), "Backup Operators", string(secdesc.BackupOperators)),
		group(cnB("Server Operators"), "Server Operators", string(secdesc.ServerOperators)),
		group(cnB("Print Operators"), "Print Operators", string(secdesc.PrintOperators)),
		group(cnB("Pre-Windows 2000 Compatible Access"), "Pre-Windows 2000 Compatible Access", string(secdesc.PreWin2000), pre2k...),
		group("CN=Helpdesk,"+ouUsers, "Helpdesk", rid(1111), userDN("h.durand")),
		group("CN=Compta,"+ouUsers, "Compta", rid(1112)),
	}
	sq := group(sqlAdmins, "SQL Admins", rid(1113), userDN("svc_sql"))
	sq.SD = objSD(sqlExtra...)
	if vuln {
		sq.AdminCount = 1
	}
	s.Groups = append(s.Groups, sq)
	for _, g := range s.Groups {
		if g.SID == rid(512) || g.SID == rid(519) || g.SID == rid(518) || g.SID == string(secdesc.BuiltinAdmins) {
			g.AdminCount = 1
		}
	}
	// Account Operators protected by AdminSDHolder too.
	asd := model.Object{DN: "CN=AdminSDHolder,CN=System," + NC, SD: objSD()}
	if vuln {
		asd.SD = objSD(ace(string(secdesc.AuthenticatedUsers), secdesc.RightWriteDACL, ""))
	}
	s.AdminSDHolder = &asd

	// Trusts.
	s.Trusts = []*model.Trust{
		{DN: "CN=partner.local,CN=System," + NC, Partner: "partner.local", FlatName: "PARTNER", Direction: 3, Type: 2, Attributes: 0x8, SID: "S-1-5-21-5-6-7"},
	}
	if vuln {
		s.Trusts = append(s.Trusts, &model.Trust{DN: "CN=legacy.local,CN=System," + NC, Partner: "legacy.local", FlatName: "LEGACY",
			Direction: 3, Type: 2, Attributes: 0, SID: "S-1-5-21-9999999999-8888888888-7777777777"})
	}
	s.AddGap(model.GapPSO, "Password Settings Container empty or not readable with this account")
	s.WMIFilters = []model.WMIFilter{{DN: "CN={W1},CN=SOM,CN=WMIPolicy,CN=System," + NC, ID: "{W1}", Name: "Portables", Query: "1;3;10;48;WQL;root\\CIMv2;SELECT * FROM Win32_Battery;"}}

	b.gpos()
	b.netlogon()
	b.pki()
	if vuln {
		// adm.dupont (Domain Admins) also used for daily work: member of Compta.
		for _, g := range s.Groups {
			if g.SAM == "Compta" {
				g.Members = append(g.Members, userDN("adm.dupont"))
			}
		}
	}
	return b.lab
}

// pki publishes an enterprise CA and its templates. Vulnerable lab: ESC1
// (UtilisateurSAN), ESC3 (Agent), ESC4 (Ouvert), ESC5 (NTAuth), CES in HTTP.
func (b *builder) pki() {
	v := b.vuln
	cfg := "CN=Public Key Services,CN=Services,CN=Configuration," + NC
	tdn := func(n string) string { return "CN=" + n + ",CN=Certificate Templates," + cfg }
	enroll := func(sid string) secdesc.ACE {
		return ace(sid, secdesc.RightControlAccess, "0e10c968-78fb-11d2-90d4-00c04f79dc55")
	}
	ntauth := objSD()
	if v {
		ntauth = objSD(ace(string(secdesc.AuthenticatedUsers), secdesc.RightGenericWrite, ""))
	}
	p := &model.PKI{Present: true,
		Container: &model.Object{DN: cfg, SD: objSD()},
		Templates: &model.Object{DN: "CN=Certificate Templates," + cfg, SD: objSD()},
		NTAuth:    &model.Object{DN: "CN=NTAuthCertificates," + cfg, SD: ntauth},
	}
	ca := &model.EnrollmentService{Object: model.Object{DN: "CN=LAB-CA,CN=Enrollment Services," + cfg, SD: objSD()},
		Name: "LAB-CA", DNSHostName: "pki.lab.local", Templates: []string{"User", "UtilisateurSAN", "Agent", "WebServer", "Ouvert"}}
	if v {
		ca.EnrollmentServers = []string{"140\nhttp://pki.lab.local/LAB-CA_CES_Kerberos/service.svc/CES\n0\n1"}
	}
	p.CAs = []*model.EnrollmentService{ca}
	approval := 0
	if !v {
		approval = model.CTFlagPendAllRequests
	}
	agentEnroll := rid(512)
	if v {
		agentEnroll = rid(513)
	}
	var openExtra []secdesc.ACE
	if v {
		openExtra = append(openExtra, ace(string(secdesc.AuthenticatedUsers), secdesc.RightWriteProp|secdesc.RightWriteDACL, ""))
	}
	p.Certs = []*model.CertTemplate{
		{Object: model.Object{DN: tdn("User"), SD: objSD(enroll(rid(513)))}, Name: "User", SchemaVersion: 1,
			NameFlag: -1509949440, EKUs: []string{"1.3.6.1.4.1.311.10.3.4", "1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.2"}},
		{Object: model.Object{DN: tdn("UtilisateurSAN"), SD: objSD(enroll(rid(513)))}, Name: "UtilisateurSAN", DisplayName: "Utilisateur (SAN)",
			SchemaVersion: 2, NameFlag: 1, EnrollmentFlag: approval, AppPolicies: []string{"1.3.6.1.5.5.7.3.2"}},
		{Object: model.Object{DN: tdn("Agent"), SD: objSD(enroll(agentEnroll))}, Name: "Agent", SchemaVersion: 2,
			AppPolicies: []string{"1.3.6.1.4.1.311.20.2.1"}},
		{Object: model.Object{DN: tdn("WebServer"), SD: objSD(enroll(rid(512)))}, Name: "WebServer", SchemaVersion: 1,
			NameFlag: 1, EKUs: []string{"1.3.6.1.5.5.7.3.1"}},
		{Object: model.Object{DN: tdn("Ouvert"), SD: objSD(append([]secdesc.ACE{enroll(rid(512))}, openExtra...)...)}, Name: "Ouvert", SchemaVersion: 2,
			AppPolicies: []string{"1.3.6.1.5.5.7.3.1"}},
	}
	b.s.PKI = p
}

func pickS(v bool, a, c string) string {
	if v {
		return a
	}
	return c
}

func pickL(v bool, a, c []string) []string {
	if v {
		return a
	}
	return c
}

func link(guid string, opt int) string {
	return fmt.Sprintf("[LDAP://cn=%s,cn=policies,cn=system,%s;%d]", guid, NC, opt)
}

func (b *builder) addGPO(guid, name string, version, gptVersion, flags int, sdb []byte, files map[string][]byte) *model.GPO {
	dir := DNSName + "/Policies/" + guid
	g := &model.GPO{
		Object: model.Object{DN: "CN=" + guid + ",CN=Policies,CN=System," + NC, WhenCreated: ago(800), WhenChanged: ago(40), SD: sdb},
		GUID:   guid, DisplayName: name, VersionNumber: version, Flags: flags,
		FileSysPath: `\\` + DNSName + `\SysVol\` + DNSName + `\Policies\` + guid,
	}
	b.lab.Sysvol[dir+"/GPT.INI"] = &fstest.MapFile{Data: []byte(fmt.Sprintf("[General]\r\nVersion=%d\r\ndisplayName=New Group Policy Object\r\n", gptVersion))}
	for p, data := range files {
		b.lab.Sysvol[dir+"/"+p] = &fstest.MapFile{Data: data}
	}
	acl := func(name string) ([]byte, error) {
		if a, ok := b.lab.ACLs["sysvol:"+name]; ok {
			return a, nil
		}
		return ntfsSD(), nil
	}
	g.GPT = sysvol.ReadGPT(b.lab.Sysvol, dir, acl)
	b.s.GPOs = append(b.s.GPOs, g)
	return g
}

// ntfsSD is a normal SYSVOL file descriptor: admins full, users read & execute.
func ntfsSD(extra ...secdesc.ACE) []byte {
	aces := []secdesc.ACE{
		ace(string(secdesc.LocalSystem), 0x1F01FF, ""),
		ace(string(secdesc.BuiltinAdmins), 0x1F01FF, ""),
		ace(string(secdesc.AuthenticatedUsers), 0x1200A9, ""),
	}
	return sd(string(secdesc.BuiltinAdmins), append(aces, extra...)...)
}

func pol(entries ...sysvol.PolEntry) []byte { return sysvol.EncodeRegistryPol(entries) }

func dw(key, name string, v uint32) sysvol.PolEntry {
	return sysvol.PolEntry{Key: key, Value: name, Type: sysvol.RegDWORD, Data: sysvol.DWORD(v)}
}

func (b *builder) gpos() {
	v := b.vuln
	pick := func(bad, good string) string {
		if v {
			return bad
		}
		return good
	}
	tmpl := "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf"
	b.addGPO(GUIDDefaultDomain, "Default Domain Policy", 3, 3, 0, gpoSD(applyAll()...), map[string][]byte{
		tmpl: utf16le("[Unicode]\nUnicode=yes\n[System Access]\nMinimumPasswordAge = 1\nMaximumPasswordAge = " + pick("-1", "360") +
			"\nMinimumPasswordLength = " + pick("7", "14") + "\nPasswordComplexity = 1\nPasswordHistorySize = 24\nLockoutBadCount = " + pick("0", "10") +
			"\nResetLockoutCount = 30\nLockoutDuration = 30\nClearTextPassword = 0\n[Kerberos Policy]\nMaxTicketAge = 10\n[Version]\nsignature=\"$CHICAGO$\"\nRevision=1\n"),
	})
	gpcDC, gptDC := 5, 4
	if !v {
		gptDC = 5
	}
	b.addGPO(GUIDDefaultDC, "Default Domain Controllers Policy", gpcDC, gptDC, 0, gpoSD(applyAll()...), map[string][]byte{
		tmpl: utf16le("[Unicode]\nUnicode=yes\n[Registry Values]\n" +
			"MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4," + pick("1", "2") + "\n" +
			"MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RequireSecuritySignature=4,1\n" +
			"MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4," + pick("2", "5") + "\n" +
			"[Privilege Rights]\nSeDebugPrivilege = *S-1-5-32-544\nSeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551\n" +
			"SeMachineAccountPrivilege = *S-1-5-11\n[Version]\nsignature=\"$CHICAGO$\"\nRevision=1\n"),
	})
	// Serveurs-Base: Domain Users may edit it (vulnerable), startup script.
	var srvExtra []secdesc.ACE
	if v {
		srvExtra = append(srvExtra, ace(rid(513), secdesc.FullControl, ""))
	}
	script := "Machine/Scripts/Startup/deploy.cmd"
	scriptBody := "@echo off\r\nREM deploiement agent\r\nxcopy \\\\lab.local\\NETLOGON\\agent C:\\agent /e /y\r\n"
	if v {
		scriptBody += "net use Z: \\\\srv-erp\\deploy /user:LAB\\svc_deploy Deploy2019! /persistent:no\r\n"
		b.lab.ACLs["sysvol:"+DNSName+"/Policies/"+GUIDServeurs+"/"+script] = ntfsSD(ace(string(secdesc.Everyone), 0x1301BF, "")) // Modify
	}
	b.addGPO(GUIDServeurs, "Serveurs-Base", 65537, 65537, 0, gpoSD(append(applyAll(), srvExtra...)...), map[string][]byte{
		"Machine/Registry.pol": pol(
			dw(`Software\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", 0),
			dw(`Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging", 1),
			dw(`SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile`, "EnableFirewall", 1),
		),
		script:                        []byte(scriptBody),
		"Machine/Scripts/scripts.ini": utf16le("[Startup]\n0CmdLine=deploy.cmd\n0Parameters=\n"),
	})
	// Postes-Securite: GPP local admin with cpassword (vulnerable), LAPS, AlwaysInstallElevated.
	postes := map[string][]byte{
		"Machine/Registry.pol": pol(
			dw(`Software\Microsoft\Windows\CurrentVersion\Policies\LAPS`, "BackupDirectory", 2),
			dw(`Software\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated", map[bool]uint32{true: 1, false: 0}[v]),
			dw(`Software\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", 0),
		),
		"Machine/Preferences/Registry/Registry.xml": []byte(`<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}"><Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="RunAsPPL" status="RunAsPPL" changed="2025-01-10 08:00:00" uid="{1}"><Properties action="U" displayDecimal="0" default="0" hive="HKEY_LOCAL_MACHINE" key="SYSTEM\CurrentControlSet\Control\Lsa" name="RunAsPPL" type="REG_DWORD" value="00000001"/></Registry></RegistrySettings>`),
	}
	if v {
		// Fixture value: the published Microsoft sample key, not a real secret.
		postes["Machine/Preferences/Groups/Groups.xml"] = []byte(`<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="admlocal" image="2" changed="2019-06-12 14:26:11" uid="{2}"><Properties action="U" newName="" fullName="" description="" cpassword="RklYVFVSRS1OT1QtQS1SRUFMLVNFQ1JFVA" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" userName="admlocal"/></User></Groups>`)
	}
	if !v {
		// Tier 0: Domain Admins and Enterprise Admins may not log on to workstations.
		postes["Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf"] = utf16le("[Unicode]\nUnicode=yes\n[Privilege Rights]\n" +
			"SeDenyInteractiveLogonRight = *" + rid(512) + ",*" + rid(519) + "\nSeDenyRemoteInteractiveLogonRight = *" + rid(512) + ",*" + rid(519) +
			"\n[Version]\nsignature=\"$CHICAGO$\"\nRevision=1\n")
	}
	b.addGPO(GUIDPostes, "Postes-Securite", 131074, 131074, 0, gpoSD(applyAll()...), postes)
	// Admins-Workstations: linked to the OU holding admin accounts; Helpdesk may edit it.
	var admExtra []secdesc.ACE
	if v {
		admExtra = append(admExtra, ace(rid(1111), secdesc.RightWriteProp|secdesc.RightWriteDACL, ""))
	}
	b.addGPO(GUIDAdmins, "Admins-Workstations", 2, 2, 0, gpoSD(append(applyAll(), admExtra...)...), map[string][]byte{
		"Machine/Registry.pol": pol(dw(`Software\Policies\Microsoft\Windows\System`, "DisableLockScreenAppNotifications", 1)),
	})
	// Securite-Globale: enforced at the domain root.
	b.addGPO(GUIDGlobale, "Securite-Globale", 7, 7, 1, gpoSD(applyAll()...), map[string][]byte{
		tmpl: utf16le("[Unicode]\nUnicode=yes\n[System Access]\nEnableGuestAccount = 0\n[Registry Values]\n" +
			"MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1\n" +
			"MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RequireSecuritySignature=4," + pick("0", "1") + "\n" +
			"MACHINE\\System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\RequireSecuritySignature=4,1\n" +
			"MACHINE\\System\\CurrentControlSet\\Services\\LDAP\\LDAPClientIntegrity=4,1\n" +
			"MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA=4,1\n" +
			"[Service General Setting]\n\"Spooler\",4,\"D:AR\"\n[Version]\nsignature=\"$CHICAGO$\"\nRevision=1\n"),
	})
	// Old-Test: not linked, disabled, empty (vulnerable lab only).
	if v {
		b.addGPO(GUIDOldTest, "Old-Test", 0, 0, 3, gpoSD(applyAll()...), nil)
	}
	// Postes-Compta: security filtering on the Compta group, WMI filter.
	g := b.addGPO(GUIDCompta, "Postes-Compta", 1, 1, 0, gpoSD(
		ace(string(secdesc.AuthenticatedUsers), readMask, ""),
		ace(rid(1112), readMask, ""),
		ace(rid(1112), secdesc.RightControlAccess, secdesc.GUIDApplyGroupPolicy),
	), map[string][]byte{"Machine/Registry.pol": pol(dw(`Software\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated", 0))})
	g.WMIFilter = "[lab.local;{W1};0]"
}

func (b *builder) netlogon() {
	files := map[string]string{
		"logon.bat":       "@echo off\r\nnet use H: \\\\srv-erp\\home\\%USERNAME%\r\nnet time \\\\dc1 /set /y\r\n",
		"map-drives.vbs":  "Set n = CreateObject(\"WScript.Network\")\r\nn.MapNetworkDrive \"S:\", \"\\\\srv-erp\\commun\"\r\n",
		"agent/setup.ps1": "Write-Host 'install'\r\n",
	}
	if b.vuln {
		files["logon.bat"] += "net use P: \\\\srv-erp\\paie /user:LAB\\svc_paie Paie2021! /persistent:no\r\n"
		b.lab.ACLs["netlogon:map-drives.vbs"] = ntfsSD(ace(string(secdesc.AuthenticatedUsers), 0x1301BF, ""))
	}
	for p, c := range files {
		b.lab.Netlogon[p] = &fstest.MapFile{Data: []byte(c)}
	}
	acl := func(name string) ([]byte, error) {
		if a, ok := b.lab.ACLs["netlogon:"+name]; ok {
			return a, nil
		}
		return ntfsSD(), nil
	}
	sh := sysvol.ReadShare(b.lab.Netlogon, ".", acl)
	sh.Path = `\\` + DNSName + `\NETLOGON`
	b.s.Netlogon = sh
}
