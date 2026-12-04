package model

// PKI is what was read from CN=Public Key Services,CN=Services,CN=Configuration
// (Active Directory Certificate Services). Only directory attributes: the
// CA's own configuration (registry, CA security) is not readable over LDAP.
type PKI struct {
	// Present is false when no enrollment service exists (no AD CS).
	Present   bool                 `json:"present"`
	Container *Object              `json:"container,omitempty"` // CN=Public Key Services
	Templates *Object              `json:"templates_container,omitempty"`
	NTAuth    *Object              `json:"ntauth,omitempty"`
	CAs       []*EnrollmentService `json:"cas,omitempty"`
	Certs     []*CertTemplate      `json:"certificate_templates,omitempty"`
}

// EnrollmentService is a CA published in AD (pKIEnrollmentService).
type EnrollmentService struct {
	Object
	Name        string   `json:"name"`
	DNSHostName string   `json:"dns_host_name,omitempty"`
	Templates   []string `json:"templates,omitempty"` // certificateTemplates (names)
	// EnrollmentServers is msPKI-Enrollment-Servers (CES web enrollment URIs).
	EnrollmentServers []string `json:"enrollment_servers,omitempty"`
}

// CertTemplate is a certificate template (pKICertificateTemplate).
type CertTemplate struct {
	Object
	Name           string   `json:"name"`
	DisplayName    string   `json:"display_name,omitempty"`
	SchemaVersion  int      `json:"schema_version"`
	NameFlag       int      `json:"name_flag"`       // msPKI-Certificate-Name-Flag
	EnrollmentFlag int      `json:"enrollment_flag"` // msPKI-Enrollment-Flag
	RASignatures   int      `json:"ra_signatures"`   // msPKI-RA-Signature
	EKUs           []string `json:"ekus,omitempty"`  // pKIExtendedKeyUsage
	// AppPolicies is msPKI-Certificate-Application-Policy (schema v2+, takes
	// precedence over pKIExtendedKeyUsage when present).
	AppPolicies []string `json:"app_policies,omitempty"`
}

// Template flags.
const (
	CTFlagEnrolleeSuppliesSubject = 0x00000001 // msPKI-Certificate-Name-Flag
	CTFlagPendAllRequests         = 0x00000002 // msPKI-Enrollment-Flag (manager approval)
)

// Usages returns the effective EKUs of a template.
func (t *CertTemplate) Usages() []string {
	if len(t.AppPolicies) > 0 {
		return t.AppPolicies
	}
	return t.EKUs
}
