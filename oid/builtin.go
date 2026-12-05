package oid

import "encoding/asn1"

// Object identifiers of the extensions this package has a type for, in
// addition to those in oidinfo.go.
var (
	// ExtensionIssuerAltName is the issuer alternative name (RFC 5280, 4.2.1.7).
	ExtensionIssuerAltName = asn1.ObjectIdentifier{2, 5, 29, 18}
	// ExtensionPolicyMappings is the policy mappings (RFC 5280, 4.2.1.5).
	ExtensionPolicyMappings = asn1.ObjectIdentifier{2, 5, 29, 33}
	// ExtensionPolicyConstraints is the policy constraints (RFC 5280, 4.2.1.11).
	ExtensionPolicyConstraints = asn1.ObjectIdentifier{2, 5, 29, 36}
	// ExtensionFreshestCRL is the freshest CRL, or delta CRL distribution
	// point (RFC 5280, 4.2.1.15).
	ExtensionFreshestCRL = asn1.ObjectIdentifier{2, 5, 29, 46}
	// ExtensionInhibitAnyPolicy is inhibit anyPolicy (RFC 5280, 4.2.1.14).
	ExtensionInhibitAnyPolicy = asn1.ObjectIdentifier{2, 5, 29, 54}
	// ExtensionNoRevAvail marks a certificate without revocation
	// information (RFC 9608).
	ExtensionNoRevAvail = asn1.ObjectIdentifier{2, 5, 29, 56}
	// ExtensionQCStatements is the qualified certificate statements (RFC 3739).
	ExtensionQCStatements = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}
	// ExtensionSubjectInfoAccess is the subject information access
	// (RFC 5280, 4.2.2.2).
	ExtensionSubjectInfoAccess = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 11}
	// ExtensionTLSFeature is the TLS feature, known as OCSP Must-Staple
	// (RFC 7633).
	ExtensionTLSFeature = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
	// ExtensionTNAuthList is the STIR/SHAKEN TN authorization list
	// (RFC 8226, 9).
	ExtensionTNAuthList = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 26}
	// ExtensionJWTClaimConstraints is the STIR JWT claim constraints
	// (RFC 8226, 8).
	ExtensionJWTClaimConstraints = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 27}
	// ExtensionACMEIdentifier is the ACME TLS-ALPN-01 challenge identifier
	// (RFC 8737).
	ExtensionACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}
	// ExtensionEnhancedJWTClaimConstraints is the STIR enhanced JWT claim
	// constraints (RFC 9118).
	ExtensionEnhancedJWTClaimConstraints = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 33}
	// ExtensionSCTList is the Certificate Transparency signed certificate
	// timestamp list (RFC 6962, 3.3).
	ExtensionSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	// ExtensionCTPoison is the Certificate Transparency precertificate
	// poison (RFC 6962, 3.1).
	ExtensionCTPoison = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
	// ExtensionMSCertificateTemplateName is the Microsoft certificate
	// template name, version 1.
	ExtensionMSCertificateTemplateName = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2}
	// ExtensionMSCAVersion is the Microsoft CA version.
	ExtensionMSCAVersion = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 1}
	// ExtensionMSCertificateTemplate is the Microsoft certificate
	// template, version 2.
	ExtensionMSCertificateTemplate = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 7}
	// ExtensionMSApplicationPolicies is the Microsoft application policies.
	ExtensionMSApplicationPolicies = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 10}
	// ExtensionMSNTDSCASecurity is the Microsoft security identifier of
	// the subject (NTDS CA security extension).
	ExtensionMSNTDSCASecurity = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}
	// ExtensionNetscapeCertType is the Netscape certificate type.
	ExtensionNetscapeCertType = asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 1, 1}
	// ExtensionNetscapeComment is the Netscape comment.
	ExtensionNetscapeComment = asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 1, 13}
	// ExtensionSMIMECapabilities is the S/MIME capabilities (RFC 4262).
	ExtensionSMIMECapabilities = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 15}
)

// newValue returns a constructor of the extension value type T for
// ExtensionInfo.New.
func newValue[T any, P interface {
	*T
	ExtensionValue
}]() ExtensionValue {
	return P(new(T))
}

// builtinExtension is an extension registered when the package is
// initialized. create is nil for an extension that is only named.
type builtinExtension struct {
	id      asn1.ObjectIdentifier
	name    string
	create  func() ExtensionValue
	aliases []string
}

// builtinExtensions lists the extensions the package knows. The names are
// unique in their normalized form, which the tests check.
var builtinExtensions = []builtinExtension{
	// RFC 5280
	{
		id:      ExtensionSubjectKeyID,
		name:    "Subject Key Identifier",
		create:  newValue[OctetString],
		aliases: []string{"Subject KeyID"},
	},
	{id: ExtensionKeyUsage, name: "Key Usage", create: newValue[KeyUsageBits]},
	{id: ExtensionSubjectAltName, name: "Subject Alt Name", create: newValue[GeneralNames]},
	{id: ExtensionIssuerAltName, name: "Issuer Alt Name", create: newValue[GeneralNames]},
	{id: ExtensionBasicConstraints, name: "Basic Constraints", create: newValue[BasicConstraints]},
	{id: ExtensionNameConstraints, name: "Name Constraints", create: newValue[NameConstraints]},
	{
		id:      ExtensionCRLDistributionPoints,
		name:    "CRL Distribution Points",
		create:  newValue[CRLDistributionPoints],
		aliases: []string{"CRL Distribution Point"},
	},
	{
		id:     ExtensionCertificatePolicies,
		name:   "Certificate Policies",
		create: newValue[CertificatePolicies],
	},
	{id: ExtensionPolicyMappings, name: "Policy Mappings", create: newValue[PolicyMappings]},
	{
		id:      ExtensionAuthorityKeyID,
		name:    "Authority Key Identifier",
		create:  newValue[AuthorityKeyID],
		aliases: []string{"Authority KeyID"},
	},
	{
		id:     ExtensionPolicyConstraints,
		name:   "Policy Constraints",
		create: newValue[PolicyConstraints],
	},
	{id: ExtensionExtendedKeyUsage, name: "Extended Key Usage", create: newValue[ExtendedKeyUsage]},
	{id: ExtensionFreshestCRL, name: "Freshest CRL", create: newValue[CRLDistributionPoints]},
	{id: ExtensionInhibitAnyPolicy, name: "Inhibit Any Policy", create: newValue[Integer]},
	{id: ExtensionAuthorityInfoAccess, name: "Authority Info Access", create: newValue[InfoAccess]},
	{id: ExtensionSubjectInfoAccess, name: "Subject Info Access", create: newValue[InfoAccess]},
	{id: asn1.ObjectIdentifier{2, 5, 29, 9}, name: "Subject Directory Attributes"},
	{id: asn1.ObjectIdentifier{2, 5, 29, 16}, name: "Private Key Usage Period"},

	// other IETF extensions
	{id: OCSPNoCheck, name: "OCSP No Check", create: newValue[Null], aliases: []string{"noCheck"}},
	{
		id:      ExtensionNoRevAvail,
		name:    "No Revocation Available",
		create:  newValue[Null],
		aliases: []string{"noRevAvail"},
	},
	{
		id:      ExtensionTLSFeature,
		name:    "TLS Feature",
		create:  newValue[TLSFeatures],
		aliases: []string{"OCSP Must Staple"},
	},
	{id: ExtensionQCStatements, name: "QC Statements", create: newValue[QCStatements]},
	{id: ExtensionACMEIdentifier, name: "ACME Identifier", create: newValue[OctetString]},
	{
		id:     ExtensionSMIMECapabilities,
		name:   "S/MIME Capabilities",
		create: newValue[SMIMECapabilities],
	},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 2}, name: "Biometric Info"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 7}, name: "IP Address Blocks"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 8}, name: "AS Identifiers"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 12}, name: "Logotype"},

	// STIR/SHAKEN
	{
		id:      ExtensionTNAuthList,
		name:    "TN Auth List",
		create:  newValue[TNAuthList],
		aliases: []string{"TN Authorization List"},
	},
	{
		id:     ExtensionJWTClaimConstraints,
		name:   "JWT Claim Constraints",
		create: newValue[JWTClaimConstraints],
	},
	{
		id:      ExtensionEnhancedJWTClaimConstraints,
		name:    "Enhanced JWT Claim Constraints",
		create:  newValue[EnhancedJWTClaimConstraints],
		aliases: []string{"eJWTClaimConstraints"},
	},

	// Certificate Transparency
	{
		id:      ExtensionSCTList,
		name:    "SCT List",
		create:  newValue[SCTList],
		aliases: []string{"Signed Certificate Timestamps", "ct_precert_scts"},
	},
	{
		id:      ExtensionCTPoison,
		name:    "CT Poison",
		create:  newValue[Null],
		aliases: []string{"ct_precert_poison"},
	},

	// Microsoft
	{
		id:     ExtensionMSCertificateTemplateName,
		name:   "MS Certificate Template Name",
		create: newValue[BMPString],
	},
	{id: ExtensionMSCAVersion, name: "MS CA Version", create: newValue[Integer]},
	{
		id:     ExtensionMSCertificateTemplate,
		name:   "MS Certificate Template",
		create: newValue[MSCertificateTemplate],
	},
	{
		id:     ExtensionMSApplicationPolicies,
		name:   "MS Application Policies",
		create: newValue[CertificatePolicies],
	},
	{id: ExtensionMSNTDSCASecurity, name: "MS NTDS CA Security", create: newValue[GeneralNames]},

	// Netscape
	{id: ExtensionNetscapeCertType, name: "Netscape Cert Type", create: newValue[NetscapeCertType]},
	{id: ExtensionNetscapeComment, name: "Netscape Comment", create: newValue[IA5String]},

	// CA/Browser Forum
	{id: asn1.ObjectIdentifier{2, 23, 140, 3, 1}, name: "CABF Organization Identifier"},

	// CRL and CRL entry extensions
	{id: ExtensionCRLNumber, name: "CRL Number"},
	{id: asn1.ObjectIdentifier{2, 5, 29, 21}, name: "CRL Reason"},
	{id: asn1.ObjectIdentifier{2, 5, 29, 24}, name: "Invalidity Date"},
	{id: asn1.ObjectIdentifier{2, 5, 29, 27}, name: "Delta CRL Indicator"},
	{id: asn1.ObjectIdentifier{2, 5, 29, 28}, name: "Issuing Distribution Point"},
	{id: asn1.ObjectIdentifier{2, 5, 29, 29}, name: "Certificate Issuer"},
}

// builtinName is a named identifier that is not an extension.
type builtinName struct {
	id      asn1.ObjectIdentifier
	name    string
	aliases []string
}

// builtinNames lists the identifiers that appear inside extension values:
// key purposes, access methods, policies, statement and name types. The
// key purposes keep the names of the ExtKeyUsage map.
var builtinNames = []builtinName{
	// extended key usages (RFC 5280, 4.2.1.12 and later)
	{id: asn1.ObjectIdentifier{2, 5, 29, 37, 0}, name: "any"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}, name: "server auth"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}, name: "client auth"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}, name: "code signing"},
	{
		id:      asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4},
		name:    "email protection",
		aliases: []string{"s/mime"},
	},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 5}, name: "ipsec end system"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 6}, name: "ipsec tunnel"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 7}, name: "ipsec user"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}, name: "timestamping"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}, name: "ocsp signing"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 13}, name: "eap over ppp"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 14}, name: "eap over lan"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 17}, name: "ipsec ike"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 21}, name: "ssh client"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 22}, name: "ssh server"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 27}, name: "cmc ca"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 28}, name: "cmc ra"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 31}, name: "bimi"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}, name: "document signing"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 4}, name: "pkinit client auth"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}, name: "pkinit kdc"},
	{
		id:   asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 22},
		name: "microsoft commercial code signing",
	},
	{
		id:   asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 1},
		name: "microsoft trust list signing",
	},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 3}, name: "microsoft sgc"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 4}, name: "microsoft efs"},
	{
		id:   asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 12},
		name: "microsoft document signing",
	},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}, name: "microsoft smartcard logon"},
	{
		id:   asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 61, 1, 1},
		name: "microsoft kernel code signing",
	},
	{
		id:   asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 4},
		name: "ct precertificate signing",
	},
	{id: asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 4, 1}, name: "netscape sgc"},

	// access methods of the authority and subject information access
	{id: AuthorityInfoAccessOcsp, name: "ocsp"},
	{id: AuthorityInfoAccessIssuers, name: "ca issuers", aliases: []string{"issuers"}},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 3}, name: "ad timestamping"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 5}, name: "ca repository"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 14}, name: "stir tn list"},

	// certificate policies
	{id: asn1.ObjectIdentifier{2, 5, 29, 32, 0}, name: "any policy"},

	// qualified certificate statements (RFC 3739, ETSI EN 319 412-5)
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 11, 1}, name: "qc syntax v1"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 11, 2}, name: "qc syntax v2"},
	{id: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 1}, name: "qc compliance"},
	{id: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 2}, name: "qc limit value"},
	{id: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 3}, name: "qc retention period"},
	{id: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 4}, name: "qc sscd"},
	{id: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 5}, name: "qc pds"},
	{id: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6}, name: "qc type"},
	{id: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 7}, name: "qc legislation"},
	{id: asn1.ObjectIdentifier{0, 4, 0, 19495, 2}, name: "qc psd2"},

	// otherName types
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}, name: "ms upn"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2, 1}, name: "ms object sid"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2}, name: "krb5 principal name"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 3}, name: "permanent identifier"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 4}, name: "hardware module name"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 5}, name: "xmpp address"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 7}, name: "dns srv"},
	{id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 9}, name: "smtp utf8 mailbox"},

	// S/MIME capabilities
	{id: asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2}, name: "rc2-cbc"},
	{id: asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 4}, name: "rc4"},
	{id: asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}, name: "des-ede3-cbc"},
	{id: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}, name: "aes128-cbc"},
	{id: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}, name: "aes192-cbc"},
	{id: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}, name: "aes256-cbc"},
	{id: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}, name: "aes128-gcm"},
	{id: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 26}, name: "aes192-gcm"},
	{id: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}, name: "aes256-gcm"},
}
