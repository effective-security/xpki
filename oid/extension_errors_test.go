package oid_test

import (
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// A value an extension does not allow is rejected when it is encoded.
func TestMarshalDERRejects(t *testing.T) {
	t.Parallel()

	logID := make(oid.Base64Bytes, 32)
	validTime := time.UnixMilli(1)

	tcases := []struct {
		name  string
		value oid.ExtensionValue
		err   string
	}{
		{"key usage: none", new(oid.KeyUsageBits), "key usage: no usages"},
		{"key usage: unknown bit", new(oid.KeyUsageBits(1 << 9)), "key usage: unknown bits 0x200"},
		{"extended key usage: none", &oid.ExtendedKeyUsage{}, "extended key usage: no usages"},
		{"extended key usage: empty id", &oid.ExtendedKeyUsage{nil}, "extended key usage is not set"},
		{
			"basic constraints: negative path",
			&oid.BasicConstraints{MaxPathLen: new(-1)},
			"basic constraints: invalid max_path_len -1",
		},
		{"general names: none", &oid.GeneralNames{}, "general names: no names"},
		{
			"general name: empty",
			&oid.GeneralNames{{}},
			"general name: exactly one of other, email, dns, dirname, uri, ip, rid or raw is required",
		},
		{
			"general name: two forms",
			&oid.GeneralNames{{DNS: "a.test", Email: "a@a.test"}},
			"general name: exactly one of other, email, dns, dirname, uri, ip, rid or raw is required",
		},
		{"general name: dns not IA5", &oid.GeneralNames{{DNS: "bücher.test"}}, `dns is not an IA5 string: "bücher.test"`},
		{"general name: email not IA5", &oid.GeneralNames{{Email: "ü@a.test"}}, `email is not an IA5 string: "ü@a.test"`},
		{"general name: uri not IA5", &oid.GeneralNames{{URI: "http://ü.test"}}, `uri is not an IA5 string: "http://ü.test"`},
		{"general name: ip", &oid.GeneralNames{{IP: "10.0.0"}}, `invalid ip "10.0.0"`},
		{
			"general name: ip range",
			&oid.GeneralNames{{IP: "10.0.0.0/8"}},
			`general name: ip "10.0.0.0/8": a range is for name constraints, and only a range`,
		},
		{"general name: ip with a zone", &oid.GeneralNames{{IP: "fe80::1%eth0"}}, `invalid ip "fe80::1%eth0": a zone is not encoded`},
		{
			"name constraints: invalid range",
			&oid.NameConstraints{Permitted: []oid.GeneralName{{IP: "10.0.0.0/33"}}},
			`invalid ip range "10.0.0.0/33"`,
		},
		{
			"general name: dirname value that is not DER",
			&oid.GeneralNames{{DirName: "CN=#ff"}},
			`invalid distinguished name: invalid hex value in "CN=#ff"`,
		},
		{
			"general name: dirname value that is truncated",
			&oid.GeneralNames{{DirName: "CN=#0c0361"}},
			`invalid distinguished name: invalid hex value in "CN=#0c0361"`,
		},
		{
			"other name: value that is not DER",
			&oid.GeneralNames{{Other: &oid.OtherName{Type: oid.ID{1, 2, 3}, Value: oid.HexBytes{0xff}}}},
			"other name: value is not one DER element",
		},
		{
			"certificate policies: qualifier value that is not DER",
			&oid.CertificatePolicies{{
				ID:         oid.ID{1, 2, 3},
				Qualifiers: []oid.PolicyQualifier{{Type: "1.2.3.4", Value: "ff"}},
			}},
			`certificate policies: invalid qualifier "1.2.3.4"`,
		},
		{
			"sct list: timestamp after the year 9999",
			&oid.SCTList{{Version: 1, LogID: logID, Timestamp: time.UnixMilli(253402300800000)}},
			"sct list: invalid version, log_id or timestamp",
		},
		{"general name: rid", &oid.GeneralNames{{RegisteredID: oid.ID{5, 1}}}, "general name: invalid rid"},
		{"general name: raw", &oid.GeneralNames{{Raw: oid.HexBytes{0x30, 0x05}}}, "general name: raw is not one DER element"},
		{
			"general name: raw with trailing data",
			&oid.GeneralNames{{Raw: oid.HexBytes{0x05, 0x00, 0x00}}},
			"general name: raw is not one DER element",
		},
		{"general name: dirname without =", &oid.GeneralNames{{DirName: "CN"}}, `invalid distinguished name: no '=' in "CN"`},
		{
			"general name: dirname attribute",
			&oid.GeneralNames{{DirName: "XX=a"}},
			`invalid distinguished name: unknown attribute "XX"`,
		},
		{
			"general name: dirname hex",
			&oid.GeneralNames{{DirName: "CN=#zz"}},
			`invalid distinguished name: invalid hex value in "CN=#zz"`,
		},
		{
			"general name: dirname empty hex",
			&oid.GeneralNames{{DirName: "CN=#"}},
			`invalid distinguished name: invalid hex value in "CN=#"`,
		},
		{
			"general name: dirname trailing backslash",
			&oid.GeneralNames{{DirName: `CN=a\`}},
			`invalid distinguished name: trailing backslash in "a\\"`,
		},
		{
			"general name: dirname not UTF-8",
			&oid.GeneralNames{{DirName: `CN=\ff`}},
			`invalid distinguished name: "\\ff" is not UTF-8`,
		},
		{
			"general name: dirname country not printable",
			&oid.GeneralNames{{DirName: "C=U$"}},
			`distinguished name: "U$" is not a printable string`,
		},
		{
			"general name: dirname dc not IA5",
			&oid.GeneralNames{{DirName: "DC=ü"}},
			`distinguished name: "ü" is not an IA5 string`,
		},
		{
			"other name: no value",
			&oid.GeneralNames{{Other: &oid.OtherName{Type: oid.ID{1, 2, 3}}}},
			"other name: exactly one of utf8 or value is required",
		},
		{
			"other name: both values",
			&oid.GeneralNames{{Other: &oid.OtherName{Type: oid.ID{1, 2, 3}, UTF8: "a", Value: oid.HexBytes{5, 0}}}},
			"other name: exactly one of utf8 or value is required",
		},
		{
			"other name: no type",
			&oid.GeneralNames{{Other: &oid.OtherName{UTF8: "a"}}},
			"other name type is not set",
		},
		{
			"other name: not UTF-8",
			&oid.GeneralNames{{Other: &oid.OtherName{Type: oid.ID{1, 2, 3}, UTF8: "\xff"}}},
			"other name is not a UTF-8 string",
		},
		{"name constraints: none", &oid.NameConstraints{}, "name constraints: no subtrees"},
		{
			"name constraints: address",
			&oid.NameConstraints{Permitted: []oid.GeneralName{{IP: "10.0.0.1"}}},
			`name constraints: ip "10.0.0.1" is not a range`,
		},
		{"crl distribution points: none", &oid.CRLDistributionPoints{}, "crl distribution points: no points"},
		{
			"crl distribution point: empty",
			&oid.CRLDistributionPoints{{}},
			"crl distribution point: full_name, relative_name or crl_issuer is required",
		},
		{
			"crl distribution point: both names",
			&oid.CRLDistributionPoints{{
				FullName:     []oid.GeneralName{{URI: "http://crl.test"}},
				RelativeName: "CN=crl",
			}},
			"crl distribution point: full_name and relative_name are exclusive",
		},
		{
			"crl distribution point: relative name",
			&oid.CRLDistributionPoints{{RelativeName: "crl"}},
			`invalid distinguished name: no '=' in "crl"`,
		},
		{
			"crl distribution point: reason",
			&oid.CRLDistributionPoints{{
				FullName: []oid.GeneralName{{URI: "http://crl.test"}},
				Reasons:  []string{"lost"},
			}},
			`unknown revocation reason: "lost"`,
		},
		{"certificate policies: none", &oid.CertificatePolicies{}, "certificate policies: no policies"},
		{"certificate policies: no id", &oid.CertificatePolicies{{}}, "policy identifier is not set"},
		{
			"certificate policies: qualifier type",
			&oid.CertificatePolicies{{
				ID:         oid.ID{1, 2, 3},
				Qualifiers: []oid.PolicyQualifier{{Type: "id-qt-other", Value: "x"}},
			}},
			`certificate policies: invalid qualifier "id-qt-other"`,
		},
		{
			"certificate policies: qualifier value",
			&oid.CertificatePolicies{{
				ID:         oid.ID{1, 2, 3},
				Qualifiers: []oid.PolicyQualifier{{Type: "1.2.3.4", Value: "not hex"}},
			}},
			`certificate policies: invalid qualifier "1.2.3.4"`,
		},
		{
			"certificate policies: cps not IA5",
			&oid.CertificatePolicies{{
				ID:         oid.ID{1, 2, 3},
				Qualifiers: []oid.PolicyQualifier{{Type: oid.QualifierCPS, Value: "https://ü.test"}},
			}},
			`cps is not an IA5 string: "https://ü.test"`,
		},
		{
			"certificate policies: notice not UTF-8",
			&oid.CertificatePolicies{{
				ID:         oid.ID{1, 2, 3},
				Qualifiers: []oid.PolicyQualifier{{Type: oid.QualifierUserNotice, Value: "\xff"}},
			}},
			"user notice is not a UTF-8 string",
		},
		{"policy mappings: none", &oid.PolicyMappings{}, "policy mappings: no mappings"},
		{
			"policy mappings: no subject policy",
			&oid.PolicyMappings{{IssuerDomainPolicy: oid.ID{1, 2, 3}}},
			"subject_domain_policy is not set",
		},
		{
			"authority key identifier: issuer without serial",
			&oid.AuthorityKeyID{Issuer: []oid.GeneralName{{DirName: "CN=ca"}}},
			"authority key identifier: issuer and serial_number come together",
		},
		{
			"authority key identifier: serial",
			&oid.AuthorityKeyID{Issuer: []oid.GeneralName{{DirName: "CN=ca"}}, SerialNumber: "0x10"},
			`authority key identifier: invalid serial_number "0x10"`,
		},
		{"policy constraints: none", &oid.PolicyConstraints{}, "policy constraints: no constraints"},
		{
			"policy constraints: negative",
			&oid.PolicyConstraints{InhibitPolicyMapping: new(-2)},
			"policy constraints: invalid value -2",
		},
		{"info access: none", &oid.InfoAccess{}, "info access: no access descriptions"},
		{
			"info access: no method",
			&oid.InfoAccess{{Location: oid.GeneralName{URI: "http://ocsp.test"}}},
			"access method is not set",
		},
		{"tls feature: none", &oid.TLSFeatures{}, "tls feature: no features"},
		{"tls feature: out of range", &oid.TLSFeatures{0x10000}, "tls feature: invalid feature 65536"},
		{"qc statements: none", &oid.QCStatements{}, "qc statements: no items"},
		{
			"qc statements: info",
			&oid.QCStatements{{ID: oid.ID{1, 2, 3}, Info: oid.HexBytes{0x30}}},
			"qc statements: the value of 1.2.3 is not one DER element",
		},
		{"qc statements: no id", &oid.QCStatements{{}}, "qc statements is not set"},
		{"s/mime capabilities: none", &oid.SMIMECapabilities{}, "s/mime capabilities: no items"},
		{"sct list: none", &oid.SCTList{}, "sct list: no timestamps"},
		{
			"sct list: version",
			&oid.SCTList{{Version: 2, LogID: logID, Timestamp: validTime}},
			"sct list: invalid version, log_id or timestamp",
		},
		{
			"sct list: log id",
			&oid.SCTList{{Version: 1, LogID: logID[:31], Timestamp: validTime}},
			"sct list: invalid version, log_id or timestamp",
		},
		{
			"sct list: timestamp",
			&oid.SCTList{{Version: 1, LogID: logID, Timestamp: time.UnixMilli(-1)}},
			"sct list: invalid version, log_id or timestamp",
		},
		{"tn auth list: none", &oid.TNAuthList{}, "tn auth list: no entries"},
		{"tn auth list: empty entry", &oid.TNAuthList{{}}, "tn auth list: exactly one of spc, range or one is required"},
		{
			"tn auth list: two forms",
			&oid.TNAuthList{{SPC: "1234", One: "12025550100"}},
			"tn auth list: exactly one of spc, range or one is required",
		},
		{"tn auth list: spc not IA5", &oid.TNAuthList{{SPC: "ü"}}, `spc is not an IA5 string: "ü"`},
		{"tn auth list: number", &oid.TNAuthList{{One: "+12025550100"}}, `tn auth list: invalid telephone number "+12025550100"`},
		{
			"tn auth list: long number",
			&oid.TNAuthList{{One: "1234567890123456"}},
			`tn auth list: invalid telephone number "1234567890123456"`,
		},
		{
			"tn auth list: range count",
			&oid.TNAuthList{{Range: &oid.TNRange{Start: "12025550100", Count: 1}}},
			"tn auth list: invalid range count 1",
		},
		{
			"tn auth list: range start",
			&oid.TNAuthList{{Range: &oid.TNRange{Start: "", Count: 2}}},
			`tn auth list: invalid telephone number ""`,
		},
		{"jwt claim constraints: none", &oid.JWTClaimConstraints{}, "jwt claim constraints: no constraints"},
		{
			"jwt claim constraints: empty name",
			&oid.JWTClaimConstraints{MustInclude: []string{""}},
			"jwt claim constraints: empty claim name",
		},
		{
			"jwt claim constraints: no values",
			&oid.JWTClaimConstraints{PermittedValues: []oid.JWTClaimValues{{Claim: "attest"}}},
			"jwt claim constraints: a permitted claim needs a name and values",
		},
		{
			"enhanced jwt claim constraints: none",
			&oid.EnhancedJWTClaimConstraints{},
			"enhanced jwt claim constraints: no constraints",
		},
		{
			"enhanced jwt claim constraints: value not UTF-8",
			&oid.EnhancedJWTClaimConstraints{PermittedValues: []oid.JWTClaimValues{{Claim: "attest", Values: []string{"\xff"}}}},
			"claim value is not a UTF-8 string",
		},
		{"netscape cert type: none", &oid.NetscapeCertType{}, "netscape cert type: no types"},
		{"netscape cert type: unknown", &oid.NetscapeCertType{"ssl proxy"}, `unknown netscape cert type: "ssl proxy"`},
		{"netscape cert type: empty", &oid.NetscapeCertType{""}, `unknown netscape cert type: ""`},
		{"netscape comment: not IA5", new(oid.IA5String("ü")), `value is not an IA5 string: "ü"`},
		{"ms certificate template: no id", &oid.MSCertificateTemplate{}, "template_id is not set"},
		{
			"ms certificate template: minor without major",
			&oid.MSCertificateTemplate{ID: oid.ID{1, 2, 3}, MinorVersion: new(1)},
			"ms certificate template: minor_version needs major_version",
		},
		{
			"ms certificate template: version above 32 bits",
			&oid.MSCertificateTemplate{ID: oid.ID{1, 2, 3}, MajorVersion: new(1 << 32)},
			"ms certificate template: invalid version 4294967296",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			der, err := tc.value.MarshalDER()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
			assert.Nil(t, der)
		})
	}
}

// Malformed and unsupported DER is an error, never a panic or a partly
// decoded value.
func TestUnmarshalDERRejects(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name string
		id   asn1.ObjectIdentifier
		der  string
		err  string
	}{
		{"key usage: not a bit string", oid.ExtensionKeyUsage, "0500", "invalid key usage"},
		{"key usage: trailing data", oid.ExtensionKeyUsage, "0302078000", "invalid key usage: trailing data"},
		{"key usage: unknown bit", oid.ExtensionKeyUsage, "0303060040", "invalid key usage: unknown bit 9"},
		{"extended key usage: not a sequence", oid.ExtensionExtendedKeyUsage, "0500", "invalid extended key usage"},
		{"extended key usage: truncated", oid.ExtensionExtendedKeyUsage, "300a", "invalid extended key usage"},
		{"extended key usage: not an identifier", oid.ExtensionExtendedKeyUsage, "30020500", "invalid extended key usage"},
		{"extended key usage: trailing data", oid.ExtensionExtendedKeyUsage, "300000", "invalid extended key usage: trailing data"},
		{"basic constraints: not a sequence", oid.ExtensionBasicConstraints, "0101ff", "invalid basic constraints"},
		{"basic constraints: boolean", oid.ExtensionBasicConstraints, "30030101aa", "invalid basic constraints"},
		{"basic constraints: path length", oid.ExtensionBasicConstraints, "3003020100" + "00", "invalid basic constraints"},
		{"basic constraints: big path length", oid.ExtensionBasicConstraints, "300b0209" + "7fffffffffffffffff", "invalid basic constraints"},
		{"basic constraints: trailing element", oid.ExtensionBasicConstraints, "30050101ff0500", "invalid basic constraints: trailing data"},
		// what the encoder rejects is rejected when it is read
		{
			"basic constraints: negative path length",
			oid.ExtensionBasicConstraints,
			"30060101ff0201ff",
			"basic constraints: invalid max_path_len -1",
		},
		{"key usage: no usages", oid.ExtensionKeyUsage, "030100", "key usage: no usages"},
		{"extended key usage: none", oid.ExtensionExtendedKeyUsage, "3000", "extended key usage: no usages"},
		{"subject alt name: none", oid.ExtensionSubjectAltName, "3000", "general names: no names"},
		{"name constraints: none", oid.ExtensionNameConstraints, "3000", "name constraints: no subtrees"},
		{"name constraints: no permitted subtree", oid.ExtensionNameConstraints, "3002a000", "name constraints: no subtrees"},
		{"crl distribution points: none", oid.ExtensionCRLDistributionPoints, "3000", "crl distribution points: no points"},
		{
			"crl distribution points: an empty point",
			oid.ExtensionCRLDistributionPoints,
			"30023000",
			"crl distribution point: full_name, relative_name or crl_issuer is required",
		},
		{"policy mappings: none", oid.ExtensionPolicyMappings, "3000", "policy mappings: no mappings"},
		{
			"authority key identifier: issuer without a serial number",
			oid.ExtensionAuthorityKeyID,
			"3006a10482026162",
			"authority key identifier: issuer and serial_number come together",
		},
		{"policy constraints: none", oid.ExtensionPolicyConstraints, "3000", "policy constraints: no constraints"},
		{"authority info access: none", oid.ExtensionAuthorityInfoAccess, "3000", "info access: no access descriptions"},
		{"qc statements: none", oid.ExtensionQCStatements, "3000", "qc statements: no items"},
		{"s/mime capabilities: none", oid.ExtensionSMIMECapabilities, "3000", "s/mime capabilities: no items"},
		{"tls feature: none", oid.ExtensionTLSFeature, "3000", "tls feature: no features"},
		{"tn auth list: none", oid.ExtensionTNAuthList, "3000", "tn auth list: no entries"},
		{
			"jwt claim constraints: none",
			oid.ExtensionJWTClaimConstraints,
			"3000",
			"jwt claim constraints: no constraints",
		},
		{
			"enhanced jwt claim constraints: none",
			oid.ExtensionEnhancedJWTClaimConstraints,
			"3004a0023000",
			"enhanced jwt claim constraints: no constraints",
		},
		{"sct list: none", oid.ExtensionSCTList, "04020000", "sct list"},
		{
			"ms certificate template: negative version",
			oid.ExtensionMSCertificateTemplate,
			"300706022a030201ff",
			"ms certificate template: invalid version -1",
		},
		{"netscape cert type: no types", oid.ExtensionNetscapeCertType, "030100", "netscape cert type: no types"},
		{"certificate policies: none", oid.ExtensionCertificatePolicies, "3000", "certificate policies: no policies"},
		{
			"policy constraints: negative",
			oid.ExtensionPolicyConstraints,
			"30038001ff",
			"policy constraints: invalid value -1",
		},
		{"tls feature: negative", oid.ExtensionTLSFeature, "30030201ff", "tls feature: invalid feature -1"},
		{"tls feature: above 65535", oid.ExtensionTLSFeature, "30050203010000", "tls feature: invalid feature 65536"},
		{
			"tn auth list: range of one number",
			oid.ExtensionTNAuthList,
			"300a" + "a108" + "3006" + "160131" + "020101",
			"tn auth list: invalid range count 1",
		},
		{
			"tn auth list: negative range",
			oid.ExtensionTNAuthList,
			"300a" + "a108" + "3006" + "160131" + "0201ff",
			"tn auth list: invalid range count -1",
		},
		{
			"tn auth list: range start that is not a number",
			oid.ExtensionTNAuthList,
			"300b" + "a109" + "3007" + "16022b31" + "020102",
			`tn auth list: invalid telephone number "+1"`,
		},
		{
			"tn auth list: one that is not a number",
			oid.ExtensionTNAuthList,
			"3006" + "a204" + "16022b31",
			`tn auth list: invalid telephone number "+1"`,
		},
		{
			"tn auth list: one that is empty",
			oid.ExtensionTNAuthList,
			"3004" + "a202" + "1600",
			"tn auth list: exactly one of spc, range or one is required",
		},
		{"subject key id: not an octet string", oid.ExtensionSubjectKeyID, "0500", "invalid octet string"},
		{"subject key id: trailing data", oid.ExtensionSubjectKeyID, "04010100", "invalid octet string: trailing data"},
		{"inhibit any policy: not an integer", oid.ExtensionInhibitAnyPolicy, "0500", "invalid integer"},
		{"inhibit any policy: trailing data", oid.ExtensionInhibitAnyPolicy, "02010100", "invalid integer: trailing data"},
		{"ocsp no check: not null", oid.OCSPNoCheck, "0101ff", "invalid null"},
		{"ocsp no check: not empty", oid.OCSPNoCheck, "050100", "invalid null"},
		{"netscape comment: not IA5", oid.ExtensionNetscapeComment, "0c0161", "invalid IA5 string"},
		{"netscape comment: 8-bit", oid.ExtensionNetscapeComment, "1601ff", "invalid IA5 string"},
		{"ms template name: not BMP", oid.ExtensionMSCertificateTemplateName, "0c0161", "invalid BMP string"},
		{"ms template name: odd length", oid.ExtensionMSCertificateTemplateName, "1e03006100", "invalid BMP string"},
		{"subject alt name: not a sequence", oid.ExtensionSubjectAltName, "0500", "invalid general names"},
		{"subject alt name: truncated name", oid.ExtensionSubjectAltName, "30028205", "invalid general name"},
		{"name constraints: not a sequence", oid.ExtensionNameConstraints, "0500", "invalid name constraints"},
		{"name constraints: subtree", oid.ExtensionNameConstraints, "3004a0020500", "invalid name constraints"},
		{"name constraints: truncated subtrees", oid.ExtensionNameConstraints, "3003a00530", "invalid name constraints"},
		{"name constraints: truncated base", oid.ExtensionNameConstraints, "3006a00430028205", "invalid general name"},
		{
			"name constraints: minimum",
			oid.ExtensionNameConstraints,
			"300ca00a3008820161800100" + "",
			"invalid name constraints",
		},
		{
			"name constraints: with a minimum",
			oid.ExtensionNameConstraints,
			"300aa0083006820161800101",
			"name constraints: minimum and maximum are not supported",
		},
		{"name constraints: trailing element", oid.ExtensionNameConstraints, "30020500", "invalid name constraints: trailing data"},
		{"crl distribution points: not a sequence", oid.ExtensionCRLDistributionPoints, "0500", "invalid crl distribution points"},
		{"crl distribution points: point", oid.ExtensionCRLDistributionPoints, "30020500", "invalid crl distribution point"},
		{"crl distribution points: name choice", oid.ExtensionCRLDistributionPoints, "30063004a002a200", "invalid crl distribution point"},
		{"crl distribution points: empty name", oid.ExtensionCRLDistributionPoints, "30043002a000", "invalid crl distribution point"},
		{"crl distribution points: full name", oid.ExtensionCRLDistributionPoints, "30083006a004a0028205", "invalid general name"},
		{"crl distribution points: relative name", oid.ExtensionCRLDistributionPoints, "30083006a004a1020500", "invalid distinguished name"},
		{"crl distribution points: empty relative name", oid.ExtensionCRLDistributionPoints, "30063004a002a100", "invalid distinguished name: empty RDN"},
		{"crl distribution points: reasons", oid.ExtensionCRLDistributionPoints, "30043002" + "8100", "invalid revocation reasons"},
		{
			"crl distribution points: reason bit",
			oid.ExtensionCRLDistributionPoints,
			"30073005" + "8103" + "060040",
			"invalid revocation reasons: unknown bit 9",
		},
		{"crl distribution points: issuer", oid.ExtensionCRLDistributionPoints, "30063004a2028205", "invalid general name"},
		{"crl distribution points: trailing element", oid.ExtensionCRLDistributionPoints, "300430020500", "invalid crl distribution point"},
		{"certificate policies: not a sequence", oid.ExtensionCertificatePolicies, "0500", "invalid certificate policies"},
		{"certificate policies: policy", oid.ExtensionCertificatePolicies, "30020500", "invalid certificate policies"},
		{"certificate policies: identifier", oid.ExtensionCertificatePolicies, "300430020500", "invalid certificate policies"},
		{"certificate policies: qualifiers", oid.ExtensionCertificatePolicies, "3008300606022a030500", "invalid certificate policies"},
		{"certificate policies: qualifier", oid.ExtensionCertificatePolicies, "300a300806022a0330020500", "invalid policy qualifier"},
		{
			"certificate policies: cps",
			oid.ExtensionCertificatePolicies,
			"30163014" + "06022a03" + "300e300c" + "06082b06010505070201" + "0500",
			"invalid policy qualifier: cps",
		},
		{
			"certificate policies: qualifier without a value",
			oid.ExtensionCertificatePolicies,
			"30143012" + "06022a03" + "300c300a" + "06082b06010505070202",
			"invalid policy qualifier",
		},
		{"policy mappings: not a sequence", oid.ExtensionPolicyMappings, "0500", "invalid policy mappings"},
		{"policy mappings: mapping", oid.ExtensionPolicyMappings, "30020500", "invalid policy mappings"},
		{"policy mappings: issuer policy", oid.ExtensionPolicyMappings, "300430020500", "invalid policy mappings"},
		{"policy mappings: subject policy", oid.ExtensionPolicyMappings, "3008300606022a030500", "invalid policy mappings"},
		{
			"policy mappings: trailing element",
			oid.ExtensionPolicyMappings,
			"300c300a06022a0306022a040500",
			"invalid policy mappings: trailing data",
		},
		{"authority key id: not a sequence", oid.ExtensionAuthorityKeyID, "0500", "invalid authority key identifier"},
		{"authority key id: unknown element", oid.ExtensionAuthorityKeyID, "30020500", "invalid authority key identifier"},
		{"authority key id: issuer", oid.ExtensionAuthorityKeyID, "3004a1028205", "invalid general name"},
		{"authority key id: empty serial", oid.ExtensionAuthorityKeyID, "30028200", "invalid authority key identifier"},
		{"policy constraints: not a sequence", oid.ExtensionPolicyConstraints, "0500", "invalid policy constraints"},
		{"policy constraints: require", oid.ExtensionPolicyConstraints, "30028000", "invalid policy constraints"},
		{"policy constraints: inhibit", oid.ExtensionPolicyConstraints, "30028100", "invalid policy constraints"},
		{"policy constraints: trailing element", oid.ExtensionPolicyConstraints, "30020500", "invalid policy constraints: trailing data"},
		{"info access: not a sequence", oid.ExtensionAuthorityInfoAccess, "0500", "invalid info access"},
		{"info access: description", oid.ExtensionAuthorityInfoAccess, "30020500", "invalid info access"},
		{"info access: method", oid.ExtensionAuthorityInfoAccess, "300430020500", "invalid info access"},
		{"info access: location", oid.ExtensionAuthorityInfoAccess, "3006300406022a03", "invalid general name"},
		{
			"info access: trailing element",
			oid.ExtensionAuthorityInfoAccess,
			"300b300906022a03820161" + "0500",
			"invalid info access: trailing data",
		},
		{"tls feature: not a sequence", oid.ExtensionTLSFeature, "0500", "invalid tls feature"},
		{"tls feature: not an integer", oid.ExtensionTLSFeature, "30020500", "invalid tls feature"},
		{"qc statements: not a sequence", oid.ExtensionQCStatements, "0500", "invalid qc statements"},
		{"qc statements: statement", oid.ExtensionQCStatements, "30020500", "invalid qc statements"},
		{"qc statements: identifier", oid.ExtensionQCStatements, "300430020500", "invalid qc statements"},
		{"qc statements: two values", oid.ExtensionQCStatements, "300a300806022a0305000500", "invalid qc statements"},
		{"s/mime capabilities: not a sequence", oid.ExtensionSMIMECapabilities, "0500", "invalid s/mime capabilities"},
		{"sct list: not an octet string", oid.ExtensionSCTList, "0500", "invalid sct list"},
		{"sct list: no list", oid.ExtensionSCTList, "0400", "invalid sct list"},
		{"sct list: trailing data", oid.ExtensionSCTList, "0403000000", "invalid sct list"},
		{"sct list: empty entry", oid.ExtensionSCTList, "040400020000", "invalid sct list"},
		{"sct list: version", oid.ExtensionSCTList, "04050003000101", "sct list: unsupported version 2"},
		{"sct list: truncated entry", oid.ExtensionSCTList, "0406000400020000", "invalid sct list"},
		{"tn auth list: not a sequence", oid.ExtensionTNAuthList, "0500", "invalid tn auth list"},
		{"tn auth list: truncated", oid.ExtensionTNAuthList, "3002a005", "invalid tn auth list"},
		{"tn auth list: unknown entry", oid.ExtensionTNAuthList, "3002a300", "invalid tn auth list"},
		{"tn auth list: spc", oid.ExtensionTNAuthList, "3004a0020500", "invalid tn auth list"},
		{"tn auth list: 8-bit spc", oid.ExtensionTNAuthList, "3005a0031601ff", "invalid tn auth list"},
		{"tn auth list: spc with trailing data", oid.ExtensionTNAuthList, "3007a00516013130" + "00", "invalid tn auth list"},
		{"tn auth list: range", oid.ExtensionTNAuthList, "3004a1020500", "invalid tn auth list"},
		{"tn auth list: range start", oid.ExtensionTNAuthList, "3006a10430020500", "invalid tn auth list"},
		{"tn auth list: range count", oid.ExtensionTNAuthList, "3009a107300516013105" + "00", "invalid tn auth list"},
		{
			"tn auth list: range with trailing data",
			oid.ExtensionTNAuthList,
			"300ca10a3008160131020102" + "0500",
			"invalid tn auth list",
		},
		{"tn auth list: one", oid.ExtensionTNAuthList, "3004a2020500", "invalid tn auth list"},
		{"jwt claim constraints: not a sequence", oid.ExtensionJWTClaimConstraints, "0500", "invalid jwt claim constraints"},
		{"jwt claim constraints: must include", oid.ExtensionJWTClaimConstraints, "3004a0020500", "invalid jwt claim constraints"},
		{"jwt claim constraints: claim name", oid.ExtensionJWTClaimConstraints, "3006a00430020500", "invalid jwt claim constraints"},
		{"jwt claim constraints: permitted", oid.ExtensionJWTClaimConstraints, "3004a1020500", "invalid jwt claim constraints"},
		{"jwt claim constraints: permitted claim", oid.ExtensionJWTClaimConstraints, "3006a10430020500", "invalid jwt claim constraints"},
		{"jwt claim constraints: claim", oid.ExtensionJWTClaimConstraints, "3008a106300430020500", "invalid jwt claim constraints"},
		{"jwt claim constraints: values", oid.ExtensionJWTClaimConstraints, "300ba10930073005160161" + "0500", "invalid jwt claim constraints"},
		{
			"jwt claim constraints: value",
			oid.ExtensionJWTClaimConstraints,
			"300da10b30093007160161" + "30020500",
			"invalid jwt claim constraints: not a string",
		},
		{
			"jwt claim constraints: must exclude",
			oid.ExtensionJWTClaimConstraints,
			"3009a20730051603646976",
			"invalid jwt claim constraints: trailing data",
		},
		{
			"enhanced jwt claim constraints: must exclude",
			oid.ExtensionEnhancedJWTClaimConstraints,
			"3004a2020500",
			"invalid enhanced jwt claim constraints",
		},
		{
			"enhanced jwt claim constraints: excluded name",
			oid.ExtensionEnhancedJWTClaimConstraints,
			"3006a20430020500",
			"invalid enhanced jwt claim constraints",
		},
		{
			"enhanced jwt claim constraints: trailing element",
			oid.ExtensionEnhancedJWTClaimConstraints,
			"30020500",
			"invalid enhanced jwt claim constraints",
		},
		{"netscape cert type: not a bit string", oid.ExtensionNetscapeCertType, "0500", "invalid netscape cert type"},
		{"netscape cert type: unused bits", oid.ExtensionNetscapeCertType, "03020880", "invalid netscape cert type"},
		{
			"netscape cert type: padding bits",
			oid.ExtensionNetscapeCertType,
			"030207ff",
			"invalid netscape cert type: padding bits are set",
		},
		{
			"crl distribution points: reasons with padding bits",
			oid.ExtensionCRLDistributionPoints,
			"30063004" + "8102" + "07ff",
			"invalid revocation reasons: padding bits are set",
		},
		{
			"crl distribution points: no reasons",
			oid.ExtensionCRLDistributionPoints,
			"300e300c" + "a007a0058203612e62" + "810100",
			"invalid revocation reasons: no reasons",
		},
		{
			"sct list: timestamp after the year 9999",
			oid.ExtensionSCTList,
			"0435" + "0033" + "0031" + "00" +
				"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
				"7fffffffffffffff" + "0000" + "0403" + "0002abcd",
			"sct list: timestamp 9223372036854775807 is out of range",
		},
		{"netscape cert type: no bytes", oid.ExtensionNetscapeCertType, "030101", "invalid netscape cert type"},
		{"netscape cert type: reserved bit", oid.ExtensionNetscapeCertType, "03020308", "invalid netscape cert type: unknown bit 4"},
		{"netscape cert type: trailing data", oid.ExtensionNetscapeCertType, "0302078000", "invalid netscape cert type: trailing data"},
		{"ms certificate template: not a sequence", oid.ExtensionMSCertificateTemplate, "0500", "invalid ms certificate template"},
		{"ms certificate template: identifier", oid.ExtensionMSCertificateTemplate, "30020500", "invalid ms certificate template"},
		{"ms certificate template: major", oid.ExtensionMSCertificateTemplate, "300606022a030200", "invalid ms certificate template"},
		{"ms certificate template: minor", oid.ExtensionMSCertificateTemplate, "300906022a030201010200", "invalid ms certificate template"},
		{
			"ms certificate template: trailing element",
			oid.ExtensionMSCertificateTemplate,
			"300606022a030500",
			"invalid ms certificate template: trailing data",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			der, err := hex.DecodeString(tc.der)
			require.NoError(t, err)
			value, err := oid.DecodeExtension(tc.id, der)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
			assert.Nil(t, value)

			// a failed decode leaves the value as it was
			target, err := oid.NewExtensionValue(tc.id)
			require.NoError(t, err)
			empty, err := oid.NewExtensionValue(tc.id)
			require.NoError(t, err)
			require.Error(t, target.UnmarshalDER(der))
			assert.Equal(t, empty, target)
		})
	}
}

// Text in YAML and JSON that names no value is an error.
// The explicit text of a user notice is text when it is in the alphabet of
// its string type, and the DER of the notice when it is not.
func TestUserNoticeText(t *testing.T) {
	t.Parallel()

	const (
		policy    = "06022a03"
		qualifier = "06082b06010505070202"
	)
	tcases := []struct {
		name     string
		notice   string
		expected oid.PolicyQualifier
	}{
		{
			name:   "UTF8String",
			notice: "3003" + "0c0161",
			expected: oid.PolicyQualifier{
				Type:  oid.QualifierUserNotice,
				Value: "a",
			},
		},
		{
			name:   "VisibleString",
			notice: "3004" + "1a02617e",
			expected: oid.PolicyQualifier{
				Type:  oid.QualifierUserNotice,
				Value: "a~",
			},
		},
		{
			name:   "VisibleString with a control character",
			notice: "3003" + "1a0107",
			expected: oid.PolicyQualifier{
				Type:  "1.3.6.1.5.5.7.2.2",
				Value: "30031a0107",
			},
		},
		{
			name:   "IA5String of 8 bits",
			notice: "3003" + "1601ff",
			expected: oid.PolicyQualifier{
				Type:  "1.3.6.1.5.5.7.2.2",
				Value: "30031601ff",
			},
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			info := wrap("30", qualifier+tc.notice)
			der, err := hex.DecodeString(wrap("30", wrap("30", policy+wrap("30", info))))
			require.NoError(t, err)

			var policies oid.CertificatePolicies
			require.NoError(t, policies.UnmarshalDER(der))
			require.Len(t, policies, 1)
			assert.Equal(t, []oid.PolicyQualifier{tc.expected}, policies[0].Qualifiers)

			// a notice kept as DER is written as it came
			if tc.expected.Type != oid.QualifierUserNotice {
				encoded, err := policies.MarshalDER()
				require.NoError(t, err)
				assert.Equal(t, der, encoded)
			}
		})
	}
}

func TestUnmarshalTextRejects(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name  string
		value any
		yaml  string
		err   string
	}{
		{"key usage: unknown name", new(oid.KeyUsageBits), "[signing, sealing]", `unknown key usage: "sealing"`},
		{"key usage: not a list", new(oid.KeyUsageBits), "signing", "cannot unmarshal"},
		{"extended key usage: unknown name", new(oid.ExtendedKeyUsage), "[server auth, no such usage]", `invalid object identifier "no such usage"`},
		{"tls feature: unknown name", new(oid.TLSFeatures), "[must_staple]", `unknown TLS feature: "must_staple"`},
		{"tls feature: out of range", new(oid.TLSFeatures), "[65536]", `unknown TLS feature: "65536"`},
		{"subject key id: not hex", new(oid.OctetString), "xyz", "invalid hex value"},
		{"subject key id: not base64", new(oid.OctetString), "base64:***", "invalid base64 value"},
		{"sct: log id", new(oid.SCTList), "[{log_id: '***'}]", "invalid base64 value"},
		{"sct: algorithm", new(oid.SCTList), "[{algorithm: ecdsa}]", `unknown SCT algorithm: "ecdsa"`},
		{"sct: hash", new(oid.SCTList), "[{algorithm: ecdsa-md4}]", `unknown SCT algorithm: "ecdsa-md4"`},
		{"sct: signature", new(oid.SCTList), "[{algorithm: 300-4}]", `unknown SCT algorithm: "300-4"`},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := yaml.Unmarshal([]byte(tc.yaml), tc.value)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
		})
	}

	var usage oid.KeyUsageBits
	err := json.Unmarshal([]byte(`"signing"`), &usage)
	require.Error(t, err)
	err = json.Unmarshal([]byte(`["sealing"]`), &usage)
	assert.EqualError(t, err, `unknown key usage: "sealing"`)
}

// The forms a profile may be written in, beyond the one that is printed.
func TestUnmarshalTextAccepts(t *testing.T) {
	t.Parallel()

	var usage oid.KeyUsageBits
	require.NoError(t, yaml.Unmarshal([]byte("[Digital Signature, ' cert sign ']"), &usage))
	assert.Equal(t, []string{"signing", "cert sign"}, oid.KeyUsages(0x21))
	der, err := usage.MarshalDER()
	require.NoError(t, err)
	assert.Equal(t, "03020284", hex.EncodeToString(der))

	empty, err := json.Marshal(oid.KeyUsageBits(0))
	require.NoError(t, err)
	assert.Equal(t, "[]", string(empty))

	var features oid.TLSFeatures
	require.NoError(t, json.Unmarshal([]byte(`["STATUS_REQUEST", 17, "42"]`), &features))
	assert.Equal(t, oid.TLSFeatures{oid.TLSFeatureStatusRequest, oid.TLSFeatureStatusRequestV2, 42}, features)
	require.NoError(t, yaml.Unmarshal([]byte("[5, status_request_v2]"), &features))
	assert.Equal(t, oid.TLSFeatures{oid.TLSFeatureStatusRequest, oid.TLSFeatureStatusRequestV2}, features)
	assert.Equal(t, "status_request", oid.TLSFeatureStatusRequest.String())

	var keyID oid.OctetString
	for _, text := range []string{
		"deadbeef",
		"DE:AD:BE:EF",
		"hex:deadbeef",
		" hex:de:ad:be:ef ",
		"base64:3q2+7w==",
	} {
		require.NoError(t, keyID.UnmarshalText([]byte(text)), text)
		assert.Equal(t, oid.OctetString{0xde, 0xad, 0xbe, 0xef}, keyID, text)
	}

	var logID oid.Base64Bytes
	for _, text := range []string{"3q2+7w==", "base64:3q2+7w==", "hex:deadbeef"} {
		require.NoError(t, logID.UnmarshalText([]byte(text)), text)
		assert.Equal(t, oid.Base64Bytes{0xde, 0xad, 0xbe, 0xef}, logID, text)
	}

	var algorithm oid.SCTAlgorithm
	require.NoError(t, algorithm.UnmarshalText([]byte(" RSA-SHA384 ")))
	assert.Equal(t, oid.SCTAlgorithm{Hash: 5, Signature: 1}, algorithm)
	assert.Equal(t, "rsa-sha384", algorithm.String())

	var types oid.NetscapeCertType = []string{"SSL Server", "s/mime ca"}
	der, err = types.MarshalDER()
	require.NoError(t, err)
	assert.Equal(t, "03020142", hex.EncodeToString(der))

	// a qualifier given by its DER, in base64
	policies := oid.CertificatePolicies{{
		ID: oid.ID{1, 2, 3},
		Qualifiers: []oid.PolicyQualifier{{
			Type:  "1.2.3.4",
			Value: "base64:BQA=",
		}},
	}}
	der, err = policies.MarshalDER()
	require.NoError(t, err)
	assert.Equal(t, "3011300f06022a033009300706032a03040500", hex.EncodeToString(der))
}
