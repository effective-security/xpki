package authority

import (
	"crypto/x509"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// typedProfilesConfig has a profile with typed extensions.
	typedProfilesConfig = "testdata/ca-config.extensions.yaml"
	// shakenProfile is its profile.
	shakenProfile = "SHAKEN"
	// configFileMode is the mode of a configuration a test writes.
	configFileMode = 0o600
)

// A profile gives the content of an extension in YAML or JSON, the issuer
// encodes it, and the certificate has the encoding a reader decodes back.
func TestLoadConfigTypedExtensions(t *testing.T) {
	t.Parallel()

	expected := []struct {
		id       string
		critical bool
		der      string
		content  oid.ExtensionValue
	}{
		{
			id:  "1.3.6.1.5.5.7.1.26",
			der: "302ba006160430313233a1123010160b3132303235353530313030020164a20d160b3132303235353530313939",
			content: &oid.TNAuthList{
				{SPC: "0123"},
				{Range: &oid.TNRange{Start: "12025550100", Count: 100}},
				{One: "12025550199"},
			},
		},
		{
			id:       "1.3.6.1.5.5.7.1.33",
			critical: true,
			der:      "3027a00730051603726364a1133011300f160661747465737430050c03224122a20730051603646976",
			content: &oid.EnhancedJWTClaimConstraints{
				MustInclude: []string{"rcd"},
				PermittedValues: []oid.JWTClaimValues{
					{
						Claim:  "attest",
						Values: []string{`"A"`},
					},
				},
				MustExclude: []string{"div"},
			},
		},
		{
			// the value of testdata/csrprofiles/delegated_l1_ca.yaml
			id: "2.5.29.31",
			der: "30819b308198a03aa038863668747470733a2f2f61757468656e7469636174652d6170692e69636f6e65637469762e636f6d" +
				"2f646f776e6c6f61642f76312f63726ca25aa45830563114301206035504070c0b4272696467657761746572310b3009" +
				"06035504080c024e4a3113301106035504030c0a5354492d50412043524c310b3009060355040613025553310f300d06" +
				"0355040a0c065354492d5041",
			content: &oid.CRLDistributionPoints{
				{
					FullName: []oid.GeneralName{
						{URI: "https://authenticate-api.iconectiv.com/download/v1/crl"},
					},
					CRLIssuer: []oid.GeneralName{
						{DirName: "O=STI-PA,C=US,CN=STI-PA CRL,ST=NJ,L=Bridgewater"},
					},
				},
			},
		},
		{
			id:  "1.3.6.1.5.5.7.1.24",
			der: "3003020105",
			content: &oid.TLSFeatures{
				oid.TLSFeatureStatusRequest,
			},
		},
		{
			id:  "1.2.3.4",
			der: "0500",
		},
	}

	for _, file := range []string{
		typedProfilesConfig,
		"testdata/ca-config.extensions.json",
		"testdata/ca-config.extensions.toml",
	} {
		t.Run(filepath.Ext(file), func(t *testing.T) {
			t.Parallel()

			cfg, err := LoadConfig(file)
			require.NoError(t, err)
			profile := cfg.Profiles[shakenProfile]
			require.NotNil(t, profile)

			assert.Equal(t, []csr.OID{
				csr.OID(oid.ExtensionSubjectAltName),
				{1, 2, 3, 4, 5},
			}, profile.AllowedExtensions)

			require.Len(t, profile.Extensions, len(expected))
			for i, exp := range expected {
				ext := profile.Extensions[i]
				assert.Equal(t, exp.id, ext.ID.String())
				assert.Equal(t, exp.critical, ext.Critical, exp.id)
				if exp.content == nil {
					assert.Nil(t, ext.Content, exp.id)
					assert.NotEmpty(t, ext.Value, exp.id)
				} else {
					assert.Equal(t, exp.content, ext.Content, exp.id)
					assert.Empty(t, ext.Value, exp.id)
				}
			}

			issuer, entity := ocspTestIssuer(t)
			issuer.AddProfile(shakenProfile, profile)
			crt, _, err := issuer.Sign(t.Context(), csr.SignRequest{
				Profile: shakenProfile,
				Request: policyCSR(t, entity.PrivateKey, nil),
			})
			require.NoError(t, err)
			assertUniqueExtensions(t, crt)

			for _, exp := range expected {
				id, err := oid.Parse(exp.id)
				require.NoError(t, err)
				ext := certutil.FindExtension(crt.Extensions, id)
				require.NotNil(t, ext, exp.id)
				assert.Equal(t, exp.critical, ext.Critical, exp.id)
				assert.Equal(t, exp.der, hex.EncodeToString(ext.Value), exp.id)
				if exp.content != nil {
					decoded, err := oid.DecodeExtension(id, ext.Value)
					require.NoError(t, err)
					assert.Equal(t, exp.content, decoded, exp.id)
				}
			}
		})
	}
}

// A profile with an extension that does not encode is rejected when the
// configuration is loaded, not at the first request.
func TestLoadConfigInvalidExtensions(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name      string
		extension string
		err       string
	}{
		{
			name:      "unknown name in the content",
			extension: "{id: key usage, content: [sealing]}",
			err:       `unknown key usage: "sealing"`,
		},
		{
			name:      "content that does not encode",
			extension: `{id: tn auth list, content: [{one: "+12025550100"}]}`,
			err: `invalid SHAKEN profile: invalid extension 1.3.6.1.5.5.7.1.26: extension 1.3.6.1.5.5.7.1.26: ` +
				`tn auth list: invalid telephone number "+12025550100"`,
		},
		{
			name:      "content without entries",
			extension: "{id: tn auth list, content: []}",
			err:       "invalid extension 1.3.6.1.5.5.7.1.26: extension 1.3.6.1.5.5.7.1.26: tn auth list: no entries",
		},
		{
			name:      "content of an extension without a type",
			extension: "{id: 1.2.3.4, content: {a: b}}",
			err:       "extension 1.2.3.4: content needs a registered extension type, use value",
		},
		{
			name:      "value and content",
			extension: "{id: ocsp no check, value: hex:0500, content: {}}",
			err:       "extension 1.3.6.1.5.5.7.48.1.5: value and content are exclusive",
		},
		{
			name:      "value that is neither hex nor base64",
			extension: "{id: 1.2.3.4, value: hex:05zz}",
			err:       "invalid SHAKEN profile: invalid extension 1.2.3.4: failed to decode extension: hex:05zz",
		},
		{
			// null is no content: write {} for an extension that is NULL
			name:      "neither value nor content",
			extension: "{id: ocsp no check, content: }",
			err:       "invalid SHAKEN profile: invalid extension 1.3.6.1.5.5.7.48.1.5: extension 1.3.6.1.5.5.7.48.1.5: value or content is required",
		},
		{
			name:      "an address range in a subject alt name",
			extension: "{id: subject alt name, content: [{ip: 10.0.0.0/8}]}",
			err:       `general name: ip "10.0.0.0/8": a range is for name constraints, and only a range`,
		},
		{
			name:      "name that is not registered",
			extension: "{id: tn authorization, value: hex:0500}",
			err:       "tn authorization",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			config := `
profiles:
  SHAKEN:
    expiry: 1h
    usages: [signing]
    extensions:
      - ` + tc.extension + "\n"
			path := filepath.Join(t.TempDir(), "ca-config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(config), configFileMode))

			cfg, err := LoadConfig(path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
			assert.Nil(t, cfg)
		})
	}

	// the same check for a profile that is built in code
	profile := &CertProfile{
		Expiry: csr.Duration(time.Hour),
		Usage:  []string{"signing"},
		Extensions: []csr.X509Extension{
			csr.NewExtension(oid.ExtensionKeyUsage, true, new(oid.Null)),
		},
	}
	assert.EqualError(t, profile.Validate(),
		"invalid extension 2.5.29.15: extension 2.5.29.15: content is *oid.Null, expected *oid.KeyUsageBits")
}

// The policies an issuer writes from a profile are the ones the typed
// extension reads.
func TestProfilePoliciesDecode(t *testing.T) {
	t.Parallel()

	profile := serverProfile()
	profile.Policies = []csr.CertificatePolicy{
		{
			ID: csr.OID{2, 23, 140, 1, 2, 1},
			Qualifiers: []csr.CertificatePolicyQualifier{
				{
					Type:  oid.QualifierCPS,
					Value: "https://example.com/cps",
				},
				{
					Type:  oid.QualifierUserNotice,
					Value: "Relying parties accept the CPS",
				},
			},
		},
		{
			ID: csr.OID{1, 2, 3, 4},
		},
	}
	require.NoError(t, profile.Validate())

	issuer, entity := ocspTestIssuer(t)
	issuer.AddProfile("default", profile)
	crt, _, err := issuer.Sign(t.Context(), csr.SignRequest{
		Request: policyCSR(t, entity.PrivateKey, []string{"example.com"}),
	})
	require.NoError(t, err)

	ext := certutil.FindExtension(crt.Extensions, oid.ExtensionCertificatePolicies)
	require.NotNil(t, ext)
	decoded, err := oid.DecodeExtension(ext.Id, ext.Value)
	require.NoError(t, err)
	assert.Equal(t, &oid.CertificatePolicies{
		{
			ID: oid.ID{2, 23, 140, 1, 2, 1},
			Qualifiers: []oid.PolicyQualifier{
				{
					Type:  oid.QualifierCPS,
					Value: "https://example.com/cps",
				},
				{
					Type:  oid.QualifierUserNotice,
					Value: "Relying parties accept the CPS",
				},
			},
		},
		{
			ID: oid.ID{1, 2, 3, 4},
		},
	}, decoded)

	// and the typed extension encodes what the issuer wrote
	encoded, err := decoded.MarshalDER()
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(ext.Value), hex.EncodeToString(encoded))

	// every other extension of the certificate has a type too
	for _, ext := range crt.Extensions {
		value, err := oid.DecodeExtension(ext.Id, ext.Value)
		require.NoError(t, err, ext.Id.String())
		der, err := value.MarshalDER()
		require.NoError(t, err, ext.Id.String())
		assert.Equal(t, hex.EncodeToString(ext.Value), hex.EncodeToString(der), ext.Id.String())
	}
}

// The rules that read a profile extension read a typed one as a raw one:
// here the key usages an ML-DSA key must not have (RFC 9881).
func TestTypedKeyUsageRules(t *testing.T) {
	t.Parallel()

	usage := oid.KeyUsageBits(x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment)
	profile := &CertProfile{
		Expiry: csr.Duration(time.Hour),
		// the extension replaces the usages
		Usage: []string{"signing"},
		Extensions: []csr.X509Extension{
			csr.NewExtension(oid.ExtensionKeyUsage, true, &usage),
		},
	}
	require.NoError(t, profile.Validate())
	assert.EqualError(t, profile.checkMLDSAKeyUsage(), "key usage not allowed for an ML-DSA key: key encipherment")

	usage = oid.KeyUsageBits(x509.KeyUsageDigitalSignature)
	require.NoError(t, profile.checkMLDSAKeyUsage())

	// and the certificate has the usages of the extension
	issuer, entity := ocspTestIssuer(t)
	issuer.AddProfile("default", profile)
	crt, _, err := issuer.Sign(t.Context(), csr.SignRequest{
		Request: policyCSR(t, entity.PrivateKey, nil),
	})
	require.NoError(t, err)
	assert.Equal(t, x509.KeyUsageDigitalSignature, crt.KeyUsage)
	assertUniqueExtensions(t, crt)
}
