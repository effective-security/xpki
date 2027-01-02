package authority

import (
	"cmp"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"maps"
	"os"
	"regexp"
	"strings"
	"time"

	"slices"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/x/fileutil/resolve"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/internal/configfile"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/jinzhu/copier"
)

// wildcardIssuer is the issuer_label of profiles shared by issuers that
// list them in allowed_profiles.
const wildcardIssuer = "*"

const (
	// configKind names a CA configuration in the errors of its content.
	configKind = "CA configuration"
	// issuerIDVariable is the name of the template variable of the AIA URLs
	// that an issuer replaces with its Subject Key Identifier.
	issuerIDVariable = "ISSUER_ID"
	// issuerIDTemplate is the form of the variable that is not expanded
	// when a configuration is loaded.
	issuerIDTemplate = ":" + issuerIDVariable
)

var (
	// DefaultCRLRenewal specifies default duration for CRL renewal
	DefaultCRLRenewal = 12 * time.Hour // 12 hours
	// DefaultCRLExpiry specifies default duration for CRL expiry
	DefaultCRLExpiry = 2 * 24 * time.Hour // 2 days
	// DefaultOCSPExpiry specifies default for OCSP expiry
	DefaultOCSPExpiry = 8 * time.Hour // 8 hours
)

// Config provides configuration for Certification Authority
type Config struct {
	Authority *CAConfig               `json:"authority,omitempty" yaml:"authority,omitempty"`
	Profiles  map[string]*CertProfile `json:"profiles" yaml:"profiles"`
}

// CAConfig contains configuration info for CA
type CAConfig struct {
	// Issuers specifies the list of issuing authorities.
	Issuers []IssuerConfig `json:"issuers,omitempty" yaml:"issuers,omitempty"`

	// RootsBundleFiles specifies locations of the Root bundle files
	RootsBundleFiles []string `json:"root_bundles,omitempty" yaml:"root_bundles,omitempty"`

	// CABundleFiles specifies locations of the CA bundle files
	CABundleFiles []string `json:"ca_bundles,omitempty" yaml:"ca_bundles,omitempty"`
}

// IssuerConfig contains configuration info for the issuing certificate
type IssuerConfig struct {
	// Disabled specifies if the certificate disabled to use
	Disabled *bool `json:"disabled,omitempty" yaml:"disabled,omitempty"`

	// Label specifies Issuer's label
	Label string `json:"label,omitempty" yaml:"label,omitempty"`

	// Type specifies type: tls|codesign|timestamp|ocsp|spiffe|trusty
	Type string `json:"type,omitempty" yaml:"type,omitempty"`

	// CertFile specifies location of the cert
	CertFile string `json:"cert,omitempty" yaml:"cert,omitempty"`

	// KeyFile specifies location of the key
	KeyFile string `json:"key,omitempty" yaml:"key,omitempty"`

	// CABundleFile specifies location of the CA bundle file
	CABundleFile string `json:"ca_bundle,omitempty" yaml:"ca_bundle,omitempty"`

	// RootBundleFile specifies location of the Root CA file
	RootBundleFile string `json:"root_bundle,omitempty" yaml:"root_bundle,omitempty"`

	// AIA specifies AIA configuration
	AIA *AIAConfig `json:"aia,omitempty" yaml:"aia,omitempty"`

	// AllowedProfiles, if populated, restricts the issuer to the listed
	// profiles, both issuer-specific and wildcard (`issuer_label: "*"`)
	// ones. If empty, the issuer gets its issuer-specific profiles and no
	// wildcard profiles (XPKI-057).
	AllowedProfiles []string `json:"allowed_profiles" yaml:"allowed_profiles"`

	// Profiles are populated after loading
	Profiles map[string]*CertProfile `json:"-" yaml:"-"`
}

// AIAConfig contains AIA configuration info
type AIAConfig struct {
	// AiaURL specifies a template for AIA URL.
	// The ${ISSUER_ID} variable will be replaced with a Subject Key Identifier of the issuer.
	AiaURL string `json:"issuer_url" yaml:"issuer_url"`

	// OcspURL specifies a template for OCSP URL.
	// The ${ISSUER_ID} variable will be replaced with a Subject Key Identifier of the issuer.
	OcspURL string `json:"ocsp_url" yaml:"ocsp_url"`

	// DefaultOcspURL specifies a template for CRL URL.
	// The ${ISSUER_ID} variable will be replaced with a Subject Key Identifier of the issuer.
	CrlURL string `json:"crl_url" yaml:"crl_url"`

	// CRLExpiry specifies value in 72h format for duration of CRL next update time
	CRLExpiry time.Duration `json:"crl_expiry,omitempty" yaml:"crl_expiry,omitempty"`

	// OCSPExpiry specifies value in 8h format for duration of OCSP next update time
	OCSPExpiry time.Duration `json:"ocsp_expiry,omitempty" yaml:"ocsp_expiry,omitempty"`

	// CRLRenewal specifies value in 8h format for duration of CRL renewal before next update time
	CRLRenewal time.Duration `json:"crl_renewal,omitempty" yaml:"crl_renewal,omitempty"`

	// DelegatedOCSPProfile specifies to use delegated OCSP responder
	DelegatedOCSPProfile string `json:"delegated_ocsp_profile,omitempty" yaml:"delegated_ocsp_profile,omitempty"`

	// DelegatedOCSPKeyAlgo specifies the key algorithm of the delegated OCSP
	// responder: RSA, ECDSA or ML-DSA (case-insensitive). If empty, the
	// responder gets an ECDSA P-256 key.
	DelegatedOCSPKeyAlgo string `json:"delegated_ocsp_key_algo,omitempty" yaml:"delegated_ocsp_key_algo,omitempty"`

	// DelegatedOCSPKeySize specifies the size of the delegated OCSP responder
	// key: bits for RSA, the curve size for ECDSA, or the parameter set for
	// ML-DSA (44, 65 or 87). It requires DelegatedOCSPKeyAlgo.
	DelegatedOCSPKeySize int `json:"delegated_ocsp_key_size,omitempty" yaml:"delegated_ocsp_key_size,omitempty"`
}

// jsonDuration is a time.Duration in JSON: a string such as "72h", as in YAML
// and TOML, or the number of nanoseconds that encoding/json writes.
type jsonDuration time.Duration

// UnmarshalJSON reads the duration.
func (d *jsonDuration) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || data[0] != '"' {
		return errors.WithStack(json.Unmarshal(data, (*time.Duration)(d)))
	}
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return errors.WithStack(err)
	}
	val, err := time.ParseDuration(text)
	if err != nil {
		return errors.WithStack(err)
	}
	*d = jsonDuration(val)
	return nil
}

// UnmarshalJSON reads the configuration; a duration is a string such as "72h",
// as in YAML and TOML, or a number of nanoseconds.
func (c *AIAConfig) UnmarshalJSON(data []byte) error {
	// the fields of the outer struct shadow those of the embedded one
	type fields AIAConfig
	raw := struct {
		*fields
		CRLExpiry  *jsonDuration `json:"crl_expiry"`
		OCSPExpiry *jsonDuration `json:"ocsp_expiry"`
		CRLRenewal *jsonDuration `json:"crl_renewal"`
	}{
		fields:     (*fields)(c),
		CRLExpiry:  (*jsonDuration)(&c.CRLExpiry),
		OCSPExpiry: (*jsonDuration)(&c.OCSPExpiry),
		CRLRenewal: (*jsonDuration)(&c.CRLRenewal),
	}
	return errors.WithStack(json.Unmarshal(data, &raw))
}

// Copy returns new copy
func (c *Config) Copy() *Config {
	d := new(Config)
	_ = copier.Copy(d, c)
	return d
}

// Copy returns new copy
func (c *IssuerConfig) Copy() *IssuerConfig {
	d := new(IssuerConfig)
	_ = copier.Copy(d, c)
	return d
}

// Copy returns new copy
func (c *AIAConfig) Copy() *AIAConfig {
	return &AIAConfig{
		c.AiaURL,
		c.OcspURL,
		c.CrlURL,
		c.CRLExpiry,
		c.OCSPExpiry,
		c.CRLRenewal,
		c.DelegatedOCSPProfile,
		c.DelegatedOCSPKeyAlgo,
		c.DelegatedOCSPKeySize,
	}
}

// DelegatedOCSPKey returns the algorithm and size of the key generated for
// the delegated OCSP responder: ECDSA P-256 unless DelegatedOCSPKeyAlgo is set.
func (c *AIAConfig) DelegatedOCSPKey() (algo string, size int) {
	if c == nil || c.DelegatedOCSPKeyAlgo == "" {
		return csr.AlgoECDSA, csr.CurveP256
	}
	return c.DelegatedOCSPKeyAlgo, c.DelegatedOCSPKeySize
}

// GetDisabled specifies if the certificate disabled to use
func (c *IssuerConfig) GetDisabled() bool {
	return c.Disabled != nil && *c.Disabled
}

// GetCRLExpiry specifies value in 72h format for duration of CRL next update time
func (c *AIAConfig) GetCRLExpiry() time.Duration {
	if c != nil && c.CRLExpiry > 0 {
		return c.CRLExpiry
	}
	return DefaultCRLExpiry
}

// GetOCSPExpiry specifies value in 8h format for duration of OCSP next update time
func (c *AIAConfig) GetOCSPExpiry() time.Duration {
	if c != nil && c.OCSPExpiry > 0 {
		return c.OCSPExpiry
	}
	return DefaultOCSPExpiry
}

// GetCRLRenewal specifies value in 8h format for duration of CRL renewal before next update time
func (c *AIAConfig) GetCRLRenewal() time.Duration {
	if c != nil && c.CRLRenewal > 0 {
		return c.CRLRenewal
	}
	return DefaultCRLRenewal
}

// CertProfile provides certificate profile
type CertProfile struct {
	IssuerLabel string `json:"issuer_label" yaml:"issuer_label"`
	Description string `json:"description" yaml:"description"`

	// DisplayName is the name of the profile in the errors of a request, for
	// an application that registers its profiles under names of its own that
	// a client must not see. Only code sets it, before the profile is
	// registered; when empty, the errors have the registered name. The errors of
	// a configuration (Config.Validate) and the logs always have that one.
	DisplayName string `json:"-" yaml:"-"`

	// Usage provides a list key usages. A certificate for an ML-DSA key cannot
	// have "key encipherment", "data encipherment", "key agreement",
	// "encipher only" or "decipher only" (RFC 9881): the request fails.
	Usage []string `json:"usages" yaml:"usages"`

	CAConstraint CAConstraint `json:"ca_constraint" yaml:"ca_constraint"`
	OCSPNoCheck  bool         `json:"ocsp_no_check" yaml:"ocsp_no_check"`

	// Expiry is the validity of a certificate whose request has no NotAfter,
	// and the longest one that a request may ask for.
	Expiry csr.Duration `json:"expiry" yaml:"expiry"`
	// MinExpiry is the shortest validity, from NotBefore to NotAfter, that is
	// signed; zero sets none. A shorter one is refused, whether the request
	// asks for it or it is what the end of the issuer leaves. The profile of a
	// delegated OCSP responder must not set it.
	MinExpiry csr.Duration `json:"min_expiry,omitempty" yaml:"min_expiry,omitempty"`
	// Backdate is how long before the signature a certificate is valid, and the
	// earliest NotBefore a request may ask for; zero is 5 minutes.
	Backdate csr.Duration `json:"backdate" yaml:"backdate"`

	// Extensions are added to every certificate issued with the profile.
	// They take precedence over request and CSR extensions with the same OID.
	// An extension has a raw value, or the content of an extension the oid
	// package has a type for; its id is dotted decimals or a registered
	// name, such as "tn auth list".
	Extensions []csr.X509Extension `json:"extensions" yaml:"extensions"`

	// AllowedExtensions lists the extensions that a request may supply, by
	// dotted decimals or registered name.
	// An empty list allows none, and a request with an extension that is not
	// listed is refused, whether SignRequest.Extensions or the CSR has it.
	// A listed extension of SignRequest.Extensions takes the place of the one
	// the issuer makes, so list a key usage or a SAN only for an RA that may
	// set it. Key usages, SAN, basic constraints, key identifiers and OCSP
	// no-check are never taken from a CSR, listed or not: they are ignored
	// there (XPKI-049). A CSR AIA or CRL DP is ignored when the issuer
	// generates its own.
	AllowedExtensions []csr.OID `json:"allowed_extensions" yaml:"allowed_extensions"`

	// AllowedNames specifies a RegExp to check for allowed names: every
	// common name of the subject that is signed has to match it. A subject
	// without a common name is allowed.
	// If not provided, then all values are allowed
	AllowedNames string `json:"allowed_names" yaml:"allowed_names"`

	// AllowedDNS specifies a RegExp to check for allowed DNS.
	// If not provided, then all values are allowed
	AllowedDNS string `json:"allowed_dns" yaml:"allowed_dns"`

	// AllowedEmail specifies a RegExp to check for allowed email.
	// If not provided, then all values are allowed
	AllowedEmail string `json:"allowed_email" yaml:"allowed_email"`

	// AllowedURI specifies a RegExp to check for allowed URI.
	// If not provided, then all values are allowed
	AllowedURI string `json:"allowed_uri" yaml:"allowed_uri"`

	// AllowedFields provides booleans for fields in the CSR.
	// If a AllowedFields is not present in a CertProfile,
	// all of these fields may be copied from the CSR into the signed certificate.
	// CSR extensions are governed by AllowedExtensions, never by this list.
	// If a AllowedFields *is* present in a CertProfile,
	// only those fields with a `true` value in the AllowedFields may
	// be copied from the CSR to the signed certificate.
	// Note that some of these fields, like Subject, can be provided or
	// partially provided through the API.
	// Since API clients are expected to be trusted, but CSRs are not, fields
	// provided through the API are not subject to validation through this
	// mechanism.
	AllowedCSRFields *csr.AllowedFields `json:"allowed_fields" yaml:"allowed_fields"`

	Policies []csr.CertificatePolicy `json:"policies" yaml:"policies"`
	// PoliciesCritical specifies to mark Policies as Critical extension
	PoliciesCritical bool `json:"policies_critical" yaml:"policies_critical"`

	AllowedRoles []string `json:"allowed_roles" yaml:"allowed_roles"`
	DeniedRoles  []string `json:"denied_roles" yaml:"denied_roles"`

	// AllowedKeyAlgorithms, when set, lists the public key algorithms a
	// CSR may carry: "rsa", "ecdsa", "ed25519" or "ml-dsa"
	// (case-insensitive; "mldsa" is accepted). An empty list keeps the
	// default, every key type crypto/x509 can sign for. It lets a profile
	// issue only post-quantum, or only classical, certificates.
	AllowedKeyAlgorithms []string `json:"allowed_key_algorithms" yaml:"allowed_key_algorithms"`

	AllowedNamesRegex *regexp.Regexp `json:"-" yaml:"-"`
	AllowedDNSRegex   *regexp.Regexp `json:"-" yaml:"-"`
	AllowedEmailRegex *regexp.Regexp `json:"-" yaml:"-"`
	AllowedURIRegex   *regexp.Regexp `json:"-" yaml:"-"`
}

// CAConstraint specifies various CA constraints on the signed certificate.
// CAConstraint would verify against (and override) the CA
// extensions in the given CSR.
type CAConstraint struct {
	IsCA       bool `json:"is_ca" yaml:"is_ca"`
	MaxPathLen int  `json:"max_path_len" yaml:"max_path_len"`
}

// Copy returns new copy
func (p *CertProfile) Copy() *CertProfile {
	d := new(CertProfile)
	_ = copier.Copy(d, p)
	return d
}

// displayName returns the name of the profile for the errors of a request,
// given the name it is registered under.
func (p *CertProfile) displayName(name string) string {
	return cmp.Or(p.DisplayName, name)
}

// AllowedExtensionsStrings returns slice of strings
func (p *CertProfile) AllowedExtensionsStrings() []string {
	list := make([]string, len(p.AllowedExtensions))
	for i, o := range p.AllowedExtensions {
		list[i] = o.String()
	}
	return list
}

// IsAllowed returns true, if a role is allowed to request this profile
func (p *CertProfile) IsAllowed(role string) bool {
	if len(p.DeniedRoles) > 0 &&
		(slices.Contains(p.DeniedRoles, role) || slices.Contains(p.DeniedRoles, "*")) {
		return false
	}
	if len(p.AllowedRoles) > 0 {
		return slices.Contains(p.AllowedRoles, role) || slices.Contains(p.AllowedRoles, "*")
	}
	return true
}

// LoadConfig loads the configuration file stored at the path: JSON, TOML or
// YAML by its extension (.json, .toml, any other is YAML). Variables of the
// environment in the path are replaced, and so are those in the values, with
// env://, file:// and secret:// (configloader.Expander); ParseConfig
// reads a configuration without that.
func LoadConfig(path string) (*Config, error) {
	if path == "" {
		return nil, errors.New("invalid path")
	}
	path = resolve.ExpandPath(path)

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal configuration: unable to read file")
	}
	return ParseConfig(path, data, &configloader.Expander{
		SecretProvider: configloader.SecretProviderInstance,
	})
}

// ParseConfig returns the configuration with the content data, checked as
// LoadConfig checks it. name is the name of the file of the content, which
// is not read: its extension selects the format.
//
// expander replaces the variables and the env://, file:// and secret://
// values. Without one, nil, every value is what data says, and the
// configuration depends on data only. To replace variables of the environment
// and fail on a value from a file or a secret store:
//
//	cfg, err := authority.ParseConfig(name, data, &configloader.Expander{
//		ReadFile: configloader.FilesIn(),
//	})
//
// The expander is not modified. ${ISSUER_ID}, which is a template of the AIA
// URLs, is kept in its other form, :ISSUER_ID, unless the expander or the
// environment has a value for it.
func ParseConfig(name string, data []byte, expander *configloader.Expander) (*Config, error) {
	cfg := new(Config)

	err := configfile.Unmarshal(name, data, cfg)
	if err == nil && expander != nil {
		err = withIssuerID(expander).ExpandAll(cfg)
	}
	if err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal configuration")
	}

	if len(cfg.Profiles) == 0 {
		return nil, errors.New("no \"profiles\" configuration present")
	}

	if err = cfg.checkProfiles(); err != nil {
		return nil, err
	}

	if cfg.Authority != nil {
		issuers := map[string]*IssuerConfig{}
		count := len(cfg.Authority.Issuers)
		for i := range cfg.Authority.Issuers {
			iss := &cfg.Authority.Issuers[i]
			if issuers[iss.Label] != nil {
				return nil, errors.Errorf("duplicate issuer configuration found: %s", iss.Label)
			}
			issuers[iss.Label] = iss

			iss.Profiles = make(map[string]*CertProfile)
			for name, profile := range cfg.Profiles {
				if profile.IssuerLabel == "" {
					if count == 1 {
						profile.IssuerLabel = cfg.Authority.Issuers[0].Label
					} else if count > 1 {
						return nil, errors.Errorf("profile has no issuer label: %s", name)
					}
				}

				if issuerHasProfile(iss, name, profile) {
					iss.Profiles[name] = profile
				}
			}

			if len(iss.AllowedProfiles) > 0 && iss.AIA != nil && iss.AIA.DelegatedOCSPProfile != "" &&
				!slices.Contains(iss.AllowedProfiles, iss.AIA.DelegatedOCSPProfile) {
				return nil, errors.Errorf("issuer %q: delegated_ocsp_profile %q is not in allowed_profiles",
					iss.Label, iss.AIA.DelegatedOCSPProfile)
			}
		}
	}

	if err = cfg.Validate(); err != nil {
		return nil, errors.WithMessage(err, "invalid configuration")
	}

	return cfg, nil
}

// ExpandConfig returns data, the content of a CA configuration, with each
// ${NAME} in a value replaced by the variable NAME of lookup, such as
// os.LookupEnv, by the rules of csr.ExpandProfile: a variable that is not set
// is an error, where ParseConfig with an expander has an empty string. The
// result has the values, for a caller that keeps or digests what it loads.
//
// ${ISSUER_ID} is kept in its other form, :ISSUER_ID, unless lookup has a value
// for it. A value env://, file:// or secret:// is kept as it is, and is what
// an expander given to ParseConfig replaces.
func ExpandConfig(name string, data []byte, lookup func(name string) (string, bool)) ([]byte, error) {
	if lookup == nil {
		return nil, errors.New("nil variable lookup")
	}
	return configfile.Expand(name, configKind, data, (*Config)(nil), func(name string) (string, bool) {
		val, ok := lookup(name)
		if name == issuerIDVariable && !ok {
			return issuerIDTemplate, true
		}
		return val, ok
	})
}

// withIssuerID returns a copy of expander that keeps ${ISSUER_ID}, which an
// issuer replaces in its URLs, as :ISSUER_ID: an unknown variable would be
// replaced with an empty string.
func withIssuerID(expander *configloader.Expander) *configloader.Expander {
	res := *expander
	if _, ok := res.Variables[issuerIDVariable]; ok || os.Getenv(issuerIDVariable) != "" {
		return &res
	}
	res.Variables = maps.Clone(res.Variables)
	if res.Variables == nil {
		res.Variables = map[string]string{}
	}
	res.Variables[issuerIDVariable] = issuerIDTemplate
	return &res
}

// checkProfiles rejects a profile that is null in the configuration.
func (c *Config) checkProfiles() error {
	for name, profile := range c.Profiles {
		if profile == nil {
			return errors.Errorf("empty profile: %s", name)
		}
	}
	return nil
}

// issuerHasProfile reports whether the profile applies to the issuer:
// issuer-specific profiles apply unless a populated allowed_profiles
// omits them; wildcard profiles apply only when listed (XPKI-057).
func issuerHasProfile(iss *IssuerConfig, name string, profile *CertProfile) bool {
	switch profile.IssuerLabel {
	case iss.Label:
		return len(iss.AllowedProfiles) == 0 || slices.Contains(iss.AllowedProfiles, name)
	case wildcardIssuer:
		return slices.Contains(iss.AllowedProfiles, name)
	}
	return false
}

// DefaultCertProfile returns default CertProfile
func (c *Config) DefaultCertProfile() *CertProfile {
	return c.Profiles["default"]
}

// Validate returns an error if the profile is invalid
func (p *CertProfile) Validate() error {
	if p.Expiry == 0 {
		return errors.New("no expiry set")
	}
	if err := p.checkExpiry(); err != nil {
		return err
	}

	if len(p.Usage) == 0 && p.FindExtension(oid.ExtensionKeyUsage) == nil {
		return errors.New("no usages specified")
	} else if _, _, unk := p.Usages(); len(unk) > 0 {
		return errors.Errorf("unknown usage: %s", strings.Join(unk, ","))
	}

	if err := p.validateExtensions(); err != nil {
		return err
	}

	for _, name := range p.AllowedKeyAlgorithms {
		if _, ok := keyAlgorithmNames[normalizeKeyAlgorithm(name)]; !ok {
			return errors.Errorf("unknown key algorithm: %s", name)
		}
	}

	for _, policy := range p.Policies {
		for _, qualifier := range policy.Qualifiers {
			if qualifier.Type != "" &&
				qualifier.Type != csr.UserNoticeQualifierType &&
				qualifier.Type != csr.CpsQualifierType {
				return errors.New("invalid policy qualifier type: " + qualifier.Type)
			}
		}
	}

	if p.AllowedNames != "" && p.AllowedNamesRegex == nil {
		rule, err := regexp.Compile(p.AllowedNames)
		if err != nil {
			return errors.Wrap(err, "failed to compile AllowedNames")
		}
		p.AllowedNamesRegex = rule
	}
	if p.AllowedDNS != "" && p.AllowedDNSRegex == nil {
		rule, err := regexp.Compile(p.AllowedDNS)
		if err != nil {
			return errors.Wrap(err, "failed to compile AllowedDNS")
		}
		p.AllowedDNSRegex = rule
	}
	if p.AllowedEmail != "" && p.AllowedEmailRegex == nil {
		rule, err := regexp.Compile(p.AllowedEmail)
		if err != nil {
			return errors.Wrap(err, "failed to compile AllowedEmail")
		}
		p.AllowedEmailRegex = rule
	}
	if p.AllowedURI != "" && p.AllowedURIRegex == nil {
		rule, err := regexp.Compile(p.AllowedURI)
		if err != nil {
			return errors.Wrap(err, "failed to compile AllowedURI")
		}
		p.AllowedURIRegex = rule
	}

	return nil
}

// checkExpiry returns an error if no validity in whole seconds, which is what a
// certificate has, fits the expiry and the min_expiry. A profile without expiry, which only Validate refuses, has no
// upper bound.
func (p *CertProfile) checkExpiry() error {
	expiry, minExpiry := p.Expiry.TimeDuration(), p.MinExpiry.TimeDuration()
	longest := expiry.Truncate(validityPrecision)
	if expiry < 0 || (expiry > 0 && longest == 0) {
		return errors.Errorf("invalid expiry: %s", expiry)
	}
	if minExpiry < 0 {
		return errors.Errorf("invalid min_expiry: %s", minExpiry)
	}
	if expiry > 0 && minExpiry > longest {
		return errors.Errorf("min_expiry %s exceeds expiry %s", minExpiry, longest)
	}
	return nil
}

// validateExtensions rejects profiles that define an extension OID twice,
// which would produce a certificate that does not parse (XPKI-050), and
// an extension whose value does not decode or whose content does not
// encode, so that a wrong profile fails when it is loaded and not on the
// first request.
func (p *CertProfile) validateExtensions() error {
	for i, ext := range p.Extensions {
		for _, prev := range p.Extensions[:i] {
			if prev.ID.Equal(ext.ID) {
				return errors.Errorf("duplicate extension: %s", ext.ID.String())
			}
		}
		if _, err := ext.GetValue(); err != nil {
			return errors.WithMessagef(err, "invalid extension %s", ext.ID.String())
		}
		id := asn1.ObjectIdentifier(ext.ID)
		if len(p.Policies) > 0 && id.Equal(oid.ExtensionCertificatePolicies) {
			return errors.Errorf("extension %s conflicts with profile policies", ext.ID.String())
		}
		if p.OCSPNoCheck && id.Equal(oid.OCSPNoCheck) {
			return errors.Errorf("extension %s conflicts with ocsp_no_check", ext.ID.String())
		}
	}
	return nil
}

// IsAllowedExtention returns true if a request may supply the extension, in
// SignRequest.Extensions or in the CSR: it is listed in AllowedExtensions. An
// empty list allows none.
func (p *CertProfile) IsAllowedExtention(oid csr.OID) bool {
	return slices.ContainsFunc(p.AllowedExtensions, oid.Equal)
}

// Names accepted in CertProfile.AllowedKeyAlgorithms.
const (
	keyAlgorithmRSA     = "rsa"
	keyAlgorithmECDSA   = "ecdsa"
	keyAlgorithmEd25519 = "ed25519"
	keyAlgorithmMLDSA   = "ml-dsa"
	// keyAlgorithmMLDSAAlias is the ML-DSA name without the hyphen.
	keyAlgorithmMLDSAAlias = "mldsa"
)

// keyAlgorithmNames maps the allowed_key_algorithms names to the X.509
// public key algorithm of a CSR.
var keyAlgorithmNames = map[string]x509.PublicKeyAlgorithm{
	keyAlgorithmRSA:     x509.RSA,
	keyAlgorithmECDSA:   x509.ECDSA,
	keyAlgorithmEd25519: x509.Ed25519,
	keyAlgorithmMLDSA:   x509.MLDSA,
}

// normalizeKeyAlgorithm returns the canonical allowed_key_algorithms name.
func normalizeKeyAlgorithm(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == keyAlgorithmMLDSAAlias {
		return keyAlgorithmMLDSA
	}
	return lower
}

// allowsKeyAlgorithm reports whether a CSR whose public key has the
// algorithm may be issued with the profile: always when
// AllowedKeyAlgorithms is empty, otherwise only when listed.
func (p *CertProfile) allowsKeyAlgorithm(algo x509.PublicKeyAlgorithm) bool {
	if len(p.AllowedKeyAlgorithms) == 0 {
		return true
	}
	return slices.ContainsFunc(p.AllowedKeyAlgorithms, func(name string) bool {
		allowed, ok := keyAlgorithmNames[normalizeKeyAlgorithm(name)]
		return ok && allowed == algo
	})
}

// checkMLDSAKeyUsage rejects a profile whose certificates would carry a key
// usage an ML-DSA key must not have, when a request adds no extension of its
// own. A raw key usage extension overrides the usages, as in issuance.
func (p *CertProfile) checkMLDSAKeyUsage() error {
	ku, _, _ := p.Usages()
	if ext := p.FindExtension(oid.ExtensionKeyUsage); ext != nil {
		der, err := ext.GetValue()
		if err != nil {
			return errors.WithStack(err)
		}
		ku, err = parseKeyUsage(der)
		if err != nil {
			return err
		}
	}
	return rejectMLDSAKeyUsage(ku)
}

// FindExtension returns extension, or nil
func (p *CertProfile) FindExtension(oid asn1.ObjectIdentifier) *csr.X509Extension {
	other := csr.OID(oid)
	for idx, e := range p.Extensions {
		if e.ID.Equal(other) {
			return &p.Extensions[idx]
		}
	}
	return nil
}

// Validate returns an error if the configuration is invalid
func (c *Config) Validate() error {
	err := c.checkProfiles()
	if err != nil {
		return err
	}

	issuers := map[string]bool{}
	count := 0
	if c.Authority != nil {
		count = len(c.Authority.Issuers)
		for i := range c.Authority.Issuers {
			iss := &c.Authority.Issuers[i]
			issuers[iss.Label] = true
		}
	}

	for name, profile := range c.Profiles {
		err = profile.Validate()
		if err != nil {
			return errors.WithMessagef(err, "invalid %s profile", name)
		}
		if count > 0 {
			if profile.IssuerLabel == "" {
				return errors.Errorf("profile has no issuer label: %s", name)
			}
			if profile.IssuerLabel != wildcardIssuer && !issuers[profile.IssuerLabel] {
				return errors.Errorf("%q issuer not found for %q profile", profile.IssuerLabel, name)
			}
		}
	}

	return nil
}

// Usages parses the list of key uses in the profile, translating them
// to a list of X.509 key usages and extended key usages.
// The unknown uses are collected into a slice that is also returned.
func (p *CertProfile) Usages() (ku x509.KeyUsage, eku []x509.ExtKeyUsage, unk []string) {
	for _, keyUse := range p.Usage {
		if kuse, ok := oid.KeyUsage[keyUse]; ok {
			ku |= kuse
		} else if ekuse, ok := oid.ExtKeyUsage[keyUse]; ok {
			eku = append(eku, ekuse)
		} else {
			unk = append(unk, keyUse)
		}
	}
	return
}
