package authority

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/effective-security/xpki/v2/testca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSignRequestExtensionAllowList verifies that a SignRequest supplies only
// the extensions that the profile lists: an empty list allows none, also of
// those the issuer writes from the profile.
func TestSignRequestExtensionAllowList(t *testing.T) {
	t.Parallel()
	other := csr.OID{1, 2, 3, 5}
	for _, ext := range []csr.X509Extension{
		{ID: csr.OID(customOID), Value: "hex:0500"},
		{ID: csr.OID(oid.ExtensionKeyUsage), Critical: true, Value: "hex:03020186"},
		{ID: csr.OID(oid.ExtensionExtendedKeyUsage), Value: "hex:300a06082b06010505070309"},
		{ID: csr.OID(oid.ExtensionSubjectAltName), Value: "hex:3003820161"},
	} {
		for _, tc := range []struct {
			name    string
			allowed []csr.OID
			refused bool
		}{
			{name: "nil list", refused: true},
			{name: "empty list", allowed: []csr.OID{}, refused: true},
			{name: "other listed", allowed: []csr.OID{other}, refused: true},
			{name: "listed", allowed: []csr.OID{other, ext.ID}},
		} {
			t.Run(ext.ID.String()+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				issuer, entity := ocspTestIssuer(t)
				profile := serverProfile()
				profile.AllowedExtensions = tc.allowed
				assert.Equal(t, !tc.refused, profile.IsAllowedExtention(ext.ID))
				issuer.AddProfile("default", profile)

				crt, _, err := issuer.Sign(t.Context(), csr.SignRequest{
					Request:    policyCSR(t, entity.PrivateKey, nil),
					Extensions: []csr.X509Extension{ext},
				})
				if tc.refused {
					require.EqualError(t, err, "extension not allowed: "+ext.ID.String())
					assert.ErrorIs(t, err, csr.ErrInvalidRequest)
					assert.Nil(t, crt)
					return
				}
				require.NoError(t, err)
				assertUniqueExtensions(t, crt)
				want, err := ext.GetValue()
				require.NoError(t, err)
				assert.Equal(t, want, []byte(certutil.FindExtensionValue(crt.Extensions, pkixID(ext.ID))))
			})
		}
	}
}

func TestProfileValidateExpiry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		expiry, shortest time.Duration
		want             string
	}{
		{name: "no expiry", want: "no expiry set"},
		{name: "negative expiry", expiry: -time.Hour, want: "invalid expiry: -1h0m0s"},
		{name: "negative min_expiry", expiry: time.Hour, shortest: -time.Minute, want: "invalid min_expiry: -1m0s"},
		{name: "min_expiry over expiry", expiry: time.Hour, shortest: time.Hour + time.Second, want: "min_expiry 1h0m1s exceeds expiry 1h0m0s"},
		{name: "expiry under a second", expiry: time.Second / 2, want: "invalid expiry: 500ms"},
		{
			name:     "no whole second between the two",
			expiry:   time.Hour + time.Second/2,
			shortest: time.Hour + time.Second/2,
			want:     "min_expiry 1h0m0.5s exceeds expiry 1h0m0s",
		},
		{name: "a whole second between the two", expiry: time.Hour + time.Second/2, shortest: time.Hour - time.Second/2},
		{name: "no min_expiry", expiry: time.Hour},
		{name: "min_expiry", expiry: time.Hour, shortest: time.Minute},
		{name: "min_expiry equal to expiry", expiry: time.Hour, shortest: time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			profile := serverProfile()
			profile.Expiry = csr.Duration(tc.expiry)
			profile.MinExpiry = csr.Duration(tc.shortest)
			err := profile.Validate()
			if tc.want != "" {
				require.EqualError(t, err, tc.want)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestParseConfigMinExpiry reads the setting, and checks it, in each format.
func TestParseConfigMinExpiry(t *testing.T) {
	t.Parallel()
	for name, data := range map[string]string{
		"c.yaml": "profiles:\n  p:\n    expiry: 1h\n    min_expiry: %s\n    usages: [digital signature]\n",
		"c.json": `{"profiles":{"p":{"expiry":"1h","min_expiry":"%s","usages":["digital signature"]}}}`,
		"c.toml": "[profiles.p]\nexpiry = '1h'\nmin_expiry = '%s'\nusages = ['digital signature']\n",
	} {
		cfg, err := ParseConfig(name, fmt.Appendf(nil, data, "10m"), nil)
		require.NoError(t, err, name)
		assert.Equal(t, 10*time.Minute, cfg.Profiles["p"].MinExpiry.TimeDuration(), name)

		_, err = ParseConfig(name, fmt.Appendf(nil, data, "2h"), nil)
		require.ErrorContains(t, err, "min_expiry 2h0m0s exceeds expiry 1h0m0s", name)
	}
}

// TestValidityWindowLimits has the validity that is refused besides the
// profile envelope: one that is over, and one of a profile whose limits no
// validity fits.
func TestValidityWindowLimits(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	// a certificate has whole seconds
	const part = time.Second / 2
	for _, tc := range []struct {
		name string
		// now is added to the time of the test
		now                        time.Duration
		expiry, shortest, backdate time.Duration
		nb, na                     time.Time
		wantNB, wantNA             time.Time
		want                       string
		// request is whether the request causes the error
		request bool
	}{
		{
			name:    "NotAfter in the past",
			expiry:  time.Hour,
			na:      now.Add(-time.Minute),
			want:    "invalid validity: NotAfter 2026-09-24T11:59:00Z has passed",
			request: true,
		},
		{
			name:    "NotAfter now",
			expiry:  time.Hour,
			na:      now,
			want:    "invalid validity: NotAfter 2026-09-24T12:00:00Z has passed",
			request: true,
		},
		{
			name:     "expiry of the profile within its backdate",
			expiry:   time.Minute,
			backdate: 10 * time.Minute,
			want:     "invalid validity: NotAfter 2026-09-24T11:51:00Z has passed",
		},
		{
			name:   "negative expiry has no unlimited NotAfter",
			expiry: -time.Hour,
			na:     now.Add(1000 * time.Hour),
			want:   "invalid expiry: -1h0m0s",
		},
		{
			name:     "requested min_expiry",
			expiry:   time.Hour,
			shortest: 10 * time.Minute,
			nb:       now,
			na:       now.Add(10 * time.Minute),
			wantNB:   now,
			wantNA:   now.Add(10 * time.Minute),
		},
		{
			name:    "NotAfter later in the second of now",
			now:     part,
			expiry:  time.Hour,
			na:      now.Add(part + part/2),
			want:    "invalid validity: NotAfter 2026-09-24T12:00:00Z has passed",
			request: true,
		},
		{
			name:    "both in one second",
			expiry:  time.Hour,
			nb:      now.Add(time.Minute + part/2),
			na:      now.Add(time.Minute + part),
			want:    "invalid validity: NotAfter 2026-09-24T12:01:00Z is not after NotBefore 2026-09-24T12:01:00Z",
			request: true,
		},
		{
			name:     "earliest NotBefore of a backdate with a part of a second",
			expiry:   time.Hour,
			backdate: 10*time.Minute + part,
			nb:       now.Add(-10*time.Minute - time.Second),
			wantNB:   now.Add(-10*time.Minute - time.Second),
			wantNA:   now.Add(50*time.Minute - time.Second),
		},
		{
			name:   "default end of a NotBefore and an expiry with parts of a second",
			expiry: time.Hour + part,
			nb:     now.Add(part + part/2),
			wantNB: now,
			wantNA: now.Add(time.Hour),
		},
		{
			name:     "default validity of a backdate and an expiry with parts of a second",
			expiry:   time.Hour + part,
			backdate: 10*time.Minute + part,
			wantNB:   now.Add(-10*time.Minute - time.Second),
			wantNA:   now.Add(50*time.Minute - time.Second),
		},
		{
			name:     "negative min_expiry",
			expiry:   time.Hour,
			shortest: -time.Minute,
			na:       now.Add(time.Minute),
			want:     "invalid min_expiry: -1m0s",
		},
		{
			name:     "min_expiry over expiry",
			expiry:   time.Minute,
			shortest: time.Hour,
			nb:       now,
			na:       now.Add(time.Minute),
			want:     "min_expiry 1h0m0s exceeds expiry 1m0s",
		},
		{
			name:     "min_expiry without expiry",
			shortest: time.Minute,
			na:       now.Add(time.Hour),
			wantNB:   now.Add(-defaultBackdate),
			wantNA:   now.Add(time.Hour),
		},
		{
			name:     "NotBefore ends the default validity in the past",
			now:      45 * time.Second,
			expiry:   5*time.Minute + 30*time.Second,
			backdate: 5 * time.Minute,
			nb:       now.Add(-5 * time.Minute),
			want:     "invalid validity: NotAfter 2026-09-24T12:00:30Z has passed",
			request:  true,
		},
		{
			name:     "default with min_expiry",
			expiry:   time.Hour,
			shortest: time.Hour,
			wantNB:   now.Add(-defaultBackdate),
			wantNA:   now.Add(time.Hour - defaultBackdate),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			nb, na, err := validityWindow(&CertProfile{
				Expiry:    csr.Duration(tc.expiry),
				MinExpiry: csr.Duration(tc.shortest),
				Backdate:  csr.Duration(tc.backdate),
			}, now.Add(tc.now), tc.nb, tc.na)
			if tc.want == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.wantNB, nb)
				assert.Equal(t, tc.wantNA, na)
				return
			}
			require.EqualError(t, err, tc.want)
			assert.Equal(t, tc.request, errors.Is(err, csr.ErrInvalidRequest))
		})
	}
}

// TestMinExpiry has the whole path of a request: a validity under min_expiry is
// the request's, unless the issuer ends too soon for any request.
func TestMinExpiry(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name     string
		caEnds   time.Duration
		shortest time.Duration
		nb, na   time.Time
		want     string
		request  bool
	}{
		{
			name:     "requested",
			caEnds:   24 * time.Hour,
			shortest: time.Hour,
			nb:       now,
			na:       now.Add(time.Hour - time.Second),
			want:     "validity 59m59s is shorter than profile min_expiry 1h0m0s",
			request:  true,
		},
		{
			name:     "a part of a second too short",
			caEnds:   24 * time.Hour,
			shortest: time.Hour + time.Second/2,
			nb:       now,
			na:       now.Add(time.Hour + time.Second/2),
			want:     "validity 1h0m0s is shorter than profile min_expiry 1h0m0.5s",
			request:  true,
		},
		{
			name:     "enough",
			caEnds:   24 * time.Hour,
			shortest: time.Hour,
			nb:       now,
			na:       now.Add(time.Hour),
		},
		{
			name:     "requested up to the end of an issuer that ends too soon",
			caEnds:   10 * time.Minute,
			shortest: time.Hour,
			nb:       now,
			na:       now.Add(10 * time.Minute),
			want:     "validity 10m0s is shorter than profile min_expiry 1h0m0s",
		},
		{
			name:     "requested before the end of an issuer that ends too soon",
			caEnds:   10 * time.Minute,
			shortest: time.Hour,
			nb:       now,
			na:       now.Add(5 * time.Minute),
			want:     "validity 5m0s is shorter than profile min_expiry 1h0m0s",
		},
		{
			name:     "requested an end that has passed of an issuer that ends too soon",
			caEnds:   10 * time.Minute,
			shortest: time.Hour,
			na:       now.Add(-time.Minute),
			want:     "invalid validity: NotAfter " + now.Add(-time.Minute).Format(time.RFC3339) + " has passed",
		},
		{
			name:     "requested an end that has passed",
			caEnds:   24 * time.Hour,
			shortest: time.Hour,
			na:       now.Add(-time.Minute),
			want:     "invalid validity: NotAfter " + now.Add(-time.Minute).Format(time.RFC3339) + " has passed",
			request:  true,
		},
		{
			name:     "requested over the expiry of an issuer that ends too soon",
			caEnds:   10 * time.Minute,
			shortest: time.Hour,
			nb:       now,
			na:       now.Add(3 * time.Hour),
			want:     "validity 3h0m0s exceeds profile expiry 2h0m0s",
		},
		{
			name:     "requested too early of an issuer that ends too soon",
			caEnds:   10 * time.Minute,
			shortest: time.Hour,
			nb:       now.Add(-time.Hour),
			want:     "NotBefore " + now.Add(-time.Hour).Format(time.RFC3339) + " is earlier than allowed",
		},
		{
			name:   "requested an end that has passed of an expired issuer",
			caEnds: -time.Second,
			na:     now.Add(-time.Minute),
			want:   "invalid validity: NotAfter " + now.Add(-time.Minute).Format(time.RFC3339) + " has passed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issuer, entity := ocspTestIssuer(t)
			ends := *issuer.bundle.Cert
			ends.NotAfter = now.Add(tc.caEnds)
			issuer.bundle.Cert = &ends
			profile := serverProfile()
			profile.Expiry = csr.Duration(2 * time.Hour)
			profile.MinExpiry = csr.Duration(tc.shortest)
			require.NoError(t, profile.Validate())
			issuer.AddProfile("default", profile)

			req := csr.SignRequest{
				Request:   policyCSR(t, entity.PrivateKey, nil),
				NotBefore: tc.nb,
				NotAfter:  tc.na,
			}
			crt, _, err := issuer.Sign(t.Context(), req)
			_, previewErr := issuer.Preview(req)
			if tc.want == "" {
				require.NoError(t, err)
				require.NoError(t, previewErr)
				assert.Equal(t, tc.nb, crt.NotBefore)
				assert.Equal(t, tc.na, crt.NotAfter)
				return
			}
			for _, err := range []error{err, previewErr} {
				require.ErrorContains(t, err, tc.want)
				assert.Equal(t, tc.request, errors.Is(err, csr.ErrInvalidRequest))
			}
		})
	}
}

// TestMinExpiryOfRoot: a root has no issuer that ends, so a validity that is
// too short is the request's.
func TestMinExpiryOfRoot(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	_, err := (&Issuer{}).parentOf(&x509.Certificate{
		IsCA:      true,
		NotBefore: now,
		NotAfter:  now.Add(time.Minute),
	}, &CertProfile{MinExpiry: csr.Duration(time.Hour)}, now, true)
	require.EqualError(t, err, "validity 1m0s is shorter than profile min_expiry 1h0m0s")
	assert.ErrorIs(t, err, csr.ErrInvalidRequest)
}

// TestParentOfValidityEnded: a validity that ends after validityWindow checked it
// is refused, also when the end of the issuer does not shorten it.
func TestParentOfValidityEnded(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	ended := now.Add(-time.Second)
	passed := "invalid validity: NotAfter " + ended.Format(time.RFC3339) + " has passed"
	for _, tc := range []struct {
		name string
		// caEnds is zero for a root
		caEnds  time.Time
		want    string
		request bool
	}{
		{name: "the issuer is valid", caEnds: now.Add(time.Hour), want: passed, request: true},
		{name: "root", want: passed, request: true},
		{
			name:   "with the issuer",
			caEnds: ended,
			want:   "issuer certificate expired on " + ended.Format(time.RFC3339),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issuer := &Issuer{}
			if !tc.caEnds.IsZero() {
				issuer, _ = ocspTestIssuer(t)
				ends := *issuer.bundle.Cert
				ends.NotAfter = tc.caEnds
				issuer.bundle.Cert = &ends
			}
			template := &x509.Certificate{
				IsCA:      true,
				NotBefore: now.Add(-time.Minute),
				NotAfter:  ended,
			}
			profile := &CertProfile{Expiry: csr.Duration(time.Hour)}
			_, err := issuer.parentOf(template, profile, now, true)
			require.EqualError(t, err, tc.want)
			assert.Equal(t, tc.request, errors.Is(err, csr.ErrInvalidRequest))

			// the time is the one of the caller, which may have checked it
			// already, as PreparedCertificate.Sign does
			_, err = issuer.parentOf(template, profile, ended.Add(-time.Nanosecond), true)
			require.NoError(t, err)
		})
	}
}

// TestParentOfDefaultEnded: the default validity of a profile whose expiry is
// about its backdate ends while the certificate is made. That is never the error
// of a request without times, also when the next minute has another default.
func TestParentOfDefaultEnded(t *testing.T) {
	t.Parallel()
	minute := time.Now().UTC().Truncate(time.Minute)
	issuer, _ := ocspTestIssuer(t)
	for _, left := range []time.Duration{10 * time.Second, 30 * time.Second} {
		profile := &CertProfile{Expiry: csr.Duration(defaultBackdate + left)}
		nb, na, err := validityWindow(profile, minute.Add(left-time.Second), time.Time{}, time.Time{})
		require.NoError(t, err)
		require.Equal(t, minute.Add(left), na)

		for _, ca := range []*Issuer{issuer, {}} {
			for _, requested := range []bool{false, true} {
				_, err = ca.parentOf(&x509.Certificate{IsCA: true, NotBefore: nb, NotAfter: na}, profile, na, requested)
				require.EqualError(t, err, "invalid validity: NotAfter "+na.Format(time.RFC3339)+" has passed")
				assert.Equal(t, requested, errors.Is(err, csr.ErrInvalidRequest))
			}
		}
	}
}

// TestParentOfCappedValidity verifies what is left of a validity that ends
// with the issuer: not less than min_expiry, and not over.
func TestParentOfCappedValidity(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name     string
		caEnds   time.Duration
		nb       time.Duration
		shortest time.Duration
		want     string
		request  bool
	}{
		{name: "no min_expiry", caEnds: time.Minute},
		{name: "enough is left", caEnds: 2 * time.Hour, shortest: time.Hour},
		{
			name:     "the issuer ends too soon",
			caEnds:   time.Minute,
			shortest: time.Hour,
			want:     "validity 1m0s, which ends with the issuer, is shorter than profile min_expiry 1h0m0s",
		},
		{
			name:     "an earlier NotBefore is enough",
			caEnds:   3 * time.Hour,
			nb:       150 * time.Minute,
			shortest: time.Hour,
			want:     "validity 30m0s, which ends with the issuer, is shorter than profile min_expiry 1h0m0s",
			request:  true,
		},
		{
			name:     "the backdate is enough",
			caEnds:   58 * time.Minute,
			shortest: time.Hour,
			want:     "validity 58m0s, which ends with the issuer, is shorter than profile min_expiry 1h0m0s",
			request:  true,
		},
		{
			name:   "the issuer expired before NotBefore",
			caEnds: -10 * time.Minute,
			nb:     -5 * time.Minute,
			want: "certificate NotBefore " + now.Add(-5*time.Minute).Format(time.RFC3339) +
				" is not before issuer NotAfter " + now.Add(-10*time.Minute).Format(time.RFC3339),
		},
		{
			name:   "NotBefore after the end of the issuer",
			caEnds: time.Minute,
			nb:     2 * time.Minute,
			want: "certificate NotBefore " + now.Add(2*time.Minute).Format(time.RFC3339) +
				" is not before issuer NotAfter " + now.Add(time.Minute).Format(time.RFC3339),
			request: true,
		},
		{
			name:     "NotBefore after the end of an issuer that ends too soon",
			caEnds:   time.Minute,
			nb:       2 * time.Minute,
			shortest: time.Hour,
			want: "certificate NotBefore " + now.Add(2*time.Minute).Format(time.RFC3339) +
				" is not before issuer NotAfter " + now.Add(time.Minute).Format(time.RFC3339),
		},
		{
			name:   "the issuer expired after NotBefore",
			caEnds: -time.Minute,
			nb:     -5 * time.Minute,
			want:   "issuer certificate expired on " + now.Add(-time.Minute).Format(time.RFC3339),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ca := &Issuer{bundle: &certutil.Bundle{Cert: &x509.Certificate{NotAfter: now.Add(tc.caEnds)}}}
			template := &x509.Certificate{
				NotBefore: now.Add(tc.nb),
				NotAfter:  now.Add(1000 * time.Hour),
			}
			_, err := ca.parentOf(template, &CertProfile{MinExpiry: csr.Duration(tc.shortest)}, now, true)
			if tc.want == "" {
				require.NoError(t, err)
				assert.Equal(t, now.Add(tc.caEnds), template.NotAfter)
				return
			}
			require.EqualError(t, err, tc.want)
			assert.Equal(t, tc.request, errors.Is(err, csr.ErrInvalidRequest))
		})
	}
}

// TestParentOfRepeated: Prepare and PreparedCertificate.Sign call parentOf for
// one template, so the second answer is the first, and a refused template is
// not changed.
func TestParentOfRepeated(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Minute)
	ends := now.Add(time.Hour)
	ca := &Issuer{bundle: &certutil.Bundle{Cert: &x509.Certificate{NotAfter: ends}}}
	for _, tc := range []struct {
		name     string
		nb       time.Time
		na       time.Time
		shortest time.Duration
		want     string
	}{
		{name: "capped", nb: now, na: ends.Add(time.Hour)},
		{
			name: "NotBefore at the end of the issuer",
			nb:   ends,
			na:   ends.Add(time.Hour),
			want: "certificate NotBefore " + ends.Format(time.RFC3339) +
				" is not before issuer NotAfter " + ends.Format(time.RFC3339),
		},
		{
			name: "empty validity",
			nb:   ends,
			na:   ends,
			want: "invalid validity: NotAfter " + ends.Format(time.RFC3339) +
				" is not after NotBefore " + ends.Format(time.RFC3339),
		},
		{
			name:     "under min_expiry",
			nb:       now.Add(time.Minute),
			na:       ends.Add(time.Hour),
			shortest: time.Hour,
			want:     "validity 59m0s, which ends with the issuer, is shorter than profile min_expiry 1h0m0s",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			template := &x509.Certificate{NotBefore: tc.nb, NotAfter: tc.na}
			profile := &CertProfile{MinExpiry: csr.Duration(tc.shortest)}
			for range 2 {
				_, err := ca.parentOf(template, profile, now, true)
				if tc.want == "" {
					require.NoError(t, err)
					assert.Equal(t, ends, template.NotAfter)
					continue
				}
				require.EqualError(t, err, tc.want)
				assert.ErrorIs(t, err, csr.ErrInvalidRequest)
				assert.Equal(t, tc.na, template.NotAfter)
			}
		})
	}
}

// TestMinExpiryDefaultTimes: a request without times never causes the error,
// in both halves of a minute, which round its NotBefore down or up.
func TestMinExpiryDefaultTimes(t *testing.T) {
	t.Parallel()
	for _, second := range []time.Duration{15 * time.Second, 45 * time.Second} {
		t.Run(second.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				issuer, entity := ocspTestIssuer(t)
				minute := time.Now().UTC().Truncate(time.Minute).Add(time.Minute)
				ends := *issuer.bundle.Cert
				issuer.bundle.Cert = &ends
				profile := serverProfile()
				profile.Expiry = csr.Duration(2 * time.Hour)
				profile.MinExpiry = csr.Duration(time.Hour)
				issuer.AddProfile("default", profile)
				time.Sleep(time.Until(minute.Add(second)))

				req := csr.SignRequest{Request: policyCSR(t, entity.PrivateKey, nil)}
				notBefore := time.Now().UTC().Round(time.Minute).Add(-defaultBackdate)
				ends.NotAfter = notBefore.Add(time.Hour)
				crt, err := issuer.Preview(req)
				require.NoError(t, err)
				assert.Equal(t, notBefore, crt.NotBefore)
				assert.Equal(t, ends.NotAfter, crt.NotAfter)

				ends.NotAfter = notBefore.Add(time.Hour - time.Second)
				_, err = issuer.Preview(req)
				require.EqualError(t, err, "validity 59m59s, which ends with the issuer, is shorter than profile min_expiry 1h0m0s")
				assert.NotErrorIs(t, err, csr.ErrInvalidRequest)

				// the earliest NotBefore that is allowed still works, so a
				// request with times can be corrected
				if second > 30*time.Second {
					ends.NotAfter = notBefore.Add(time.Hour - time.Second)
					early := req
					early.NotBefore = notBefore.Add(-time.Minute)
					_, err = issuer.Preview(early)
					require.NoError(t, err)
					early.NotAfter = early.NotBefore.Add(3 * time.Hour)
					_, err = issuer.Preview(early)
					require.ErrorContains(t, err, "validity 3h0m0s exceeds profile expiry 2h0m0s")
					assert.ErrorIs(t, err, csr.ErrInvalidRequest)
				}

				// a later NotBefore is the request's choice
				ends.NotAfter = notBefore.Add(time.Hour)
				req.NotBefore = notBefore.Add(time.Second)
				_, err = issuer.Preview(req)
				require.ErrorIs(t, err, csr.ErrInvalidRequest)
			})
		})
	}
}

// TestParseConfigOmitDisabledExtensions: a file with the setting that is gone
// still loads, and the profile's list is the rule.
func TestParseConfigOmitDisabledExtensions(t *testing.T) {
	t.Parallel()
	for name, data := range map[string]string{
		"c.yaml": "authority:\n  issuers:\n    - label: ca\n      omit_disabled_extensions: true\n" +
			"profiles:\n  p:\n    expiry: 1h\n    usages: [digital signature]\n",
		"c.json": `{"authority":{"issuers":[{"label":"ca","omit_disabled_extensions":true}]},` +
			`"profiles":{"p":{"expiry":"1h","usages":["digital signature"]}}}`,
		"c.toml": "[[authority.issuers]]\nlabel = 'ca'\nomit_disabled_extensions = true\n" +
			"[profiles.p]\nexpiry = '1h'\nusages = ['digital signature']\n",
	} {
		cfg, err := ParseConfig(name, []byte(data), nil)
		require.NoError(t, err, name)
		require.Len(t, cfg.Authority.Issuers, 1, name)
		assert.Equal(t, "ca", cfg.Authority.Issuers[0].Label, name)
		assert.False(t, cfg.Profiles["p"].IsAllowedExtention(csr.OID{1, 2, 3, 4}), name)
	}
}

// TestDelegatedOCSPProfileMinExpiry: the certificate of a responder ends with
// its issuer, so a minimum would stop the OCSP of an issuer that ends soon.
func TestDelegatedOCSPProfileMinExpiry(t *testing.T) {
	t.Parallel()
	profile := &CertProfile{
		Expiry:      csr.Duration(24 * time.Hour),
		Usage:       []string{"digital signature", "ocsp signing"},
		OCSPNoCheck: true,
	}
	aia := &AIAConfig{DelegatedOCSPProfile: "ocsp"}
	require.NoError(t, validateDelegatedOCSPProfile(profile, "ocsp", aia, time.Hour))
	profile.MinExpiry = csr.Duration(time.Minute)
	require.EqualError(t, validateDelegatedOCSPProfile(profile, "ocsp", aia, time.Hour),
		`delegated_ocsp_profile "ocsp" must not set min_expiry: a responder certificate ends with its issuer`)

	_, entity := ocspTestIssuer(t)
	_, err := CreateIssuer(&IssuerConfig{
		Label:    "ocsp-min-expiry",
		AIA:      aia,
		Profiles: map[string]*CertProfile{"ocsp": profile},
	}, testca.ToPEM(entity.Certificate), nil, nil, entity.PrivateKey)
	require.ErrorContains(t, err, "must not set min_expiry")
}

// TestGenCertExtensionAllowList: the extensions of GenCert go by the list too.
func TestGenCertExtensionAllowList(t *testing.T) {
	t.Parallel()
	id := csr.OID{1, 2, 3, 4}
	for _, listed := range []bool{false, true} {
		issuer, _ := ocspTestIssuer(t)
		profile := serverProfile()
		if listed {
			profile.AllowedExtensions = []csr.OID{id}
		}
		issuer.AddProfile("default", profile)
		keys := inmemcrypto.NewProvider()
		dir := t.TempDir()
		crt, _, err := issuer.GenCert(t.Context(), keys, &csr.CertificateRequest{
			CommonName: "localhost",
			KeyRequest: csr.NewKeyRequest(keys, "gencert", "ECDSA", 256, csr.SigningKey),
			Extensions: []csr.X509Extension{{ID: id, Value: "hex:0500"}},
		}, "default", filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
		if !listed {
			require.ErrorContains(t, err, "extension not allowed: 1.2.3.4")
			assert.ErrorIs(t, err, csr.ErrInvalidRequest)
			continue
		}
		require.NoError(t, err)
		assert.Contains(t, extensionsList(crt), id.String())
	}
}

// pkixID returns the identifier in the type of crypto/x509.
func pkixID(id csr.OID) (res []int) {
	return pkix.Extension{Id: []int(id)}.Id
}
