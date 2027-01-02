package authority_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hookSigner counts the signatures of a signer. A hook runs before each
// one, and its error is the one of the signature.
type hookSigner struct {
	crypto.Signer
	calls atomic.Int32
	hook  func(call int32) error
}

// Sign runs the hook and signs.
func (s *hookSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	call := s.calls.Add(1)
	if s.hook != nil {
		if err := s.hook(call); err != nil {
			return nil, err
		}
	}
	return s.Signer.Sign(random, digest, opts)
}

// prepareIssuer returns an issuer whose signatures run hook, and a CSR.
func prepareIssuer(t testing.TB, algo string, size int, profiles map[string]*authority.CertProfile, hook func(call int32) error) (*authority.Issuer, *hookSigner, string) {
	t.Helper()
	rootPEM, key := newRootWithKey(t, algo, size)
	signer := &hookSigner{
		Signer: key,
		hook:   hook,
	}
	issuer, err := authority.CreateIssuer(&authority.IssuerConfig{
		Label: "CA",
		AIA: &authority.AIAConfig{
			AiaURL:  "http://ca/cert/${ISSUER_ID}",
			OcspURL: "http://ca/ocsp",
			CrlURL:  "http://ca/crl/:ISSUER_ID",
		},
		Profiles: profiles,
	}, rootPEM, nil, nil, signer)
	require.NoError(t, err)
	return issuer, signer, csrFor(t, key)
}

func TestIssuerPrepare(t *testing.T) {
	t.Parallel()

	for _, key := range []struct {
		algo string
		size int
	}{
		{csr.AlgoRSA, 2048},
		{csr.AlgoECDSA, csr.CurveP256},
		{csr.AlgoECDSA, csr.CurveP384},
		{csr.AlgoMLDSA, csr.MLDSA65},
	} {
		t.Run(csr.SigAlgo(key.algo, key.size).String(), func(t *testing.T) {
			t.Parallel()
			issuer, signer, request := prepareIssuer(t, key.algo, key.size, previewProfiles(t), nil)

			for name, req := range map[string]csr.SignRequest{
				"default profile": {
					Request: request,
				},
				"subject, SAN and extension of the request": {
					Request: request,
					Profile: "full",
					SAN:     []string{"other.example.com", "10.0.0.1"},
					Subject: &csr.X509Subject{
						CommonName: "other",
					},
					Extensions: []csr.X509Extension{
						{ID: csr.OID{1, 2, 3, 5}, Value: "hex:0500"},
					},
				},
				"CA": {
					Request: request,
					Profile: "ca",
				},
				"capped validity": {
					Request: request,
					Profile: "long",
				},
			} {
				before := signer.calls.Load()
				prepared, err := issuer.Prepare(req)
				require.NoError(t, err, name)
				unsigned := prepared.Certificate()
				require.NotNil(t, unsigned, name)
				assert.Empty(t, unsigned.Signature, name)
				assert.Equal(t, before, signer.calls.Load(), "%s: the CA key signed", name)

				crt, crtPEM, err := prepared.Sign(t.Context())
				require.NoError(t, err, name)
				assert.Equal(t, unsigned.RawTBSCertificate, crt.RawTBSCertificate, name)
				require.NoError(t, crt.CheckSignatureFrom(issuer.Bundle().Cert), name)
				block, rest := pem.Decode(crtPEM)
				require.NotNil(t, block, name)
				assert.Empty(t, rest, name)
				assert.Equal(t, crt.Raw, block.Bytes, name)

				// one that Sign makes of the request differs in what Sign
				// makes anew only
				other, _, err := issuer.Sign(t.Context(), req)
				require.NoError(t, err, name)
				assertPreview(t, other, unsigned)
			}
		})
	}
}

func TestIssuerPrepareRefusesAsSign(t *testing.T) {
	t.Parallel()
	issuer, _, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), nil)

	for name, req := range map[string]csr.SignRequest{
		"profile": {Request: request, Profile: "missing"},
		"CSR":     {Request: "not a CSR"},
		"name":    {Request: request, Profile: "names"},
		"SAN":     {Request: request, SAN: []string{"not valid"}},
	} {
		_, _, want := issuer.Sign(t.Context(), req)
		require.ErrorIs(t, want, csr.ErrInvalidRequest, name)
		prepared, err := issuer.Prepare(req)
		require.EqualError(t, err, want.Error(), name)
		require.ErrorIs(t, err, csr.ErrInvalidRequest, name)
		assert.Nil(t, prepared, name)
	}
}

// What the caller does with its request, or with the certificate it got,
// does not change what is signed.
func TestPreparedCertificateOwnsRequest(t *testing.T) {
	t.Parallel()
	issuer, _, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), nil)

	req := csr.SignRequest{
		Request: request,
		Profile: "full",
		SAN:     []string{"other.example.com"},
		Subject: &csr.X509Subject{
			CommonName: "other",
			Names: []csr.X509Name{
				{Organization: "Example"},
			},
		},
		Extensions: []csr.X509Extension{
			{ID: csr.OID{1, 2, 3, 5}, Value: "hex:0500"},
		},
	}
	prepared, err := issuer.Prepare(req)
	require.NoError(t, err)
	want := append([]byte(nil), prepared.Certificate().RawTBSCertificate...)

	req.SAN[0] = "changed.example.com"
	req.Subject.CommonName = "changed"
	req.Subject.Names[0].Organization = "Changed"
	req.Extensions[0].ID[3] = 6
	req.Extensions[0].Value = "hex:0101ff"
	given := prepared.Certificate()
	given.Subject.CommonName = "changed"
	given.SerialNumber.SetInt64(1)
	given.ExtraExtensions = nil
	clear(given.Raw)

	crt, _, err := prepared.Sign(t.Context())
	require.NoError(t, err)
	assert.Equal(t, want, crt.RawTBSCertificate)
}

// bufferContent is the value of an extension that gives its own buffer away.
type bufferContent []byte

// MarshalDER returns the buffer and not a copy.
func (c *bufferContent) MarshalDER() ([]byte, error) {
	return *c, nil
}

// UnmarshalDER keeps a copy of the value.
func (c *bufferContent) UnmarshalDER(der []byte) error {
	*c = append((*c)[:0], der...)
	return nil
}

func TestPreparedCertificateOwnsExtensionContent(t *testing.T) {
	t.Parallel()
	issuer, _, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), nil)

	content := bufferContent{0x04, 0x01, 0x01}
	prepared, err := issuer.Prepare(csr.SignRequest{
		Request: request,
		Profile: "full",
		Extensions: []csr.X509Extension{
			csr.NewExtension(asn1.ObjectIdentifier{1, 2, 3, 5}, false, &content),
		},
	})
	require.NoError(t, err)

	content[2] = 0xff
	crt, _, err := prepared.Sign(t.Context())
	require.NoError(t, err)
	assert.Equal(t, prepared.Certificate().RawTBSCertificate, crt.RawTBSCertificate)
}

// A copy of the value is the same certificate, with the same serial number.
func TestPreparedCertificateCopySignsOnce(t *testing.T) {
	t.Parallel()
	issuer, signer, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), nil)
	prepared, err := issuer.Prepare(csr.SignRequest{Request: request})
	require.NoError(t, err)
	other := *prepared

	_, _, err = prepared.Sign(t.Context())
	require.NoError(t, err)
	_, _, err = other.Sign(t.Context())
	require.ErrorIs(t, err, authority.ErrPreparedSigned)
	assert.Equal(t, int32(1), signer.calls.Load())
}

func TestPreparedCertificateSignsOnce(t *testing.T) {
	t.Parallel()
	issuer, signer, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), nil)
	prepared, err := issuer.Prepare(csr.SignRequest{Request: request})
	require.NoError(t, err)

	const callers = 8
	var wg sync.WaitGroup
	var signed atomic.Int32
	start := make(chan struct{})
	for range callers {
		wg.Go(func() {
			<-start
			crt, crtPEM, err := prepared.Sign(t.Context())
			if err == nil {
				signed.Add(1)
				assert.NotNil(t, crt)
				return
			}
			assert.ErrorIs(t, err, authority.ErrPreparedSigned)
			assert.NotErrorIs(t, err, csr.ErrInvalidRequest)
			assert.Nil(t, crt)
			assert.Nil(t, crtPEM)
		})
	}
	close(start)
	wg.Wait()
	assert.Equal(t, int32(1), signed.Load())
	assert.Equal(t, int32(1), signer.calls.Load())
}

// A signature that failed gave no certificate, so the same one may be signed
// again.
func TestPreparedCertificateRetry(t *testing.T) {
	t.Parallel()
	errKey := errors.New("key is not available")
	issuer, signer, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), func(call int32) error {
		if call == 1 {
			return errKey
		}
		return nil
	})
	prepared, err := issuer.Prepare(csr.SignRequest{Request: request})
	require.NoError(t, err)

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = prepared.Sign(cancelled)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(0), signer.calls.Load(), "the CA key signed with a cancelled context")

	_, _, err = prepared.Sign(t.Context())
	require.ErrorIs(t, err, errKey)
	assert.NotErrorIs(t, err, csr.ErrInvalidRequest)

	crt, _, err := prepared.Sign(t.Context())
	require.NoError(t, err)
	assert.Equal(t, prepared.Certificate().RawTBSCertificate, crt.RawTBSCertificate)
	assert.Equal(t, int32(2), signer.calls.Load())
}

func TestPreparedCertificateExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		issuer, signer, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), nil)
		req := csr.SignRequest{Request: request}
		last, err := issuer.Prepare(req)
		require.NoError(t, err)
		late, err := issuer.Prepare(req)
		require.NoError(t, err)

		time.Sleep(authority.MaxPreparedAge)
		_, _, err = last.Sign(t.Context())
		require.NoError(t, err)

		time.Sleep(time.Nanosecond)
		crt, crtPEM, err := late.Sign(t.Context())
		require.ErrorIs(t, err, authority.ErrPreparedExpired)
		assert.NotErrorIs(t, err, csr.ErrInvalidRequest)
		assert.Nil(t, crt)
		assert.Nil(t, crtPEM)
		assert.Equal(t, int32(1), signer.calls.Load())
	})
}

// A certificate whose validity ends before MaxPreparedAge is not signed once it
// is over, whether the request or the end of the issuer set it.
func TestPreparedCertificateValidityEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const left = 10 * time.Second
		issuer, signer, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), nil)
		requested := csr.SignRequest{Request: request, NotAfter: time.Now().Add(left)}
		inTime, err := issuer.Prepare(requested)
		require.NoError(t, err)
		late, err := issuer.Prepare(requested)
		require.NoError(t, err)

		time.Sleep(left - time.Second)
		_, _, err = inTime.Sign(t.Context())
		require.NoError(t, err)

		time.Sleep(time.Second)
		crt, _, err := late.Sign(t.Context())
		require.ErrorIs(t, err, authority.ErrPreparedExpired)
		assert.NotErrorIs(t, err, csr.ErrInvalidRequest)
		assert.Nil(t, crt)

		// the issuer ends first
		time.Sleep(time.Until(issuer.Bundle().Cert.NotAfter) - left)
		capped, err := issuer.Prepare(csr.SignRequest{Request: request})
		require.NoError(t, err)
		require.Equal(t, issuer.Bundle().Cert.NotAfter, capped.Certificate().NotAfter)
		time.Sleep(left)
		crt, _, err = capped.Sign(t.Context())
		require.ErrorIs(t, err, authority.ErrPreparedExpired)
		assert.Nil(t, crt)
		assert.Equal(t, int32(1), signer.calls.Load())
	})
}

// A caller that waits for the signature of another one leaves when its
// context ends, and one whose turn comes too late does not sign.
func TestPreparedCertificateWaits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		errKey := errors.New("key is not available")
		issuer, signer, request := prepareIssuer(t, csr.AlgoECDSA, csr.CurveP256, previewProfiles(t), func(int32) error {
			time.Sleep(authority.MaxPreparedAge + time.Second)
			return errKey
		})
		prepared, err := issuer.Prepare(csr.SignRequest{Request: request})
		require.NoError(t, err)

		sign := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, _, err := prepared.Sign(ctx)
				done <- err
			}()
			synctest.Wait()
			return done
		}
		first := sign(t.Context())
		waiting := sign(t.Context())
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		leaves := sign(ctx)
		stopped, stop := context.WithCancelCause(t.Context())
		stops := sign(stopped)

		// the error is the one of the context, as in Issuer.Sign
		stop(errors.New("the server stops"))
		require.ErrorIs(t, <-stops, context.Canceled)
		require.ErrorIs(t, <-leaves, context.DeadlineExceeded)
		require.ErrorIs(t, <-first, errKey)
		require.ErrorIs(t, <-waiting, authority.ErrPreparedExpired)
		assert.Equal(t, int32(1), signer.calls.Load())
	})
}

func TestPreparedCertificateNotPrepared(t *testing.T) {
	t.Parallel()
	for _, prepared := range []*authority.PreparedCertificate{nil, {}} {
		assert.Nil(t, prepared.Certificate())
		crt, crtPEM, err := prepared.Sign(t.Context())
		require.EqualError(t, err, "certificate is not prepared: use Issuer.Prepare")
		assert.Nil(t, crt)
		assert.Nil(t, crtPEM)
	}
}

// BenchmarkIssuerSign compares the signature of a request with one that is
// checked first, by a preview and by a prepared certificate.
func BenchmarkIssuerSign(b *testing.B) {
	profiles := map[string]*authority.CertProfile{
		"default": {
			Expiry: csr.Duration(24 * time.Hour),
			Usage:  []string{"digital signature", "server auth"},
		},
	}
	issuer, _, request := prepareIssuer(b, csr.AlgoECDSA, csr.CurveP256, profiles, nil)
	req := csr.SignRequest{Request: request}
	for _, bc := range []struct {
		name string
		sign func() (*x509.Certificate, []byte, error)
	}{
		{"Sign", func() (*x509.Certificate, []byte, error) {
			return issuer.Sign(b.Context(), req)
		}},
		{"PreviewSign", func() (*x509.Certificate, []byte, error) {
			if _, err := issuer.Preview(req); err != nil {
				return nil, nil, err
			}
			return issuer.Sign(b.Context(), req)
		}},
		{"PrepareSign", func() (*x509.Certificate, []byte, error) {
			prepared, err := issuer.Prepare(req)
			if err != nil {
				return nil, nil, err
			}
			return prepared.Sign(b.Context())
		}},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := bc.sign(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
