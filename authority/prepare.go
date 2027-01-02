package authority

import (
	"context"
	"crypto/x509"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/metricskey"
)

// MaxPreparedAge is how long after Issuer.Prepare a certificate may be signed.
// Its validity is the one of the time it was prepared.
const MaxPreparedAge = time.Minute

var (
	// ErrPreparedExpired is the error of PreparedCertificate.Sign for a
	// certificate that was prepared more than MaxPreparedAge ago, or whose
	// validity is over. Prepare the request again.
	ErrPreparedExpired = errors.New("prepared certificate has expired")
	// ErrPreparedSigned is the error of PreparedCertificate.Sign for a
	// certificate that is signed already: another signature would make a
	// second certificate with its serial number.
	ErrPreparedSigned = errors.New("prepared certificate is already signed")

	errNotPrepared = errors.New("certificate is not prepared: use Issuer.Prepare")
)

// PreparedCertificate is a certificate that Issuer.Prepare built for a
// request and that is not signed yet. Certificate returns it, for a check
// before the key of the CA is used, and Sign signs that certificate and no
// other. It is safe for concurrent use, and a copy of the value is the same
// certificate.
type PreparedCertificate struct {
	issuer   *Issuer
	profile  *CertProfile
	template *x509.Certificate
	unsigned *x509.Certificate
	created  time.Time

	// turn holds one token: the caller that takes it may sign. It is closed
	// once the certificate is signed. A copy of the value shares it, so the
	// state is here and not in a field.
	turn chan struct{}
}

// Prepare builds the certificate that Sign would issue for raReq, or returns
// the error of the rule that refuses it, without a signature: the key of the
// CA is not used, only its public key. The request is parsed and its signature
// is verified once, here, so Prepare and PreparedCertificate.Sign cost less
// than Preview and Sign, and what was checked is what is signed.
//
// Nothing of raReq is kept: the caller may change it afterwards. The profile is
// the one the issuer has now. An error the request causes is
// csr.ErrInvalidRequest for errors.Is, as with Sign.
func (ca *Issuer) Prepare(raReq csr.SignRequest) (*PreparedCertificate, error) {
	profileName, profile, err := ca.requestProfile(raReq)
	if err != nil {
		return nil, err
	}
	created := time.Now()
	template, err := ca.requestTemplate(raReq, profileName, profile)
	if err != nil {
		return nil, err
	}
	// the request has the identifiers, and may have the buffer that the typed
	// content of an extension returned as its value; the rest is a copy
	for i := range template.ExtraExtensions {
		ext := &template.ExtraExtensions[i]
		ext.Id = slices.Clone(ext.Id)
		ext.Value = slices.Clone(ext.Value)
	}
	unsigned, err := ca.preview(template, profile, asksValidity(raReq))
	if err != nil {
		return nil, err
	}
	p := &PreparedCertificate{
		issuer:   ca,
		profile:  profile,
		template: template,
		unsigned: unsigned,
		created:  created,
		turn:     make(chan struct{}, 1),
	}
	p.turn <- struct{}{}
	return p, nil
}

// Certificate returns the certificate that Sign signs, as Issuer.Preview
// does: its Signature is empty, and so is the one in Raw. The signed one has
// the same RawTBSCertificate, with the serial number and the validity. It is
// the caller's: Sign does not read it.
func (p *PreparedCertificate) Certificate() *x509.Certificate {
	if p == nil {
		return nil
	}
	return p.unsigned
}

// Sign signs the certificate and returns it with its PEM. ctx bounds the
// signature of the CA key, as in Issuer.Sign, and the wait for another call of
// Sign.
//
// It succeeds once: after that the error is ErrPreparedSigned. A signature that
// failed gave no certificate, and the caller may try again, until
// MaxPreparedAge after Prepare, or the end of the validity of the certificate when
// that is sooner; then the error is ErrPreparedExpired. Neither is
// csr.ErrInvalidRequest: the request may be prepared again.
func (p *PreparedCertificate) Sign(ctx context.Context) (*x509.Certificate, []byte, error) {
	if p == nil || p.issuer == nil {
		return nil, nil, errors.WithStack(errNotPrepared)
	}
	select {
	case _, open := <-p.turn:
		if !open {
			return nil, nil, errors.WithStack(ErrPreparedSigned)
		}
	case <-ctx.Done():
		return nil, nil, errors.WithStack(ctx.Err())
	}
	signed := false
	defer func() {
		if signed {
			close(p.turn)
		} else {
			p.turn <- struct{}{}
		}
	}()

	now := time.Now()
	if now.Sub(p.created) > MaxPreparedAge || !p.template.NotAfter.After(now) {
		return nil, nil, errors.WithStack(ErrPreparedExpired)
	}

	defer metricskey.PerfCAOperation.MeasureSince(time.Now(), p.issuer.label, "sign_cert")
	// Prepare has the errors of the request
	crt, crtPEM, err := p.issuer.sign(ctx, p.template, p.profile, now, false)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	signed = true
	return crt, crtPEM, nil
}
