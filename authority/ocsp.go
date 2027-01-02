package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/metricskey"
	"github.com/effective-security/xpki/v2/oid"
	"golang.org/x/crypto/ocsp"
)

// revocationReasonCodes is a map between string reason codes
// to integers as defined in RFC 5280
var revocationReasonCodes = map[string]int{
	"unspecified":          ocsp.Unspecified,
	"keycompromise":        ocsp.KeyCompromise,
	"cacompromise":         ocsp.CACompromise,
	"affiliationchanged":   ocsp.AffiliationChanged,
	"superseded":           ocsp.Superseded,
	"cessationofoperation": ocsp.CessationOfOperation,
	"certificatehold":      ocsp.CertificateHold,
	"removefromcrl":        ocsp.RemoveFromCRL,
	"privilegewithdrawn":   ocsp.PrivilegeWithdrawn,
	"aacompromise":         ocsp.AACompromise,
}

const (
	// OCSPStatusGood specifies name for good status
	OCSPStatusGood = "good"
	// OCSPStatusRevoked specifies name for revoked status
	OCSPStatusRevoked = "revoked"
	// OCSPStatusUnknown specifies name for unknown status
	OCSPStatusUnknown = "unknown"
)

// OCSPStatusCode is a map between string statuses sent by cli/api
// to ocsp int statuses
var OCSPStatusCode = map[string]int{
	OCSPStatusGood:    ocsp.Good,
	OCSPStatusRevoked: ocsp.Revoked,
	OCSPStatusUnknown: ocsp.Unknown,
}

// OCSPSignRequest represents the desired contents of a
// specific OCSP response.
type OCSPSignRequest struct {
	SerialNumber *big.Int
	Status       string
	Reason       int
	RevokedAt    time.Time
	Extensions   []pkix.Extension
	// IssuerHash is the hashing function used to hash the issuer subject and public key
	// in the OCSP response. Valid values are crypto.SHA1, crypto.SHA256, crypto.SHA384,
	// and crypto.SHA512. If zero, the default is crypto.SHA1.
	IssuerHash crypto.Hash
	// If provided ThisUpdate will override the default usage of time.Now().Truncate(time.Hour)
	ThisUpdate *time.Time
	// If provided NextUpdate will override the default usage of ThisUpdate.Add(signerInterval)
	NextUpdate *time.Time
}

// OCSPReasonStringToCode tries to convert a reason string to an integer code
func OCSPReasonStringToCode(reason string) (reasonCode int, err error) {
	// default to 0
	if reason == "" {
		return 0, nil
	}

	reasonCode, present := revocationReasonCodes[strings.ToLower(reason)]
	if !present {
		reasonCode, err = strconv.Atoi(reason)
		if err != nil {
			return
		}
		if reasonCode > ocsp.AACompromise || reasonCode < ocsp.Unspecified {
			return 0, errors.Errorf("invalid status: %s", reason)
		}
	}

	return
}

// SignOCSP returns an OCSP response signed by the CA key or the delegated
// responder, RSA, ECDSA or ML-DSA. An ML-DSA response can be read by
// certutil.ParseOCSPResponse; golang.org/x/crypto/ocsp cannot verify it.
// ctx bounds the signature of the response and a renewal of the delegated
// responder made by this call (see CreateDelegatedOCSPSigner).
func (ca *Issuer) SignOCSP(ctx context.Context, req *OCSPSignRequest) ([]byte, error) {
	defer metricskey.PerfCAOperation.MeasureSince(time.Now(), ca.label, "sign_ocsp")

	var thisUpdate, nextUpdate time.Time
	if req.ThisUpdate != nil {
		thisUpdate = *req.ThisUpdate
	} else {
		// Round thisUpdate times down to the nearest minute
		thisUpdate = time.Now().Truncate(time.Minute)
	}
	if req.NextUpdate != nil {
		nextUpdate = *req.NextUpdate
	} else {
		nextUpdate = thisUpdate.Add(ca.ocspExpiry)
	}

	status, ok := OCSPStatusCode[req.Status]
	if !ok {
		return nil, errors.Errorf("invalid status: %s", req.Status)
	}

	template := ocsp.Response{
		Status:          status,
		SerialNumber:    req.SerialNumber,
		ThisUpdate:      thisUpdate.UTC(),
		NextUpdate:      nextUpdate.UTC(),
		ExtraExtensions: req.Extensions,
		IssuerHash:      req.IssuerHash,
	}

	if status == ocsp.Revoked {
		template.RevokedAt = req.RevokedAt
		template.RevocationReason = req.Reason
	}

	issuer := ca.bundle.Cert
	responder := ca.caResponder
	if ca.delegatesOCSP() {
		var err error
		responder, err = ca.delegatedResponder(ctx, time.Now(), true)
		if err != nil {
			return nil, err
		}

		// A response must not outlive the delegated certificate that verifies it.
		notAfter := responder.Cert.NotAfter
		if !template.ThisUpdate.Before(notAfter) {
			return nil, errors.Errorf("delegated OCSP responder expires at %s, before thisUpdate %s",
				notAfter.UTC().Format(time.RFC3339), template.ThisUpdate.Format(time.RFC3339))
		}
		if template.NextUpdate.After(notAfter) {
			template.NextUpdate = notAfter.UTC()
		}
	}

	if !bytes.Equal(issuer.RawSubject, responder.Cert.RawSubject) {
		logger.KV(xlog.DEBUG,
			"reason", "delegated_ocsp",
			"responder", responder.Cert.Subject.CommonName,
			"issuer", issuer.Subject.CommonName,
		)
		template.Certificate = responder.Cert
	}
	return certutil.CreateOCSPResponse(ctx, issuer, responder.Cert, template, responder.Signer)
}

// OCSPResponder is a key and certificate that sign OCSP responses for an
// Issuer: either the CA itself or a delegated OCSP signing certificate.
// It is shared between callers and must not be modified.
type OCSPResponder struct {
	Signer crypto.Signer
	Cert   *x509.Certificate
}

// ocspRenewRetryInterval is how long a still-valid delegated responder is
// used without another renewal attempt after a renewal failed, or after a
// renewal produced a responder that is already due for renewal because the
// CA expires first (XPKI-053).
const ocspRenewRetryInterval = time.Minute

// ocspRenewTimeout bounds a delegated responder renewal, which runs apart
// from the callers that wait for it: a CA signer that hangs fails the
// renewal, which starts the retry interval, instead of blocking renewals.
const ocspRenewTimeout = time.Minute

// errResponderUnavailable prefixes every error of a caller that gets no
// delegated responder.
const errResponderUnavailable = "delegated OCSP responder is not available"

// ocspSigningUsage is the profile usage name of the OCSP signing EKU.
const ocspSigningUsage = "ocsp signing"

// delegatedValidityMargin covers the minute rounding of NotBefore in
// validityWindow (up to 30s) and the issuance time of a delegated responder.
const delegatedValidityMargin = time.Minute

// ocspRenewal is the immutable outcome of the last delegated responder
// issuance attempt, published through Issuer.renewal.
type ocspRenewal struct {
	// retryAt is the earliest next attempt while a valid responder exists.
	retryAt time.Time
	// err is the failure, nil after a successful issuance.
	err error
}

// ocspRenewCall is a delegated responder renewal in progress, published
// through Issuer.renewing; done is closed once r and err are set. Callers that
// wait for the renewal share done, so a caller that does not wait registers
// nothing.
type ocspRenewCall struct {
	done chan struct{}
	r    *OCSPResponder
	err  error
}

// CreateDelegatedOCSPSigner returns the responder that signs OCSP responses.
// Without a delegated_ocsp_profile it returns the CA key and certificate.
// Otherwise it returns the cached delegated responder, first issuing a new
// one when the cached one expires within the OCSP expiry interval, and
// waiting for a renewal in progress. While renewal is due and the last
// attempt failed, it returns that error, even if the cached responder is
// still valid (SignOCSP keeps using a valid cached responder instead); a new
// attempt is made at most every ocspRenewRetryInterval.
// ctx bounds the wait for the renewal, not the renewal: it runs apart from
// its callers, bounded by ocspRenewTimeout, so a caller that leaves does not
// fail it for the others. It is safe for concurrent use.
func (ca *Issuer) CreateDelegatedOCSPSigner(ctx context.Context) (*OCSPResponder, error) {
	if !ca.delegatesOCSP() {
		return ca.caResponder, nil
	}
	return ca.delegatedResponder(ctx, time.Now(), false)
}

// delegatesOCSP reports whether a delegated_ocsp_profile is configured.
func (ca *Issuer) delegatesOCSP() bool {
	return ca.cfg.AIA != nil && ca.cfg.AIA.DelegatedOCSPProfile != ""
}

// validAt reports whether r can sign at now.
func validAt(r *OCSPResponder, now time.Time) bool {
	return r != nil && now.Before(r.Cert.NotAfter)
}

// validFor reports whether r outlives cutoff, so it needs no renewal.
func validFor(r *OCSPResponder, cutoff time.Time) bool {
	return r != nil && cutoff.Before(r.Cert.NotAfter)
}

// delegatedResponder returns the delegated responder to sign with at now.
// Responders are published through ca.delegated; one renewal at a time runs
// in ca.renewing, apart from its callers' contexts (bounded by
// ocspRenewTimeout), and every caller that waits for it shares its outcome.
//
// With useValid (SignOCSP), a caller with a still-valid cached responder
// never waits: it starts a renewal when one is due, outside the retry
// interval and not already running, and signs with the cached responder
// meanwhile; a renewal failure then leaves that responder in use. Without a
// valid responder the caller waits for the renewal, no longer than ctx, and
// gets its error, never another key (XPKI-053).
func (ca *Issuer) delegatedResponder(ctx context.Context, now time.Time, useValid bool) (*OCSPResponder, error) {
	// Renew before a response signed now could outlive the responder.
	cutoff := now.Add(ca.ocspExpiry)
	current := ca.delegated.Load()
	if validFor(current, cutoff) {
		return current, nil
	}

	last := ca.renewal.Load()
	valid := validAt(current, now)
	if valid && last != nil && now.Before(last.retryAt) {
		if last.err != nil && !useValid {
			return nil, errors.WithStack(last.err)
		}
		return current, nil
	}

	// a caller with a valid responder signs with it while the renewal runs
	if valid && useValid {
		if err := ctx.Err(); err != nil {
			return nil, errors.WithMessage(errors.WithStack(err), errResponderUnavailable)
		}
		ca.startRenewal(ctx, now, cutoff, last)
		return current, nil
	}

	if err := ctx.Err(); err != nil {
		// a caller that cannot wait starts no renewal
		return nil, errors.WithMessage(errors.WithStack(err), errResponderUnavailable)
	}
	if ca.renewWaitHook != nil {
		ca.renewWaitHook()
	}
	call := ca.startRenewal(ctx, now, cutoff, last)
	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return call.r, nil
	case <-ctx.Done():
		return nil, errors.WithMessage(errors.WithStack(ctx.Err()), errResponderUnavailable)
	}
}

// startRenewal returns the renewal in progress, or starts one with the state
// the caller read. The renewal keeps the values of ctx (logging, tracing), not
// its cancellation.
func (ca *Issuer) startRenewal(ctx context.Context, now, cutoff time.Time, last *ocspRenewal) *ocspRenewCall {
	for {
		if running := ca.renewing.Load(); running != nil {
			return running
		}
		call := &ocspRenewCall{done: make(chan struct{})}
		if !ca.renewing.CompareAndSwap(nil, call) {
			continue
		}
		renewCtx := context.WithoutCancel(ctx)
		go func() {
			call.r, call.err = ca.renewDelegated(renewCtx, now, cutoff, last)
			// The outcome is published first: a caller in between joins this
			// finished call and gets that outcome.
			ca.renewing.Store(nil)
			close(call.done)
		}()
		return call
	}
}

// renewDelegated issues a delegated responder and publishes it, or records
// the failure, which starts the retry interval. last is the outcome the
// caller that started it read: when another renewal ended since, its
// outcome is the result, so a caller that read the state before that
// renewal neither retries a failure at once nor issues another responder
// when the new one is short-lived because the CA expires first.
func (ca *Issuer) renewDelegated(ctx context.Context, now, cutoff time.Time, last *ocspRenewal) (*OCSPResponder, error) {
	if current := ca.delegated.Load(); validFor(current, cutoff) {
		return current, nil
	}
	if state := ca.renewal.Load(); state != last && state != nil {
		if state.err != nil {
			return nil, errors.WithStack(state.err)
		}
		if current := ca.delegated.Load(); validAt(current, now) {
			return current, nil
		}
	}

	ctx, cancel := context.WithTimeout(ctx, ocspRenewTimeout)
	defer cancel()
	started := time.Now()
	r, err := ca.newDelegatedResponder(ctx)
	// The attempt can block on the CA signer (KMS/HSM): start the retry
	// interval from when it ended.
	done := now.Add(time.Since(started))
	if err != nil {
		err = errors.WithMessage(err, errResponderUnavailable)
		ca.renewal.Store(&ocspRenewal{
			retryAt: done.Add(ocspRenewRetryInterval),
			err:     err,
		})
		if current := ca.delegated.Load(); validAt(current, done) {
			logger.KV(xlog.ERROR,
				"reason", "delegated_ocsp_renewal",
				"expires", current.Cert.NotAfter.UTC().Format(time.RFC3339),
				"err", err,
			)
		}
		return nil, err
	}

	next := &ocspRenewal{}
	if !validFor(r, cutoff) {
		next.retryAt = done.Add(ocspRenewRetryInterval)
		logger.KV(xlog.WARNING,
			"reason", "delegated_ocsp_short_lived",
			"expires", r.Cert.NotAfter.UTC().Format(time.RFC3339),
			"ocsp_expiry", ca.ocspExpiry.String(),
		)
	}
	ca.renewal.Store(next)
	ca.delegated.Store(r)
	return r, nil
}

// validateDelegatedOCSPKey checks the responder key configured in aia: it
// needs a delegated profile, the size needs an algorithm, and both must be
// valid for a signing key.
func validateDelegatedOCSPKey(aia *AIAConfig) error {
	if aia.DelegatedOCSPKeyAlgo == "" && aia.DelegatedOCSPKeySize == 0 {
		return nil
	}
	if aia.DelegatedOCSPProfile == "" {
		return errors.New("delegated_ocsp_key_algo requires delegated_ocsp_profile")
	}
	if aia.DelegatedOCSPKeyAlgo == "" {
		return errors.New("delegated_ocsp_key_size requires delegated_ocsp_key_algo")
	}
	algo, size := aia.DelegatedOCSPKey()
	req := csr.NewKeyRequest(nil, "", algo, size, csr.SigningKey)
	if err := req.Validate(); err != nil {
		return errors.WithMessage(notRequested(err), "delegated_ocsp_key_algo")
	}
	return nil
}

// validateDelegatedOCSPProfile checks that p, the delegated_ocsp_profile
// named name, can issue a responder with the key configured in aia: it exists,
// is not a CA profile, its allowed_key_algorithms admit the responder key, its
// key usage suits an ML-DSA responder key (RFC 9881), the
// certificate's extended key usage includes OCSP signing (from a raw EKU
// extension if the profile has one, since it overrides the usages, otherwise
// from the usages), and a new responder outlives ocspExpiry, so it is not
// immediately due for renewal. validityWindow backdates NotBefore by the
// profile backdate from now rounded to the minute, so the expiry must exceed
// ocspExpiry + backdate + delegatedValidityMargin. A min_expiry is refused: a
// responder certificate ends with its issuer, and an issuer that ends soon
// still answers. It runs in CreateIssuer
// and again before each issuance, on the profile snapshot that is signed with.
func validateDelegatedOCSPProfile(p *CertProfile, name string, aia *AIAConfig, ocspExpiry time.Duration) error {
	if p == nil {
		return errors.Errorf("delegated_ocsp_profile %q not found", name)
	}
	if p.CAConstraint.IsCA {
		return errors.Errorf("delegated_ocsp_profile %q must not be a CA profile", name)
	}
	algo, _ := aia.DelegatedOCSPKey()
	keyAlgo := keyAlgorithmNames[normalizeKeyAlgorithm(algo)]
	if !p.allowsKeyAlgorithm(keyAlgo) {
		return errors.Errorf("delegated_ocsp_profile %q does not allow the responder key algorithm %s", name, algo)
	}
	if keyAlgo == x509.MLDSA {
		if err := p.checkMLDSAKeyUsage(); err != nil {
			return errors.WithMessagef(err, "delegated_ocsp_profile %q", name)
		}
	}
	var hasOCSPSigning bool
	if ext := p.FindExtension(oid.ExtensionExtendedKeyUsage); ext != nil {
		der, err := ext.GetValue()
		if err == nil {
			hasOCSPSigning, err = ekuHasOCSPSigning(der)
		}
		if err != nil {
			return errors.WithMessagef(err, "delegated_ocsp_profile %q", name)
		}
	} else {
		_, eku, _ := p.Usages()
		hasOCSPSigning = slices.Contains(eku, x509.ExtKeyUsageOCSPSigning)
	}
	if !hasOCSPSigning {
		return errors.Errorf("delegated_ocsp_profile %q extended key usage must include %q", name, ocspSigningUsage)
	}
	if p.MinExpiry != 0 {
		return errors.Errorf("delegated_ocsp_profile %q must not set min_expiry: a responder certificate ends with its issuer", name)
	}
	backdate := effectiveBackdate(p)
	if expiry := p.Expiry.TimeDuration(); expiry <= ocspExpiry+backdate+delegatedValidityMargin {
		return errors.Errorf("delegated_ocsp_profile %q expiry %s must exceed ocsp_expiry %s + backdate %s + %s",
			name, expiry, ocspExpiry, backdate, delegatedValidityMargin)
	}
	return nil
}

// newDelegatedResponder generates an in-memory key of the configured algorithm
// and issues a delegated OCSP signing certificate with the
// delegated_ocsp_profile; ctx bounds the CA signature.
func (ca *Issuer) newDelegatedResponder(ctx context.Context) (*OCSPResponder, error) {
	profile := ca.cfg.AIA.DelegatedOCSPProfile
	// AddProfile may have replaced the profile since CreateIssuer validated it.
	snapshot := ca.Profile(profile)
	if err := validateDelegatedOCSPProfile(snapshot, profile, ca.cfg.AIA, ca.ocspExpiry); err != nil {
		return nil, err
	}
	algo, size := ca.cfg.AIA.DelegatedOCSPKey()
	inmem := inmemcrypto.NewProvider()
	req := &csr.CertificateRequest{
		CommonName: "OCSP Responder",
		KeyRequest: csr.NewKeyRequest(
			inmem,
			profile,
			algo, size,
			csr.SigningKey,
		),
	}

	csrPEM, priv, _, err := csr.NewProvider(inmem).GenerateKeyAndRequest(ctx, req)
	if err != nil {
		return nil, errors.WithMessage(notRequested(err), "failed to create CSR")
	}

	s, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.Errorf("unable to convert key to crypto.Signer")
	}

	crt, _, err := ca.signWithProfile(ctx, csr.SignRequest{
		Request: string(csrPEM),
		Profile: profile,
		Subject: &csr.X509Subject{
			CommonName:   req.CommonName,
			Names:        req.Names,
			SerialNumber: req.SerialNumber,
		},
	}, profile, snapshot)
	if err != nil {
		return nil, errors.WithMessage(notRequested(err), "failed to sign OCSP responder")
	}
	logger.KV(xlog.NOTICE,
		"reason", "cert_signed",
		"profile", profile,
		"type", "delegated_ocsp",
		"cn", crt.Subject.CommonName,
		"expires", crt.NotAfter.UTC().Format(time.RFC3339),
	)

	return &OCSPResponder{
		Signer: s,
		Cert:   crt,
	}, nil
}
