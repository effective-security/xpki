package certutil

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"golang.org/x/crypto/ocsp"
)

const (
	// DefaultRevocationTimeout bounds one request of CheckOCSP, CheckCRL and
	// FetchCRL when the client has no Timeout, and is the Timeout of the
	// client they use when they are given none.
	DefaultRevocationTimeout = 10 * time.Second
	// MaxOCSPResponseSize is the largest OCSP response CheckOCSP reads; a
	// larger one is an error, not truncated.
	MaxOCSPResponseSize = 1 << 20
	// MaxCRLSize is the largest CRL FetchCRL and CheckCRL read; a larger one
	// is an error, not truncated.
	MaxCRLSize = 64 << 20

	// ocspRequestContentType is the media type of an OCSP request sent by
	// POST (RFC 6960, Appendix A.1).
	ocspRequestContentType = "application/ocsp-request"
)

// CheckOCSP asks the OCSP responder at url for the revocation status of crt,
// which issuer issued, and returns the status, ocsp.Good, ocsp.Revoked or
// ocsp.Unknown, with the DER response. The request is a POST with a SHA-256
// CertID (CreateOCSPRequest), which fails without a request when crt or
// issuer is nil or issuer did not sign crt.
//
// The response must answer for crt with the CertID of issuer, be signed by
// issuer or by a responder that issuer authorized (VerifyOCSPResponder), and
// not be past its NextUpdate; otherwise the status is ocsp.Unknown with an
// error, and the DER response is returned when one was received. A response
// other than HTTP 200 or larger than MaxOCSPResponseSize is an error.
//
// client may be nil, for a client with DefaultRevocationTimeout; a client
// without a Timeout is bounded by DefaultRevocationTimeout too, and every
// request by ctx.
func CheckOCSP(ctx context.Context, client *http.Client, crt, issuer *x509.Certificate, url string) (int, []byte, error) {
	logger.KV(xlog.DEBUG, "fetching", "ocsp", "url", url)

	req, err := CreateOCSPRequest(crt, issuer, crypto.SHA256)
	if err != nil {
		return ocsp.Unknown, nil, err
	}
	der, err := fetchHTTP(ctx, client, http.MethodPost, url, ocspRequestContentType, req, MaxOCSPResponseSize)
	if err != nil {
		return ocsp.Unknown, nil, err
	}

	res, err := ParseOCSPResponseForCert(der, crt, issuer)
	if err != nil {
		return ocsp.Unknown, der, errors.WithMessage(err, "failed to parse OCSP")
	}
	if err := VerifyOCSPResponder(res, issuer); err != nil {
		return ocsp.Unknown, der, errors.WithMessage(err, "invalid OCSP response")
	}
	if !res.NextUpdate.IsZero() && res.NextUpdate.Before(time.Now()) {
		return ocsp.Unknown, der, errors.New("OCSP response is expired")
	}
	return res.Status, der, nil
}

// FetchCRL downloads the CRL at url and returns it parsed, with its DER. A
// response other than HTTP 200, larger than MaxCRLSize or that is not a DER
// CRL is an error. The CRL is not verified: CheckCRL does that. client and
// ctx are as for CheckOCSP.
func FetchCRL(ctx context.Context, client *http.Client, url string) (*x509.RevocationList, []byte, error) {
	logger.KV(xlog.DEBUG, "fetching", "crl", "url", url)

	der, err := fetchHTTP(ctx, client, http.MethodGet, url, "", nil, MaxCRLSize)
	if err != nil {
		return nil, nil, err
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, der, errors.WithMessagef(err, "failed to parse CRL from %s", url)
	}
	return crl, der, nil
}

// CheckCRL downloads the CRL at url and returns the revocation status of crt
// in it, ocsp.Revoked when the CRL lists the serial number of crt and
// ocsp.Good when it does not, with the DER of the CRL.
//
// issuer must have issued crt (its subject is the issuer name of crt and
// its key signed crt), or the call fails before any request. The CRL must
// be a CRL of issuer: issued under the subject name of issuer and signed by
// it. It must not be past its NextUpdate, and it must cover crt
// (checkCRLScope): a delta CRL, an indirect CRL, a CRL with an issuing
// distribution point that leaves crt out or covers only some reasons, and a
// CRL or an entry with a critical extension this function does not process
// cannot say that crt is good (RFC 5280, sections 5.2, 5.3 and 6.3.3).
// Otherwise the status is ocsp.Unknown with an error, and the DER is
// returned when the CRL parsed. A nil crt or issuer is an error without a
// request. client and ctx are as for CheckOCSP.
func CheckCRL(ctx context.Context, client *http.Client, crt, issuer *x509.Certificate, url string) (int, []byte, error) {
	if crt == nil {
		return ocsp.Unknown, nil, errors.New("certificate is nil")
	}
	if issuer == nil {
		return ocsp.Unknown, nil, errors.New("issuer certificate is nil")
	}
	if err := checkIssuer(crt, issuer); err != nil {
		return ocsp.Unknown, nil, err
	}
	crl, der, err := FetchCRL(ctx, client, url)
	if err != nil {
		return ocsp.Unknown, der, err
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return ocsp.Unknown, der, errors.Errorf("CRL issuer %q is not the issuer %q", crl.Issuer.String(), issuer.Subject.String())
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return ocsp.Unknown, der, errors.WithMessage(err, "unable to verify CRL signature")
	}
	if !crl.NextUpdate.IsZero() && crl.NextUpdate.Before(time.Now()) {
		return ocsp.Unknown, der, errors.Errorf("CRL is expired since %s", crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	if err := checkCRLScope(crl, crt); err != nil {
		return ocsp.Unknown, der, err
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if crt.SerialNumber.Cmp(entry.SerialNumber) == 0 {
			return ocsp.Revoked, der, nil
		}
	}
	return ocsp.Good, der, nil
}

var (
	oidCRLNumber                 = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidCRLReason                 = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidInvalidityDate            = asn1.ObjectIdentifier{2, 5, 29, 24}
	oidDeltaCRLIndicator         = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint  = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidCertificateIssuer         = asn1.ObjectIdentifier{2, 5, 29, 29}
	oidCRLAuthorityKeyIdentifier = asn1.ObjectIdentifier{2, 5, 29, 35}
)

// uriGeneralNameTag is the tag of a uniformResourceIdentifier GeneralName.
const uriGeneralNameTag = 6

// crlDistributionPointName is the DistributionPointName of an issuing
// distribution point (RFC 5280, section 5.2.5), a choice.
type crlDistributionPointName struct {
	FullName     []asn1.RawValue  `asn1:"optional,tag:0"`
	RelativeName pkix.RDNSequence `asn1:"optional,tag:1"`
}

// issuingDistributionPoint is the issuing distribution point extension of
// a CRL (RFC 5280, section 5.2.5).
type issuingDistributionPoint struct {
	DistributionPoint          crlDistributionPointName `asn1:"optional,tag:0"`
	OnlyContainsUserCerts      bool                     `asn1:"optional,tag:1"`
	OnlyContainsCACerts        bool                     `asn1:"optional,tag:2"`
	OnlySomeReasons            asn1.BitString           `asn1:"optional,tag:3"`
	IndirectCRL                bool                     `asn1:"optional,tag:4"`
	OnlyContainsAttributeCerts bool                     `asn1:"optional,tag:5"`
}

// checkCRLScope returns an error unless crl is a complete CRL that covers
// crt for every reason, so that the absence of crt from it means crt is not
// revoked. A delta CRL, which lists only the changes since a base CRL, an
// indirect CRL, and an issuing distribution point that limits the CRL to
// other certificates, to some reasons or to another distribution point than
// one of crt are errors. So is a critical extension of the CRL or of an
// entry other than those it processes: RFC 5280 forbids using such a CRL
// for the status of any certificate (sections 5.2 and 5.3).
func checkCRLScope(crl *x509.RevocationList, crt *x509.Certificate) error {
	for _, ext := range crl.Extensions {
		switch {
		case ext.Id.Equal(oidDeltaCRLIndicator):
			return errors.New("delta CRL is not supported")
		case ext.Id.Equal(oidIssuingDistributionPoint):
			if err := checkIssuingDistributionPoint(ext.Value, crt); err != nil {
				return err
			}
		case ext.Id.Equal(oidCRLNumber), ext.Id.Equal(oidCRLAuthorityKeyIdentifier):
			// read by x509.ParseRevocationList
		case ext.Critical:
			return errors.Errorf("unsupported critical CRL extension %s", ext.Id)
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			switch {
			case ext.Id.Equal(oidCertificateIssuer):
				return errors.New("indirect CRL is not supported")
			case ext.Id.Equal(oidCRLReason), ext.Id.Equal(oidInvalidityDate):
				// read by x509.ParseRevocationList
			case ext.Critical:
				return errors.Errorf("unsupported critical extension %s of the CRL entry %s", ext.Id, entry.SerialNumber)
			}
		}
	}
	return nil
}

// checkIssuingDistributionPoint returns an error unless the issuing
// distribution point der leaves the CRL complete for crt (RFC 5280, section
// 6.3.3): not indirect, for every reason, for certificates of the kind of
// crt, and, when it names a distribution point, for one of the URIs of the
// CRL distribution points of crt.
func checkIssuingDistributionPoint(der []byte, crt *x509.Certificate) error {
	var idp issuingDistributionPoint
	rest, err := asn1.Unmarshal(der, &idp)
	if err != nil {
		return errors.WithMessage(err, "invalid issuing distribution point of the CRL")
	}
	if len(rest) > 0 {
		return errors.New("invalid issuing distribution point of the CRL: trailing data")
	}
	switch {
	case idp.IndirectCRL:
		return errors.New("indirect CRL is not supported")
	case idp.OnlySomeReasons.BitLength > 0:
		return errors.New("CRL covers only some revocation reasons")
	case idp.OnlyContainsAttributeCerts:
		return errors.New("CRL covers only attribute certificates")
	case idp.OnlyContainsUserCerts && crt.IsCA:
		return errors.New("CRL covers only end entity certificates")
	case idp.OnlyContainsCACerts && !crt.IsCA:
		return errors.New("CRL covers only CA certificates")
	case len(idp.DistributionPoint.RelativeName) > 0:
		return errors.New("CRL distribution point relative to the CRL issuer is not supported")
	}
	if len(idp.DistributionPoint.FullName) == 0 {
		return nil
	}
	for _, name := range idp.DistributionPoint.FullName {
		if name.Class == asn1.ClassContextSpecific && name.Tag == uriGeneralNameTag &&
			slices.Contains(crt.CRLDistributionPoints, string(name.Bytes)) {
			return nil
		}
	}
	return errors.New("CRL distribution point is not one of the certificate")
}

// fetchHTTP sends a request with body, when it is not nil, and returns the
// body of a 200 response of at most limit bytes. The request is bounded by
// the Timeout of client, or DefaultRevocationTimeout when it has none, and
// by ctx; a nil client is a client with DefaultRevocationTimeout.
func fetchHTTP(ctx context.Context, client *http.Client, method, url, contentType string, body []byte, limit int64) ([]byte, error) {
	if client == nil {
		client = &http.Client{
			Timeout: DefaultRevocationTimeout,
		}
	}
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(client.Timeout, DefaultRevocationTimeout))
	defer cancel()

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to create request to %s", url)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to fetch from %s", url)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, errors.Errorf("unexpected HTTP status %d from %s", resp.StatusCode, url)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to download from %s", url)
	}
	if int64(len(data)) > limit {
		return nil, errors.Errorf("response from %s exceeds %d bytes", url, limit)
	}
	return data, nil
}
