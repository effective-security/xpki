package authority

import (
	"context"
	"crypto"
	"crypto/x509"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
)

// NewRoot creates a new root certificate from the certificate request. ctx
// is for the provider that generates and exports the key. An error that
// profile or req causes is csr.ErrInvalidRequest for errors.Is; one of cfg, of
// the provider or of the key is not.
func NewRoot(ctx context.Context, profile string, cfg *Config, provider cryptoprov.Provider, req *csr.CertificateRequest) (certPEM, csrPEM, key []byte, err error) {
	err = validateRoot(cfg, req)
	if err != nil {
		return
	}

	var (
		gkey  crypto.PrivateKey
		keyID string
		c     = csr.NewProvider(provider)
	)

	csrPEM, gkey, keyID, err = c.GenerateKeyAndRequest(ctx, req)
	if err != nil {
		err = errors.WithMessage(err, "process request")
		return
	}

	signer := gkey.(crypto.Signer)
	uri, keyBytes, err := provider.ExportKey(ctx, keyID)
	if err != nil {
		err = errors.WithMessage(err, "failed to export key")
		return
	}

	if keyBytes == nil {
		key = []byte(uri)
	} else {
		key = keyBytes
	}

	issuer := rootIssuer(cfg, signer, csr.DefaultSigAlgo(signer))
	sreq := rootRequest(profile, req)
	sreq.Request = string(csrPEM)

	_, certPEM, err = issuer.Sign(ctx, sreq)
	if err != nil {
		err = errors.WithMessage(err, "sign request")
		return
	}
	return
}

// validateRoot checks the configuration and the request of a root.
func validateRoot(cfg *Config, req *csr.CertificateRequest) error {
	if req == nil {
		return refused(errors.New("invalid request: not provided"))
	}
	if err := req.Validate(); err != nil {
		return errors.WithMessage(err, "invalid request")
	}
	if cfg == nil {
		return errors.New("invalid configuration: not provided")
	}
	return errors.WithMessage(cfg.Validate(), "invalid configuration")
}

// rootIssuer returns the issuer that signs its own certificate.
func rootIssuer(cfg *Config, signer crypto.Signer, sigAlgo x509.SignatureAlgorithm) *Issuer {
	/*
		if cfg.Authority != nil {
			// TODO: AIA to root CA
			// issuer.cfg.AIA = cfg.Authority.DefaultAIA
		}
	*/
	return &Issuer{
		cfg: IssuerConfig{
			Profiles: cfg.Profiles,
		},
		signer:  signer,
		sigAlgo: sigAlgo,
	}
}

// rootRequest returns the request a root makes to itself, without its CSR.
func rootRequest(profile string, req *csr.CertificateRequest) csr.SignRequest {
	return csr.SignRequest{
		SAN:     req.SAN,
		Profile: profile,
		Subject: &csr.X509Subject{
			CommonName: req.CommonName,
			Names:      req.Names,
		},
	}
}
