//go:build !xpki_without_aws

package authority_test

import (
	"crypto"
	"crypto/x509"
	"uuid"

	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/internal/testenv"

	// registers the AWSKMS loader
	_ "github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
)

const (
	// kmsConfig and localKMSAddr are the local-kms fixture (make start-local-kms).
	kmsConfig    = "../cryptoprov/awskmscrypto/testdata/aws-dev-kms.yaml"
	localKMSAddr = "localhost:14556"
)

// TestNewRoot generates the root key in local-kms, a classical one and an
// ML-DSA one, so it needs the AWS KMS provider and is not in a build with
// xpki_without_aws.
func (s *testSuite) TestNewRoot() {
	testenv.RequireTCP(s.T(), "local-kms", localKMSAddr)
	kms, err := cryptoprov.Load(kmsConfig, nil)
	s.Require().NoError(err)
	prov := kms.Default()

	for _, tc := range []struct {
		algo   string
		size   int
		sigAlg x509.SignatureAlgorithm
	}{
		{
			algo:   csr.AlgoECDSA,
			size:   384,
			sigAlg: x509.ECDSAWithSHA384,
		},
		{
			algo:   csr.AlgoMLDSA,
			size:   csr.MLDSA65,
			sigAlg: x509.MLDSA65,
		},
	} {
		s.Run(tc.algo, func() {
			kr := csr.NewKeyRequest(prov, "TestNewRoot"+uuid.NewV7().String(), tc.algo, tc.size, csr.SigningKey)
			req := csr.CertificateRequest{
				CommonName: "[TEST] Trusty Root CA",
				KeyRequest: kr,
			}

			certPEM, _, key, err := authority.NewRoot(s.T().Context(), "ROOT", rootCfg, prov, &req)
			s.Require().NoError(err)

			crt, err := certutil.ParseFromPEM(certPEM)
			s.Require().NoError(err)
			s.Equal(req.CommonName, crt.Subject.CommonName)
			s.Equal(req.CommonName, crt.Issuer.CommonName)
			s.True(crt.IsCA)
			s.True(crt.BasicConstraintsValid)
			s.Equal(-1, crt.MaxPathLen)
			s.Equal(tc.sigAlg, crt.SignatureAlgorithm)
			s.Require().NoError(crt.CheckSignatureFrom(crt), "signed by the key in KMS")

			signer, err := kms.NewSignerFromPEM(s.T().Context(), key)
			s.Require().NoError(err)
			pub, ok := crt.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
			s.Require().True(ok, "%T", crt.PublicKey)
			s.True(pub.Equal(signer.Public()), "the key reference is the key of the certificate")
		})
	}
}
