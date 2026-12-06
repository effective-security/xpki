//go:build !xpki_without_aws

package authority_test

import (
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

// TestNewRoot generates the root key in local-kms, so it needs the AWS KMS
// provider and is not in a build with xpki_without_aws.
func (s *testSuite) TestNewRoot() {
	testenv.RequireTCP(s.T(), "local-kms", localKMSAddr)
	kms, err := cryptoprov.Load(kmsConfig, nil)
	s.Require().NoError(err)
	crypto := kms.Default()
	kr := csr.NewKeyRequest(crypto, "TestNewRoot"+uuid.NewV7().String(), "ECDSA", 384, csr.SigningKey)
	req := csr.CertificateRequest{
		CommonName: "[TEST] Trusty Root CA",
		KeyRequest: kr,
	}

	certPEM, _, key, err := authority.NewRoot(s.T().Context(), "ROOT", rootCfg, crypto, &req)
	s.Require().NoError(err)

	crt, err := certutil.ParseFromPEM(certPEM)
	s.Require().NoError(err)
	s.Equal(req.CommonName, crt.Subject.CommonName)
	s.Equal(req.CommonName, crt.Issuer.CommonName)
	s.True(crt.IsCA)
	s.True(crt.BasicConstraintsValid)
	s.Equal(-1, crt.MaxPathLen)

	_, err = kms.NewSignerFromPEM(s.T().Context(), key)
	s.Require().NoError(err)
}
