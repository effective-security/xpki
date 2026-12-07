//go:build !xpki_without_aws

package cli

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"uuid"

	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/internal/testenv"
	"github.com/stretchr/testify/suite"
)

type csrSuite struct {
	testSuite
}

// TestCsrSuite needs the local-kms emulator behind aws-dev-kms.json, the
// default provider on :14555 (XPKI-100); the extra provider from
// aws-dev-kms.yaml (:14556) is loaded lazily and never called. It skips
// when the emulator is unreachable, unless XPKI_INTEGRATION=required.
func TestCsrSuite(t *testing.T) {
	testenv.RequireTCP(t, "local-kms", "localhost:14555")
	s := new(csrSuite)
	s.appFlags = []string{
		"--cfg", "../../../cryptoprov/awskmscrypto/testdata/aws-dev-kms.json",
		"--crypto", "../../../cryptoprov/awskmscrypto/testdata/aws-dev-kms.yaml",
	}
	suite.Run(t, s)
}

func (s *csrSuite) TestCreate() {
	s.createRootCA()

	label := "cert" + uuid.NewV7().String()
	cmd := CsrCreateCmd{
		CsrProfile: "../../../authority/testdata/csrprofiles/trusty_client.yaml",
		KeyLabel:   label,
	}
	err := cmd.Run(s.ctl)
	s.Require().NoError(err)

	cmd.Output = filepath.Join(s.tmpdir, label)
	err = cmd.Run(s.ctl)
	s.Require().NoError(err)

	s.HasTextInFile(cmd.Output+".csr", "REQUEST")
	s.HasTextInFile(cmd.Output+".key", "private")
}

func (s *csrSuite) TestGenCert() {
	s.createRootCA()

	cmd := GenCertCmd{
		CACert:     s.rootCert,
		CAKey:      s.rootKey,
		CAConfig:   "../../../authority/testdata/ca-config.bootstrap.yaml",
		CsrProfile: "../../../authority/testdata/csrprofiles/trusty_server.yaml",
		KeyLabel:   "server" + uuid.NewV7().String(),
		San:        []string{"ekspand.com", "ca@ekspand.com", "10.1.1.12"},
		Profile:    "server",
	}

	// to stdout
	err := cmd.Run(s.ctl)
	s.Require().NoError(err)

	// to file
	cmd.Output = filepath.Join(s.tmpdir, cmd.KeyLabel)
	err = cmd.Run(s.ctl)
	s.Require().NoError(err)
	s.Require().NoError(err)
	s.HasTextInFile(cmd.Output+".pem", "CERTIFICATE")
	s.HasTextInFile(cmd.Output+".key", "private")
}

func (s *csrSuite) TestSignCert() {
	s.createRootCA()

	createCSR := CsrCreateCmd{
		CsrProfile: "../../../authority/testdata/csrprofiles/delegated_l1_ca.yaml",
		KeyLabel:   "*",
		Output:     filepath.Join(s.tmpdir, "server"+uuid.NewV7().String()),
	}
	err := createCSR.Run(s.ctl)
	s.Require().NoError(err)

	req := createCSR.Output + ".csr"
	s.HasTextInFile(req, "REQUEST")

	// to file
	cmd := CsrSignCmd{
		CACert:   s.rootCert,
		CAKey:    s.rootKey,
		CAConfig: "../../../authority/testdata/ca-config.dev.yaml",
		Csr:      req,
		San:      []string{"ekspand.com", "ca@ekspand.com", "10.1.1.12"},
		Profile:  "DELEGATED_L1_CA",
		Output:   createCSR.Output,
	}

	err = cmd.Run(s.ctl)
	s.Require().NoError(err)

	s.Require().NoError(err)
	s.HasTextInFile(cmd.Output+".pem", "CERTIFICATE")
	s.HasTextInFile(cmd.Output+".key", "private")

	// to stdout
	cmd.Output = ""
	err = cmd.Run(s.ctl)
	s.Require().NoError(err)
}

// TestMLDSA creates a request with an ML-DSA key in KMS, from the sample
// profile, and has the ECDSA root sign it: a profile with key encipherment is
// refused for the key (RFC 9881), one without it issues the certificate.
func (s *csrSuite) TestMLDSA() {
	s.createRootCA()

	createCSR := CsrCreateCmd{
		CsrProfile: "../../../authority/testdata/csrprofiles/mldsa_server.yaml",
		KeyLabel:   "mldsa" + uuid.NewV7().String(),
		Output:     filepath.Join(s.tmpdir, "mldsa"+uuid.NewV7().String()),
	}
	err := createCSR.Run(s.ctl)
	s.Require().NoError(err)

	reqFile := createCSR.Output + ".csr"
	s.HasTextInFile(createCSR.Output+".key", "private")
	reqPEM, err := os.ReadFile(reqFile)
	s.Require().NoError(err)
	block, _ := pem.Decode(reqPEM)
	s.Require().NotNil(block, "no PEM block in %s", reqFile)
	req, err := x509.ParseCertificateRequest(block.Bytes)
	s.Require().NoError(err)
	s.Equal(x509.MLDSA65, req.SignatureAlgorithm)
	s.Equal(x509.MLDSA, req.PublicKeyAlgorithm)
	s.Require().NoError(req.CheckSignature(), "signed by the key in KMS")

	cmd := CsrSignCmd{
		CACert:   s.rootCert,
		CAKey:    s.rootKey,
		CAConfig: "../../../authority/testdata/ca-config.dev.yaml",
		Csr:      reqFile,
		Profile:  "server",
		Output:   createCSR.Output,
	}
	err = cmd.Run(s.ctl)
	s.Require().ErrorContains(err, "key usage not allowed for an ML-DSA key: key encipherment")

	cmd.Profile = "timestamp"
	err = cmd.Run(s.ctl)
	s.Require().NoError(err)

	crt, err := certutil.LoadFromPEM(cmd.Output + ".pem")
	s.Require().NoError(err)
	s.Equal(x509.MLDSA, crt.PublicKeyAlgorithm)
	s.Equal(x509.ECDSAWithSHA256, crt.SignatureAlgorithm, "the root key is ECDSA P-256")
	s.True(certutil.IsPostQuantumCertificate(crt))
	s.Equal(req.PublicKey, crt.PublicKey)
}

func (s *testSuite) createRootCA() {
	if s.rootCert != "" {
		return
	}

	label := "root" + uuid.NewV7().String()
	output := filepath.Join(s.tmpdir, label)

	cmd := GenCertCmd{
		SelfSign:   true,
		CAConfig:   "../../../authority/testdata/ca-config.bootstrap.yaml",
		CsrProfile: "../../../authority/testdata/csrprofiles/root_ca.yaml",
		KeyLabel:   label,
		Profile:    "ROOT",
		Output:     output,
	}

	err := cmd.Run(s.ctl)
	s.Require().NoError(err)

	s.rootCert = output + ".pem"
	s.rootKey = output + ".key"
	s.HasTextInFile(s.rootCert, "CERTIFICATE")
	s.HasTextInFile(s.rootKey, "private")

	// subject names from csrprofiles/root_ca.yaml must be applied
	crt, err := certutil.LoadFromPEM(s.rootCert)
	s.Require().NoError(err)
	s.Equal("[TEST] One Root CA", crt.Subject.CommonName)
	s.Equal([]string{"US"}, crt.Subject.Country)
	s.Equal([]string{"WA"}, crt.Subject.Locality)
	s.Equal([]string{"trusty.com"}, crt.Subject.Organization)
}
