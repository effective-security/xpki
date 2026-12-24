// Package csr provides utilities for creating, parsing, and validating
// Certificate Signing Requests (CSRs) as defined by RFC 2986.
//
// This package supports:
//   - CSR generation with various key types (RSA, ECDSA, ML-DSA)
//   - CSR parsing and validation
//   - Request and key-request types shared with the authority package
//   - Extension handling for certificate requests
//   - Key request generation for automated certificate enrollment
//
// The package integrates with the cryptoprov package to support
// hardware-backed private keys and various cryptographic providers.
//
// An extension of a request or of a certificate profile (X509Extension) is
// named by dotted decimals or by a name registered in the oid package, and
// has either its DER in Value or, for an extension the oid package has a
// Go type for, the typed Content:
//
//	extensions:
//	  - id: tn auth list
//	    content:
//	      - spc: "1234"
//	  - id: 1.2.3.4.5
//	    critical: true
//	    value: hex:0500
//
// In code:
//
//	ext := csr.NewExtension(oid.ExtensionTNAuthList, false, &oid.TNAuthList{
//		{SPC: "1234"},
//	})
//	der, err := ext.GetValue()
//
// A CSR profile, the CertificateRequest of a file, is read with
// DecodeProfile, which rejects a key the request does not have, so that a
// misspelled or uppercase key ("C:" for the country "c") is an error rather
// than a certificate without the field:
//
//	req := csr.CertificateRequest{
//		KeyRequest: prov.NewKeyRequest(label, "ECDSA", 256, csr.SigningKey),
//	}
//	if err := csr.DecodeProfile(filename, data, &req); err != nil {
//		return err
//	}
//
// A profile with variables, such as "common_name: ${CA_CN}" or "size:
// ${CA_KEY_SIZE}", goes through ExpandProfile first, which returns the content
// with the values:
//
//	data, err = csr.ExpandProfile(filename, data, os.LookupEnv)
//
// An error that the content of a request causes is ErrInvalidRequest for
// errors.Is, here and in the authority package, and one of the key or of its
// provider is not.
package csr
