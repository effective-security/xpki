// Package print writes human-readable descriptions of certificates,
// certificate requests, CRLs and OCSP responses to an io.Writer, and a JSON
// helper for CLI output. Timestamps are printed in local time; write errors
// are ignored by design because the output is for humans.
//
// Extensions prints X.509 extensions as a YAML list in the syntax of the
// extensions of a certificate profile (csr.X509Extension), with the values
// decoded by the types of the oid package:
//
//	print.Certificate(os.Stdout, crt, true)
//
//	Extensions:
//	  - id: 1.3.6.1.5.5.7.1.26 # TN Auth List
//	    critical: false
//	    content:
//	      - spc: 969H
//	  - id: 1.3.999.1
//	    critical: false
//	    value: hex:0500
//
// An extension without a registered type, or with a value that does not
// decode, is printed as the hex of its DER.
package print
