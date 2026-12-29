// Package loader loads the crypto providers of an application from one
// configuration file, the code that every application otherwise repeats:
// import the provider packages, register the PKCS#11 loader under the
// manufacturer names of its tokens, and call cryptoprov.Load.
//
// The package imports every provider of the module (crypto11,
// awskmscrypto, gcpkmscrypto and inmemcrypto), so an application needs no
// blank import. A binary built with xpki_without_pkcs11, xpki_without_aws
// or xpki_without_gcp, or without cgo, still compiles: a token of the
// provider it leaves out fails to load with cryptoprov.ErrProviderExcluded.
//
// The configuration (CryptoConfig) names the token configuration of the
// default provider, those of the others, and the manufacturer names that
// load a PKCS#11 token. In YAML:
//
//	# token config of the default provider, relative to this file
//	default: hsm.json
//	providers:
//	  - aws-kms.yaml
//	# vendors whose tokens load with crypto11; SoftHSM is registered already
//	pkcs11_manufacturers:
//	  - Utimaco
//
// JSON and TOML have the same keys. Load reads the file and loads the providers:
//
//	crypto, err := loader.Load("/etc/myapp/crypto.yaml")
//	if err != nil {
//		return err
//	}
//	for _, p := range crypto.Providers() {
//		fmt.Println(p.Manufacturer(), p.Model(), p.Type(), p.Region())
//	}
//
// An application that keeps CryptoConfig in its own configuration calls
// FromConfig instead, and RegisterPKCS11 registers PKCS#11 manufacturer
// names without loading anything. The loader registry of cryptoprov is
// process-global, and so are these registrations. FromConfigWith and
// RegisterPKCS11With take a registry of the caller instead, which keeps the
// names out of the process:
//
//	registry := cryptoprov.NewRegistry()
//	crypto, err := loader.FromConfigWith(registry, cfg)
//
// Providers says which providers of the module the binary was built with,
// and why one was left out, without a configuration:
//
//	for _, p := range loader.Providers() {
//		if !p.Built() {
//			fmt.Printf("%s (%s): %s\n", p.Type, p.Manufacturer, p.Excluded)
//		}
//	}
package loader
