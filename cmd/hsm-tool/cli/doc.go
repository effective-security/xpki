// Package cli implements the hsm-tool command tree: hsm key
// list/info/generate/remove, csr create/gen-cert/sign and softhsm install.
// Providers are registered by blank imports and loaded lazily from the --cfg
// and --crypto config files; softhsm install loads none.
package cli
