// Package testenv gates tests that need external fixtures, such as the
// local-kms emulator or the SoftHSM token (XPKI-100).
//
// A fixture that is not reachable skips the test, unless XPKI_INTEGRATION is
// "required" (the Makefile exports it, so make test/covtest and CI fail
// instead). A reachable fixture always runs the test, so a present but
// broken fixture fails. Unit tests must not call it.
//
//	func TestKMS(t *testing.T) {
//		testenv.RequireTCP(t, "local-kms", "localhost:14556")
//		// ...
//	}
//
// RequireFile does the same for a fixture identified by a file.
// RequireSoftHSM is RequireFile for the SoftHSM token configuration, and it
// points the SoftHSM module at the softhsm2.conf of the fixture
// (UseSoftHSMConf), which is not the one SoftHSM reads by default:
//
//	func TestToken(t *testing.T) {
//		lib, err := crypto11.ConfigureFromFile(testenv.RequireSoftHSM(t))
//		// ...
//	}
//
// RequireFIPS140 is the gate of a test that runs its binary again in the FIPS
// 140-3 mode of the Go module, which some builds do not have.
package testenv
