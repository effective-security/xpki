//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	stderrors "errors"
	"fmt"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	pkcs11 "github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// assertModuleAnswer checks that err has the answer code of the module, for a
// caller with cgo and for one without.
func assertModuleAnswer(t *testing.T, err error, code uint, name string) {
	t.Helper()
	require.Error(t, err)
	var answer cryptoprov.PKCS11Error
	require.True(t, errors.As(err, &answer), "%+v", err)
	assert.Equal(t, code, answer.PKCS11Code())
	assert.Equal(t, name, answer.PKCS11Name())
	assert.ErrorIs(t, err, pkcs11.Error(code))
	assert.True(t, stderrors.As(err, &answer))
}

// TestModuleAnswer_Close has the answer to the end of the login session.
func TestModuleAnswer_Close(t *testing.T) {
	t.Parallel()
	lib, f := newFakeLoginLib(t, 1)
	f.closeErr = pkcs11.Error(pkcs11.CKR_DEVICE_REMOVED)
	assertModuleAnswer(t, lib.Close(), pkcs11.CKR_DEVICE_REMOVED, "CKR_DEVICE_REMOVED")
}

// TestModuleAnswer has the operations of a provider and of its signers on a
// token that refuses a session.
func TestModuleAnswer(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	lib, f := newFakeLoginLib(t, 1)
	f.openErr = errors.WithMessage(pkcs11.Error(pkcs11.CKR_TOKEN_WRITE_PROTECTED), "open")
	object := PKCS11Object{Slot: testSlot}
	key := &PKCS11PrivateKey{PKCS11Object: object}
	digest := make([]byte, crypto.SHA256.Size())

	for name, call := range map[string]func() error{
		"GenerateKey": func() error {
			_, err := lib.GenerateKey(ctx, &cryptoprov.GenerateKeyRequest{
				Label: "refused",
				Type:  certutil.KeyTypeECDSA,
				Size:  256,
			})
			return err
		},
		"GetKey": func() error {
			_, err := lib.GetKey(ctx, "id")
			return err
		},
		"KeyInfo": func() error {
			_, err := lib.KeyInfo(ctx, "id", cryptoprov.KeyFieldMetadata)
			return err
		},
		"DestroyKey": func() error {
			return lib.DestroyKey(ctx, "id")
		},
		"ExportKey": func() error {
			_, _, err := lib.ExportKey(ctx, "id")
			return err
		},
		"Sign ECDSA": func() error {
			_, err := (&PKCS11PrivateKeyECDSA{key: key, lib: lib}).Sign(rand.Reader, digest, crypto.SHA256)
			return err
		},
		"Sign RSA": func() error {
			_, err := (&PKCS11PrivateKeyRSA{key: key, lib: lib}).Sign(rand.Reader, digest, crypto.SHA256)
			return err
		},
		"Sign ML-DSA": func() error {
			_, err := (&PKCS11PrivateKeyMLDSA{key: key, lib: lib}).Sign(rand.Reader, digest, nil)
			return err
		},
		"IdentifyKey": func() error {
			_, _, err := lib.IdentifyKey(ctx, &PKCS11PrivateKeyECDSA{key: key, lib: lib})
			return err
		},
		"Decrypt": func() error {
			_, err := (&PKCS11PrivateKeyRSA{key: key, lib: lib}).Decrypt(rand.Reader, digest, nil)
			return err
		},
		"GenRandom": func() error {
			_, err := lib.GenRandom(digest)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := call()
			assertModuleAnswer(t, err, pkcs11.CKR_TOKEN_WRITE_PROTECTED, "CKR_TOKEN_WRITE_PROTECTED")
			assert.ErrorContains(t, err, "open: pkcs11: 0xE2: CKR_TOKEN_WRITE_PROTECTED")
		})
	}
}

// TestModuleAnswer_Relogin has the answer to the login that a logged-out token
// needs: the PIN is locked, not only the token logged out.
func TestModuleAnswer_Relogin(t *testing.T) {
	t.Parallel()
	lib, f := newFakeLoginLib(t, 1)
	f.state = pkcs11.CKS_RW_PUBLIC_SESSION
	f.loginErr = pkcs11.Error(pkcs11.CKR_PIN_LOCKED)

	run, _ := failNTimes(1, errNotLoggedIn)
	assertModuleAnswer(t, lib.withSession(testSlot, run), pkcs11.CKR_PIN_LOCKED, "CKR_PIN_LOCKED")
	// the login is not tried again, and its answer is still known
	run, _ = failNTimes(1, errNotLoggedIn)
	assertModuleAnswer(t, lib.withSession(testSlot, run), pkcs11.CKR_PIN_LOCKED, "CKR_PIN_LOCKED")
}

// TestModuleError has the errors that moduleAnswer marks and those it does not.
func TestModuleError(t *testing.T) {
	t.Parallel()

	require.NoError(t, moduleAnswer(nil))

	// an error that is no answer of the module stays as it is
	var answer cryptoprov.PKCS11Error
	err := keyError(moduleAnswer(errors.WithStack(errKeyNotFound)), "key %q", "id")
	assert.False(t, errors.As(err, &answer))
	assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)

	// the message and the details are those of the error
	cause := errors.Wrap(pkcs11.Error(pkcs11.CKR_DEVICE_ERROR), "sign")
	err = moduleAnswer(cause)
	assertModuleAnswer(t, err, pkcs11.CKR_DEVICE_ERROR, "CKR_DEVICE_ERROR")
	assert.EqualError(t, err, cause.Error())
	assert.Contains(t, fmt.Sprintf("%+v", err), "errors_test.go")
	assert.Same(t, err, moduleAnswer(err))

	// the first answer is the one of the operation, not that of the cleanup
	// after it, which has its mark already
	err = moduleAnswer(errors.Join(
		errors.WithMessage(pkcs11.Error(pkcs11.CKR_PIN_LOCKED), "login"),
		moduleAnswer(pkcs11.Error(pkcs11.CKR_DEVICE_ERROR)),
	))
	assertModuleAnswer(t, err, pkcs11.CKR_PIN_LOCKED, "CKR_PIN_LOCKED")
	assert.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_DEVICE_ERROR))

	// a name that the message does not have, and a code without one
	err = moduleAnswer(pkcs11.Error(pkcs11.CKR_PIN_TOO_WEAK))
	assertModuleAnswer(t, err, pkcs11.CKR_PIN_TOO_WEAK, "CKR_PIN_TOO_WEAK")
	err = moduleAnswer(pkcs11.Error(0x209))
	assertModuleAnswer(t, err, 0x209, "CKR_PARAMETER_SET_NOT_SUPPORTED")
	err = moduleAnswer(pkcs11.Error(pkcs11.CKR_VENDOR_DEFINED + 1))
	assertModuleAnswer(t, err, pkcs11.CKR_VENDOR_DEFINED+1, "0x80000001")
}

// TestModuleAnswer_OnToken has the answers of the SoftHSM token: to DestroyKey
// of a key that may not be destroyed, and to a session on a slot it does not
// have.
func TestModuleAnswer_OnToken(t *testing.T) {
	requireP11(t)
	t.Parallel()
	ctx := t.Context()
	lib := p11lib

	// a pair of the session, which is gone with it: nothing destroys the
	// objects of a token that may not be destroyed
	session, err := lib.NewSession(lib.Slot.id)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, lib.Ctx.CloseSession(session)) })
	id := "undestroyable-" + rand.Text()
	attributes := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(id)),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, false),
		pkcs11.NewAttribute(pkcs11.CKA_DESTROYABLE, false),
	}
	params, err := marshalEcParams(elliptic.P256())
	require.NoError(t, err)
	_, _, err = lib.Ctx.GenerateKeyPair(session,
		[]*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA_KEY_PAIR_GEN, nil)},
		append(attributes[:len(attributes):len(attributes)], pkcs11.NewAttribute(pkcs11.CKA_ECDSA_PARAMS, params)),
		attributes)
	require.NoError(t, err)

	err = lib.DestroyKey(ctx, id)
	assertModuleAnswer(t, err, pkcs11.CKR_ACTION_PROHIBITED, "CKR_ACTION_PROHIBITED")
	assert.NotErrorIs(t, err, cryptoprov.ErrKeyNotFound)

	var answer cryptoprov.PKCS11Error
	err = lib.DestroyKey(ctx, id+"-missing")
	assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	assert.False(t, errors.As(err, &answer))

	const noSlot = ^uint(0) >> 1
	_, err = lib.NewSession(noSlot)
	assertModuleAnswer(t, err, pkcs11.CKR_SLOT_ID_INVALID, "CKR_SLOT_ID_INVALID")
	_, err = lib.listKeysOnSlot(ctx, noSlot, &cryptoprov.ListKeysRequest{})
	assertModuleAnswer(t, err, pkcs11.CKR_SLOT_ID_INVALID, "CKR_SLOT_ID_INVALID")

	// a session that the caller owns
	const noSession = pkcs11.SessionHandle(^uint(0) >> 1)
	_, err = lib.FindKeyPairOnSession(noSession, lib.Slot.id, id, "")
	assertModuleAnswer(t, err, pkcs11.CKR_SESSION_HANDLE_INVALID, "CKR_SESSION_HANDLE_INVALID")
	_, err = lib.GenerateECDSAKeyPairOnSession(noSession, lib.Slot.id, []byte(id), []byte(id), elliptic.P256())
	assertModuleAnswer(t, err, pkcs11.CKR_SESSION_HANDLE_INVALID, "CKR_SESSION_HANDLE_INVALID")
	_, err = lib.GenerateRSAKeyPairOnSession(noSession, lib.Slot.id, []byte(id), []byte(id), 2048, cryptoprov.KeyUsageSign)
	assertModuleAnswer(t, err, pkcs11.CKR_SESSION_HANDLE_INVALID, "CKR_SESSION_HANDLE_INVALID")
}
