//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"context"
	"crypto/elliptic"
	"testing"
	"time"

	"uuid"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	pkcs11 "github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// XPKI-142: after a login the token may have another search order, in which
// the offset of a page token is another place. The page token is refused then,
// so that a listing does not miss a key. Not parallel: it logs the process out.
func TestListKeys_PageTokenOfAnotherLogin(t *testing.T) {
	requireP11(t)
	for _, tc := range []struct {
		name string
		// login is what happens between two pages
		login func(t *testing.T, lib, other *PKCS11Lib)
		valid bool
	}{
		{
			name:  "same login",
			login: func(*testing.T, *PKCS11Lib, *PKCS11Lib) {},
			valid: true,
		},
		{
			name: "login of a token that is logged in to",
			login: func(t *testing.T, _, other *PKCS11Lib) {
				require.NoError(t, other.relogin(other.loginGen.Load()))
			},
			valid: true,
		},
		{
			name: "logged out",
			login: func(t *testing.T, lib, _ *PKCS11Lib) {
				require.NoError(t, lib.Ctx.Logout(lib.Session))
			},
		},
		{
			name: "logged in again by another PKCS11Lib",
			login: func(t *testing.T, lib, other *PKCS11Lib) {
				require.NoError(t, lib.Ctx.Logout(lib.Session))
				require.NoError(t, other.relogin(other.loginGen.Load()))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lib, req, ids, _ := newListLib(t, 3)
			other := newReloginLib(t)
			first := req
			first.PageSize = 2
			page, err := lib.ListKeys(t.Context(), &first)
			require.NoError(t, err)
			require.Len(t, page.Keys, 2)
			require.NotEmpty(t, page.NextPageToken)

			tc.login(t, lib, other)
			next := first
			next.PageToken = page.NextPageToken
			// the page token is of the token, not of the PKCS11Lib
			for _, l := range []*PKCS11Lib{lib, other} {
				res, err := l.ListKeys(t.Context(), &next)
				if tc.valid {
					require.NoError(t, err)
					assert.Len(t, res.Keys, 1)
					continue
				}
				require.ErrorIs(t, err, cryptoprov.ErrInvalidPageToken)
				assert.Nil(t, res)
			}
			// a listing from the start has every key
			assert.ElementsMatch(t, ids, listIDs(t, lib, first))
		})
	}
}

// A page token without a login, as an earlier version made it, is refused.
func TestListKeys_PageTokenWithoutLogin(t *testing.T) {
	requireP11(t)
	lib, req, _, _ := newListLib(t, 2)
	var err error
	req.PageToken, err = cryptoprov.NewPageToken(&req, cryptoprov.PageCursor{Offset: 1})
	require.NoError(t, err)
	_, err = lib.ListKeys(t.Context(), &req)
	require.ErrorIs(t, err, cryptoprov.ErrInvalidPageToken)
}

// Another application that destroys every key the listing finds, and creates
// one that is found next, does not keep the listing from returning.
func TestListKeys_KeysNeverLast(t *testing.T) {
	requireP11(t)
	lib, req, _, before := newListLib(t, 1)
	req.PageSize = 1
	const tooMany = 300
	reads := 0
	*before = func(read attributeRead) error {
		reads++
		if reads > tooMany {
			// ends the listing of a version without a limit
			return errDeviceError
		}
		destroyObject(t, lib, read)
		id := uuid.NewV7().String()
		_, err := lib.GenerateECDSAKeyPairOnSlot(context.Background(), lib.Slot.id, []byte(id), []byte(req.Filter.Label), elliptic.P256())
		require.NoError(t, err)
		t.Cleanup(func() {
			if err := lib.DestroyKey(context.Background(), id); err != nil {
				assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
			}
		})
		return nil
	}
	res, err := lib.ListKeys(t.Context(), &req)
	*before = nil
	require.ErrorIs(t, err, errObjectGone)
	assert.Nil(t, res)
	assert.Less(t, reads, tooMany)
}

// XPKI-143: an operation that failed because the token was logged out is run
// again also when another PKCS11Lib logged in to the token before the state of
// the session was checked. It is run again once.
func TestWithSession_LoginOfAnotherLib(t *testing.T) {
	requireP11(t)
	lib, other := newReloginLib(t), newReloginLib(t)
	for _, failure := range []error{errNotLoggedIn, errObjectGone, errKeyNotFound} {
		runs := 0
		err := lib.withSession(lib.Slot.id, func(pkcs11.SessionHandle) error {
			runs++
			if runs > 1 {
				return nil
			}
			require.NoError(t, lib.Ctx.Logout(lib.Session))
			require.NoError(t, other.relogin(other.loginGen.Load()))
			return errors.WithStack(failure)
		})
		require.NoError(t, err)
		assert.Equal(t, 2, runs)

		// without a login in between the error is that of the operation
		runs = 0
		err = lib.withSession(lib.Slot.id, func(pkcs11.SessionHandle) error {
			runs++
			return errors.WithStack(failure)
		})
		require.ErrorIs(t, err, failure)
		assert.Equal(t, 1, runs)
	}
}

// The state of a session is asked, and the token has made a login that is not
// counted yet: withSession waits for it.
func TestWithSession_LoginInProgress(t *testing.T) {
	requireP11(t)
	lib, other := newReloginLib(t), newReloginLib(t)
	loggedIn, release, relogin := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	login := other.ops.login
	other.ops.login = func(session pkcs11.SessionHandle, pin string) error {
		err := login(session, pin)
		close(loggedIn)
		<-release
		return err
	}
	runs := 0
	err := lib.withSession(lib.Slot.id, func(pkcs11.SessionHandle) error {
		runs++
		if runs > 1 {
			return nil
		}
		require.NoError(t, lib.Ctx.Logout(lib.Session))
		go func() { relogin <- other.relogin(other.loginGen.Load()) }()
		<-loggedIn
		time.AfterFunc(testBlocked, func() { close(release) })
		return errors.WithStack(errNotLoggedIn)
	})
	require.NoError(t, <-relogin)
	require.NoError(t, err)
	assert.Equal(t, 2, runs)
}

// notLoginSlot makes the slot of lib one that lib does not log in to, as a slot
// that Token returns the KeyManager of, until the test ends.
func notLoginSlot(t *testing.T, lib *PKCS11Lib) {
	t.Helper()
	slot := lib.Slot
	other := *slot
	other.flags &^= pkcs11.CKF_LOGIN_REQUIRED
	lib.Slot = &other
	t.Cleanup(func() { lib.Slot = slot })
}

// On a slot that another PKCS11Lib logs in to, an operation is run again too.
func TestWithSession_LoginOnOtherSlot(t *testing.T) {
	requireP11(t)
	lib, other := newReloginLib(t), newReloginLib(t)
	notLoginSlot(t, lib)
	runs := 0
	err := lib.withSession(lib.Slot.id, func(pkcs11.SessionHandle) error {
		runs++
		if runs > 1 {
			return nil
		}
		require.NoError(t, other.Ctx.Logout(other.Session))
		require.NoError(t, other.relogin(other.loginGen.Load()))
		return errors.WithStack(errNotLoggedIn)
	})
	require.NoError(t, err)
	assert.Equal(t, 2, runs)
}

// A key that the search does not find, since the token was logged out just
// before it, is not one that the token does not have.
func TestKeyInfo_LoggedOutBeforeSearch(t *testing.T) {
	requireP11(t)
	for _, tc := range []struct {
		name      string
		loginSlot bool
	}{
		{name: "login slot, each time", loginSlot: true},
		{name: "another slot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lib, _, ids, _ := newListLib(t, 1)
			if !tc.loginSlot {
				notLoginSlot(t, lib)
			}
			state := lib.ops.state
			lib.ops.state = func(session pkcs11.SessionHandle) (uint, error) {
				s, err := state(session)
				if err == nil && !publicSession(s) {
					require.NoError(t, lib.Ctx.Logout(lib.Session))
				}
				return s, err
			}
			_, err := lib.KeyInfo(t.Context(), ids[0], 0)
			lib.ops.state = state
			require.ErrorIs(t, err, errNotLoggedIn)
			assert.NotErrorIs(t, err, cryptoprov.ErrKeyNotFound)
			// for the cleanup, also of a slot that lib does not log in to
			require.NoError(t, lib.relogin(lib.loginGen.Load()))
		})
	}
}

// XPKI-144: the private key of a token that is logged out is invisible and the
// public one is not. DestroyKey logs in again and destroys both; it does not
// destroy the public key alone and report success.
func TestDestroyKey_LoggedOut(t *testing.T) {
	requireP11(t)
	privateKeys := func(lib *PKCS11Lib, req cryptoprov.ListKeysRequest) int {
		return len(listIDs(t, lib, req))
	}
	t.Run("before", func(t *testing.T) {
		lib, req, ids, _ := newListLib(t, 1)
		require.NoError(t, lib.Ctx.Logout(lib.Session))
		require.NoError(t, lib.DestroyKey(t.Context(), ids[0]))
		assert.Zero(t, privateKeys(lib, req))
	})
	t.Run("between the login and the search", func(t *testing.T) {
		lib, req, ids, _ := newListLib(t, 1)
		state := lib.ops.state
		done := false
		lib.ops.state = func(session pkcs11.SessionHandle) (uint, error) {
			s, err := state(session)
			if !done {
				done = true
				require.NoError(t, lib.Ctx.Logout(lib.Session))
			}
			return s, err
		}
		require.NoError(t, lib.DestroyKey(t.Context(), ids[0]))
		require.True(t, done)
		assert.Zero(t, privateKeys(lib, req))
	})
	t.Run("a slot that lib does not log in to", func(t *testing.T) {
		lib, req, ids, _ := newListLib(t, 1)
		notLoginSlot(t, lib)
		require.NoError(t, lib.Ctx.Logout(lib.Session))
		err := lib.DestroyKey(t.Context(), ids[0])
		require.ErrorIs(t, err, errNotLoggedIn)

		require.NoError(t, lib.relogin(lib.loginGen.Load()))
		assert.Equal(t, 1, privateKeys(lib, req))
		_, err = lib.KeyInfo(t.Context(), ids[0], cryptoprov.KeyFieldPublicKey)
		require.NoError(t, err, "the public key is left too")
	})
	t.Run("a key without the private half", func(t *testing.T) {
		lib, _, ids, _ := newListLib(t, 1)
		require.NoError(t, lib.withSession(lib.Slot.id, func(session pkcs11.SessionHandle) error {
			handle, err := lib.findKey(session, ids[0], "", pkcs11.CKO_PRIVATE_KEY, ^uint(0))
			if err != nil {
				return err
			}
			return lib.Ctx.DestroyObject(session, handle)
		}))
		require.NoError(t, lib.DestroyKey(t.Context(), ids[0]))
		require.ErrorIs(t, lib.DestroyKey(t.Context(), ids[0]), cryptoprov.ErrKeyNotFound)
	})
}

// slowPIN is a token configuration that asks for the PIN.
type slowPIN struct {
	TokenConfig
	asked, answer chan struct{}
}

func (c slowPIN) Pin() string {
	close(c.asked)
	<-c.answer
	return c.TokenConfig.Pin()
}

// A PKCS11Lib that waits for its PIN does not hold up the others on the token.
func TestInit_WaitsForPIN(t *testing.T) {
	requireP11(t)
	lib, req, ids, _ := newListLib(t, 1)
	config := slowPIN{
		TokenConfig: loadTestConfig(t),
		asked:       make(chan struct{}),
		answer:      make(chan struct{}),
	}
	opened := make(chan error, 1)
	go func() {
		l, err := Init(config)
		if err == nil {
			err = l.Close()
		}
		opened <- err
	}()
	<-config.asked
	listed := make(chan error, 1)
	go func() {
		res, err := lib.ListKeys(context.Background(), &req)
		if err == nil && len(res.Keys) != len(ids) {
			err = errors.Errorf("%d keys", len(res.Keys))
		}
		listed <- err
	}()
	select {
	case err := <-listed:
		assert.NoError(t, err)
	case <-time.After(testDeadline):
		assert.Fail(t, "the listing waits for the PIN of another PKCS11Lib")
	}
	close(config.answer)
	require.NoError(t, <-opened)
}
