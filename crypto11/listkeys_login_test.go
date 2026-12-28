//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"context"
	"crypto/elliptic"
	"testing"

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
