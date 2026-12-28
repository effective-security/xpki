//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"context"
	"crypto/elliptic"
	"testing"
	"time"

	"uuid"

	"github.com/effective-security/xpki/v2/cryptoprov"
	pkcs11 "github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// XPKI-133: another application may destroy or change a key after the search
// of a listing found it and before its attributes are read. The tests do it
// from a hook on the reads of a PKCS11Lib of their own.

var (
	errObjectGone    = pkcs11.Error(pkcs11.CKR_OBJECT_HANDLE_INVALID)
	errObjectChanged = pkcs11.Error(pkcs11.CKR_BUFFER_TOO_SMALL)
)

// attributeRead is one read of the attributes of an object.
type attributeRead struct {
	session pkcs11.SessionHandle
	object  pkcs11.ObjectHandle
	// details is set for the second read of a key, of its usage and size
	details bool
	// objects is how many different objects were read, this one included
	objects int
}

// newListLib returns a PKCS11Lib with n keys that share a label no other key
// has, and their IDs. before runs ahead of every attribute read of a listing,
// and its error is the one of the read.
func newListLib(t *testing.T, n int) (lib *PKCS11Lib, req cryptoprov.ListKeysRequest, ids []string, before *func(attributeRead) error) {
	t.Helper()
	lib = newReloginLib(t)
	label := "gone-" + uuid.NewV7().String()
	for range n {
		id := uuid.NewV7().String()
		_, err := lib.GenerateECDSAKeyPairOnSlot(t.Context(), lib.Slot.id, []byte(id), []byte(label), elliptic.P256())
		require.NoError(t, err)
		ids = append(ids, id)
		t.Cleanup(func() {
			err := lib.DestroyKey(context.Background(), id)
			if err != nil {
				// destroyed by the test
				assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
			}
			_, err = lib.KeyInfo(context.Background(), id, 0)
			assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound, "the test leaves no key")
		})
	}

	before = new(func(attributeRead) error)
	read := lib.ops.attributes
	seen := map[pkcs11.ObjectHandle]bool{}
	lib.ops.attributes = func(session pkcs11.SessionHandle, object pkcs11.ObjectHandle, template []*pkcs11.Attribute) ([]*pkcs11.Attribute, error) {
		if hook := *before; hook != nil {
			seen[object] = true
			err := hook(attributeRead{
				session: session,
				object:  object,
				details: template[0].Type != pkcs11.CKA_ID,
				objects: len(seen),
			})
			if err != nil {
				return nil, err
			}
		}
		return read(session, object, template)
	}
	return lib, cryptoprov.ListKeysRequest{
		Filter: cryptoprov.KeyFilter{Label: label},
	}, ids, before
}

// destroyObject destroys the key of the object, as another application does,
// and returns its ID.
func destroyObject(t *testing.T, lib *PKCS11Lib, read attributeRead) string {
	t.Helper()
	attributes, err := lib.Ctx.GetAttributeValue(read.session, read.object, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, nil),
	})
	require.NoError(t, err)
	id := string(attributes[0].Value)
	require.NoError(t, lib.DestroyKey(t.Context(), id))
	return id
}

// listIDs returns the IDs of every page of the listing.
func listIDs(t *testing.T, lib *PKCS11Lib, req cryptoprov.ListKeysRequest) []string {
	t.Helper()
	ids := []string{}
	for key, err := range cryptoprov.AllKeys(t.Context(), lib, &req) {
		require.NoError(t, err)
		ids = append(ids, key.ID)
	}
	return ids
}

// without returns ids but the ones that are gone.
func without(ids []string, gone ...string) []string {
	left := []string{}
	for _, id := range ids {
		found := false
		for _, g := range gone {
			found = found || g == id
		}
		if !found {
			left = append(left, id)
		}
	}
	return left
}

// A key that is destroyed while its page is read is left out, and every other
// key is listed once, whatever the size of the page.
func TestListKeys_DestroyedKey(t *testing.T) {
	requireP11(t)
	const keys = 5
	for _, tc := range []struct {
		name     string
		pageSize int
		fields   cryptoprov.KeyFields
		// object is the one to destroy, in the order they are read
		object  int
		details bool
	}{
		{name: "one page", object: 2},
		{name: "one page, before its details", object: 2, fields: cryptoprov.KeyFieldMetadata, details: true},
		{name: "first of a page", object: 1, pageSize: 2},
		{name: "last of a page", object: 2, pageSize: 2},
		{name: "a page of its own", object: 1, pageSize: 1},
		{name: "the last key", object: keys, pageSize: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lib, req, ids, before := newListLib(t, keys)
			req.PageSize = tc.pageSize
			req.Fields = tc.fields
			var gone string
			*before = func(read attributeRead) error {
				if gone == "" && read.objects == tc.object && read.details == tc.details {
					gone = destroyObject(t, lib, read)
				}
				return nil
			}
			got := listIDs(t, lib, req)
			require.NotEmpty(t, gone)
			assert.ElementsMatch(t, without(ids, gone), got)

			_, err := lib.KeyInfo(t.Context(), gone, 0)
			require.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
		})
	}

	t.Run("every key of a page", func(t *testing.T) {
		lib, req, ids, before := newListLib(t, keys)
		req.PageSize = 2
		gone := []string{}
		*before = func(read attributeRead) error {
			if len(gone) < req.PageSize {
				gone = append(gone, destroyObject(t, lib, read))
			}
			return nil
		}
		got := listIDs(t, lib, req)
		require.Len(t, gone, 2)
		assert.ElementsMatch(t, without(ids, gone...), got)
	})

	t.Run("every key", func(t *testing.T) {
		lib, req, _, before := newListLib(t, 2)
		*before = func(read attributeRead) error {
			destroyObject(t, lib, read)
			return nil
		}
		res, err := lib.ListKeys(t.Context(), &req)
		require.NoError(t, err)
		assert.NotNil(t, res.Keys)
		assert.Empty(t, res.Keys)
		assert.Empty(t, res.NextPageToken)
	})
}

// Keys that are destroyed one page after another do not hide the keys that
// follow them.
func TestListKeys_DestroyedInARow(t *testing.T) {
	requireP11(t)
	lib, req, ids, before := newListLib(t, 7)
	req.PageSize = 1
	gone := []string{}
	*before = func(read attributeRead) error {
		if len(gone) <= maxListAttempts {
			gone = append(gone, destroyObject(t, lib, read))
		}
		return nil
	}
	got := listIDs(t, lib, req)
	require.Len(t, gone, maxListAttempts+1)
	assert.ElementsMatch(t, without(ids, gone...), got)
}

// A token that keeps finding an object it does not let read fails the
// listing, which neither ends early nor goes on for ever.
func TestListKeys_ObjectsNeverReadable(t *testing.T) {
	requireP11(t)
	lib, req, _, before := newListLib(t, 3)
	req.PageSize = 1
	reads := 0
	*before = func(attributeRead) error {
		reads++
		return errObjectGone
	}
	res, err := lib.ListKeys(t.Context(), &req)
	require.ErrorIs(t, err, errObjectGone)
	assert.Nil(t, res)
	assert.Equal(t, maxListAttempts, reads)
}

// A key that changes while it is read is read again.
func TestListKeys_ChangedKey(t *testing.T) {
	requireP11(t)
	for _, details := range []bool{false, true} {
		lib, req, ids, before := newListLib(t, 3)
		req.Fields = cryptoprov.KeyFieldMetadata
		failures := 0
		*before = func(read attributeRead) error {
			if read.objects == 2 && read.details == details && failures < maxListAttempts-1 {
				failures++
				return errObjectChanged
			}
			return nil
		}
		assert.ElementsMatch(t, ids, listIDs(t, lib, req))
		assert.Equal(t, maxListAttempts-1, failures)
	}

	// one that changes all the time fails the listing
	lib, req, _, before := newListLib(t, 3)
	failures := 0
	*before = func(read attributeRead) error {
		if read.objects == 2 {
			failures++
			return errObjectChanged
		}
		return nil
	}
	res, err := lib.ListKeys(t.Context(), &req)
	require.ErrorIs(t, err, errObjectChanged)
	assert.Nil(t, res)
	assert.Equal(t, maxListAttempts, failures)
}

// Any other error fails the listing at once, as before.
func TestListKeys_OtherError(t *testing.T) {
	requireP11(t)
	for _, failure := range []pkcs11.Error{errDeviceError, errStaleHandle, errNotLoggedIn} {
		lib, req, _, before := newListLib(t, 2)
		reads := 0
		*before = func(read attributeRead) error {
			reads++
			if read.objects == 2 {
				return failure
			}
			return nil
		}
		res, err := lib.ListKeys(t.Context(), &req)
		require.ErrorIs(t, err, failure)
		assert.Nil(t, res)
		assert.Equal(t, 2, reads)
	}
}

// Without a login the token has no private objects, and after the next one
// they have other handles, so a logout makes every key look destroyed. The
// token is logged out at each step of a listing in turn. The listing then
// either has every key or fails: it never returns some of the keys, or none,
// as if they were all. Not parallel: it logs the process out of the token.
func TestListKeys_LoggedOutMeanwhile(t *testing.T) {
	requireP11(t)
	const keys = 3
	for _, tc := range []struct {
		name string
		// loginAgain is set when another PKCS11Lib of the process logs in to
		// the token at once, which lib does not see
		loginAgain bool
		// destroy is set when the first key is destroyed as well
		destroy bool
	}{
		{name: "logged out"},
		{name: "logged out, with a destroyed key", destroy: true},
		{name: "logged in again", loginAgain: true},
		{name: "logged in again, with a destroyed key", loginAgain: true, destroy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			complete := 0
			for step := 1; ; step++ {
				lib, req, ids, before := newListLib(t, keys)
				other := newReloginLib(t)
				steps := 0
				next := func() {
					steps++
					if steps != step {
						return
					}
					require.NoError(t, lib.Ctx.Logout(lib.Session))
					if tc.loginAgain {
						require.NoError(t, other.relogin(other.loginGen.Load()))
					}
				}
				gone := []string{}
				*before = func(read attributeRead) error {
					// the handle is valid until the logout
					if tc.destroy && len(gone) == 0 && steps < step {
						gone = append(gone, destroyObject(t, lib, read))
					}
					next()
					return nil
				}
				state := lib.ops.state
				lib.ops.state = func(session pkcs11.SessionHandle) (uint, error) {
					next()
					s, err := state(session)
					next()
					return s, err
				}

				res, err := lib.ListKeys(t.Context(), &req)
				reached := steps >= step
				lib.ops.state = state
				*before = nil
				if err != nil {
					require.ErrorIs(t, err, errNotLoggedIn, "step %d", step)
					assert.Nil(t, res)
				} else {
					got := []string{}
					for _, key := range res.Keys {
						got = append(got, key.ID)
					}
					assert.ElementsMatch(t, without(ids, gone...), got, "step %d", step)
					assert.Empty(t, res.NextPageToken)
					complete++
				}
				// the next listing logs in again
				assert.ElementsMatch(t, without(ids, gone...), listIDs(t, lib, req), "after step %d", step)
				if !reached {
					require.Greater(t, step, keys)
					break
				}
			}
			assert.Positive(t, complete)
		})
	}
}

// A re-login that the token has done and the PKCS11Lib has not recorded yet
// is one the listing sees. Not parallel: it logs the process out.
func TestListKeys_DuringRelogin(t *testing.T) {
	requireP11(t)
	lib, req, ids, before := newListLib(t, 5)
	loggedIn, release, relogin := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	login := lib.ops.login
	lib.ops.login = func(session pkcs11.SessionHandle, pin string) error {
		err := login(session, pin)
		close(loggedIn)
		<-release
		return err
	}
	started := false
	*before = func(read attributeRead) error {
		if read.objects == 3 && !started {
			started = true
			require.NoError(t, lib.Ctx.Logout(lib.Session))
			go func() { relogin <- lib.relogin(lib.loginGen.Load()) }()
			<-loggedIn
		}
		return nil
	}
	// the listing waits for the login
	time.AfterFunc(testBlocked, func() { close(release) })
	res, err := lib.ListKeys(t.Context(), &req)
	require.True(t, started)
	require.NoError(t, <-relogin)
	require.NoError(t, err)
	assert.Len(t, res.Keys, len(ids))
	assert.Empty(t, res.NextPageToken)
}

// The token logs in all the time: the listing fails instead of starting over
// for ever.
func TestListKeys_LoginNeverSettles(t *testing.T) {
	requireP11(t)
	lib, req, _, _ := newListLib(t, 1)
	state := lib.ops.state
	lib.ops.state = func(session pkcs11.SessionHandle) (uint, error) {
		require.NoError(t, lib.logins.slot(lib.Slot.id).login(func() error { return nil }))
		return state(session)
	}
	res, err := lib.ListKeys(t.Context(), &req)
	lib.ops.state = state
	require.ErrorIs(t, err, errLoginChanged)
	assert.Nil(t, res)
}

// After a logout and a login the keys may have another order, so a page after
// the first cannot be found again and the listing fails.
func TestListKeys_LoginOnLaterPage(t *testing.T) {
	requireP11(t)
	const pageSize = 2
	for _, tc := range []struct {
		name       string
		loginAgain bool
		want       error
	}{
		{name: "logged in again", loginAgain: true, want: cryptoprov.ErrInvalidPageToken},
		{name: "logged out", want: errNotLoggedIn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for object := pageSize + 1; object <= 2*pageSize; object++ {
				lib, req, _, before := newListLib(t, 3*pageSize)
				other := newReloginLib(t)
				req.PageSize = pageSize
				*before = func(read attributeRead) error {
					if read.objects == object {
						*before = nil
						require.NoError(t, lib.Ctx.Logout(lib.Session))
						if tc.loginAgain {
							require.NoError(t, other.relogin(other.loginGen.Load()))
						}
					}
					return nil
				}
				listed := 0
				var last error
				for _, err := range cryptoprov.AllKeys(t.Context(), lib, &req) {
					if err != nil {
						last = err
						break
					}
					listed++
				}
				require.ErrorIs(t, last, tc.want)
				assert.Equal(t, pageSize, listed, "the first page")
			}
		})
	}
}

// A login counts when it changed the state of the token, and count waits for
// one that has started.
func TestSlotLogins(t *testing.T) {
	t.Parallel()
	var c slotLogins
	require.NoError(t, c.login(func() error { return nil }))
	assert.Equal(t, uint64(1), c.count())
	loggedIn := pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN)
	require.ErrorIs(t, c.login(func() error { return loggedIn }), loggedIn)
	assert.Equal(t, uint64(1), c.count())

	started, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- c.login(func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	counted := make(chan uint64, 1)
	go func() { counted <- c.count() }()
	select {
	case n := <-counted:
		assert.Fail(t, "count returned during a login", "%d", n)
	case <-time.After(testBlocked):
	}
	assert.Equal(t, uint64(1), c.atLeast(), "does not wait")
	close(release)
	require.NoError(t, <-done)
	assert.Equal(t, uint64(2), <-counted)
}

// KeyInfo of a key that is destroyed after it was found is ErrKeyNotFound.
func TestKeyInfo_DestroyedMeanwhile(t *testing.T) {
	requireP11(t)
	for _, details := range []bool{false, true} {
		lib, _, ids, before := newListLib(t, 1)
		gone := false
		*before = func(read attributeRead) error {
			if !gone && read.details == details {
				gone = true
				destroyObject(t, lib, read)
			}
			return nil
		}
		_, err := lib.KeyInfo(t.Context(), ids[0], 0)
		require.True(t, gone)
		require.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	}
}

// KeyInfo does not take a key for destroyed when the token was logged out, and
// in again by another PKCS11Lib, after the key was found: it reads the key
// again.
func TestKeyInfo_LoginMeanwhile(t *testing.T) {
	requireP11(t)
	lib, _, ids, before := newListLib(t, 1)
	other := newReloginLib(t)
	*before = func(attributeRead) error {
		*before = nil
		require.NoError(t, lib.Ctx.Logout(lib.Session))
		return other.relogin(other.loginGen.Load())
	}
	key, err := lib.KeyInfo(t.Context(), ids[0], 0)
	require.NoError(t, err)
	assert.Equal(t, ids[0], key.ID)
}

// A login to another token does not concern a listing, and a page token does
// not pass for one of the module loaded again.
func TestModuleLogins(t *testing.T) {
	t.Parallel()
	var logins, reloaded moduleLogins
	lib, _ := newFakeLib(1)
	lib.logins = &logins
	session, err := lib.ops.open(testSlot)
	require.NoError(t, err)
	login, err := lib.currentLogin(testSlot, session)
	require.NoError(t, err)

	require.NoError(t, logins.slot(testSlot+1).login(func() error { return nil }))
	require.NoError(t, lib.sameLogin(session, login))

	other := tokenLogin{
		slot:  reloaded.slot(testSlot),
		count: login.count,
		state: login.state,
	}
	assert.NotEqual(t, login.marker(), other.marker())
	loggedOut := login
	loggedOut.state = pkcs11.CKS_RO_PUBLIC_SESSION
	assert.NotEqual(t, login.marker(), loggedOut.marker(), "a logout is not counted")

	require.NoError(t, logins.slot(testSlot).login(func() error { return nil }))
	require.ErrorIs(t, lib.sameLogin(session, login), errLoginChanged)
}
