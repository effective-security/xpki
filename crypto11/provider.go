//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"context"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/miekg/pkcs11"
)

// metaKeyType is the KeyInfo.Meta entry with the PKCS#11 key type name of a
// key whose family cryptoprov has no type for, such as DSA.
const metaKeyType = "key_type"

// protectionAttributes are the CK_BBOOL attributes that say whether the value
// of a key can leave the token, with the KeyInfo.Meta key each is reported
// under. readKeyDetails reads them with the usage and the size.
var protectionAttributes = []struct {
	attribute uint
	meta      string
}{
	{pkcs11.CKA_EXTRACTABLE, cryptoprov.MetaExtractable},
	{pkcs11.CKA_SENSITIVE, cryptoprov.MetaSensitive},
	{pkcs11.CKA_ALWAYS_SENSITIVE, cryptoprov.MetaAlwaysSensitive},
	{pkcs11.CKA_NEVER_EXTRACTABLE, cryptoprov.MetaNeverExtractable},
}

func init() {
	_ = cryptoprov.Register(ProviderName, LoadProvider)
}

// LoadProvider provides loader for crypto11 provider
func LoadProvider(cfg cryptoprov.TokenConfig) (cryptoprov.Provider, error) {
	p, err := Init(cfg)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// Type returns cryptoprov.ProviderTypePKCS11.
func (lib *PKCS11Lib) Type() cryptoprov.ProviderType {
	return cryptoprov.ProviderTypePKCS11
}

// Region returns cryptoprov.RegionLocal: the PKCS#11 module runs in the
// process, wherever the HSM behind it is.
func (lib *PKCS11Lib) Region() string {
	return cryptoprov.RegionLocal
}

// Ensure compiles
var _ cryptoprov.Provider = (*PKCS11Lib)(nil)
var _ cryptoprov.KeyManager = (*PKCS11Lib)(nil)
var _ cryptoprov.TokenManager = (*PKCS11Lib)(nil)

// keyTypes maps the cryptoprov key types to their CKA_KEY_TYPE.
var keyTypes = map[string]uint{
	certutil.KeyTypeRSA:   pkcs11.CKK_RSA,
	certutil.KeyTypeECDSA: pkcs11.CKK_EC,
	certutil.KeyTypeMLDSA: ckkMLDSA,
}

// mldsaSizes maps the CKA_PARAMETER_SET values to the parameter set number
// of KeyInfo.Size.
var mldsaSizes = map[uint]int{
	ckpMLDSA44: cryptoprov.MLDSA44,
	ckpMLDSA65: cryptoprov.MLDSA65,
	ckpMLDSA87: cryptoprov.MLDSA87,
}

// optionalAttributeErrors are the results of C_GetAttributeValue for an
// attribute the object does not have or does not reveal. The key details
// they would supply are left out instead of failing the call.
var optionalAttributeErrors = []pkcs11.Error{
	pkcs11.CKR_ATTRIBUTE_TYPE_INVALID,
	pkcs11.CKR_ATTRIBUTE_SENSITIVE,
}

// goneObjectErrors are the results of C_GetAttributeValue for an object that
// was destroyed after a search found it.
var goneObjectErrors = []pkcs11.Error{
	pkcs11.CKR_OBJECT_HANDLE_INVALID,
}

// changedObjectErrors are the results of C_GetAttributeValue for an object
// that was changed after the call that read the size of the attribute.
var changedObjectErrors = []pkcs11.Error{
	pkcs11.CKR_BUFFER_TOO_SMALL,
}

// ListTokens returns the tokens of the PKCS#11 module that have a serial
// number or a label; Current marks the one lib is logged in to.
func (lib *PKCS11Lib) ListTokens(ctx context.Context) ([]cryptoprov.TokenInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, errors.WithStack(err)
	}
	list, err := lib.TokensInfo()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return tokenInfos(list, &lib.Slot.id), nil
}

// Token returns the KeyManager of the token in slot slotID. Only the token
// lib is logged in to shows its private keys and is logged in again after a
// logout (XPKI-110); on another slot the manager sees what the token gives
// a public session. It fails after Close.
func (lib *PKCS11Lib) Token(slotID uint) (cryptoprov.KeyManager, error) {
	if err := lib.enter(); err != nil {
		return nil, err
	}
	lib.exit()
	return &tokenKeyManager{
		lib:  lib,
		slot: slotID,
	}, nil
}

// tokenKeyManager is the cryptoprov.KeyManager of one slot of lib.
type tokenKeyManager struct {
	lib  *PKCS11Lib
	slot uint
}

func (m *tokenKeyManager) ListKeys(ctx context.Context, req *cryptoprov.ListKeysRequest) (*cryptoprov.ListKeysResponse, error) {
	return m.lib.listKeysOnSlot(ctx, m.slot, req)
}

func (m *tokenKeyManager) KeyInfo(ctx context.Context, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	return m.lib.keyInfoOnSlot(ctx, m.slot, keyID, fields)
}

func (m *tokenKeyManager) DestroyKey(ctx context.Context, keyID string) error {
	return m.lib.destroyKeyOnSlot(ctx, m.slot, keyID)
}

// ListKeys returns one page of the private keys of the token lib is logged
// in to.
//
// The filter becomes the C_FindObjectsInit template where it can: the
// private key class, CKA_KEY_TYPE for one type, CKA_LABEL for the exact
// label, and CKA_SIGN or, for RSA keys, CKA_DECRYPT for one usage. A label
// prefix, several types and a usage of either kind are checked on the
// attributes of each candidate, at most a page of candidates per call. The
// usage is what the token says: CKA_SIGN, and CKA_DECRYPT of an RSA key. A
// key GenerateKey created has only the usage it was asked for; a key
// created without one of the attributes has the token's default, which is
// true for both on SoftHSM. A PKCS#11 object has no
// tags, so a filter on tags is a wrapped cryptoprov.ErrNotSupported, and it
// has no state: every key is enabled.
//
// The page token is the offset in the search order of the token, so a key
// created or destroyed between two pages can be repeated or missed. A key that
// is destroyed while its page is read is left out, and one that is changed
// meanwhile is read again. A token that is logged out meanwhile is an error,
// so that it does not seem to have fewer keys (XPKI-133).
//
// A page token is valid for one login to the token, since the token may have
// another search order after the next one. After a logout, and in another
// process, it is a wrapped cryptoprov.ErrInvalidPageToken, and the listing has
// to start again (XPKI-142).
//
// Attributes are read for the keys of the page only: ID, label, type and
// class always, and usage and size with cryptoprov.KeyFieldMetadata. ctx is
// checked between the batches of the search and between keys; a PKCS#11
// call that has started is not interrupted.
//
// It uses its own read-only session rather than a pooled RW one, so a
// write-protected token can still be listed. Private keys are visible only
// to a logged-in session, and a logged-out token lists none without an
// error, so the session state is checked first and the token is logged in
// again when needed (XPKI-110).
func (lib *PKCS11Lib) ListKeys(ctx context.Context, req *cryptoprov.ListKeysRequest) (*cryptoprov.ListKeysResponse, error) {
	return lib.listKeysOnSlot(ctx, lib.Slot.id, req)
}

// KeyInfo describes the private key with CKA_ID keyID on the token lib is
// logged in to: every field of the Metadata and State groups and, with
// cryptoprov.KeyFieldPublicKey, the PEM public key of its pair. A key the
// token does not have is a wrapped cryptoprov.ErrKeyNotFound. ctx bounds
// the wait for a session.
func (lib *PKCS11Lib) KeyInfo(ctx context.Context, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	return lib.keyInfoOnSlot(ctx, lib.Slot.id, keyID, fields)
}

// DestroyKey destroys the private and the public key objects with CKA_ID
// keyID on the token lib is logged in to. One missing half is tolerated; a
// key with neither is a wrapped cryptoprov.ErrKeyNotFound. The private key of a
// token that is logged out is invisible, not missing: nothing is destroyed then
// before another login (XPKI-144). ctx bounds the wait for a session.
func (lib *PKCS11Lib) DestroyKey(ctx context.Context, keyID string) error {
	return lib.destroyKeyOnSlot(ctx, lib.Slot.id, keyID)
}

// keySearch is a key filter as a PKCS#11 search: the template the token
// evaluates and the conditions left to check on each candidate.
type keySearch struct {
	template []*pkcs11.Attribute

	labelPrefix string
	// types is set when the filter names several types
	types []string
	// usage is set when the filter accepts either usage
	usage cryptoprov.KeyUsage
}

// newKeySearch returns the search for f, or false when no key of a token can
// pass it: a type PKCS#11 does not have, or states without enabled.
func newKeySearch(f *cryptoprov.KeyFilter) (*keySearch, bool) {
	if len(f.States) > 0 && !slices.Contains(f.States, cryptoprov.KeyStateEnabled) {
		return nil, false
	}
	s := &keySearch{
		template: []*pkcs11.Attribute{
			pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY),
		},
		labelPrefix: f.LabelPrefix,
	}

	types := slices.Compact(slices.Sorted(slices.Values(f.Types)))
	switch len(types) {
	case 0:
	case 1:
		keyType, ok := keyTypes[types[0]]
		if !ok {
			return nil, false
		}
		s.template = append(s.template, pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, keyType))
	default:
		s.types = types
	}
	if f.Label != "" {
		s.template = append(s.template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, []byte(f.Label)))
	}
	switch f.Usage {
	case 0:
	case cryptoprov.KeyUsageSign:
		s.template = append(s.template, pkcs11.NewAttribute(pkcs11.CKA_SIGN, true))
	case cryptoprov.KeyUsageEncrypt:
		// only an RSA key decrypts, whatever a token sets CKA_DECRYPT to
		// on the others
		if len(types) > 0 && !slices.Contains(types, certutil.KeyTypeRSA) {
			return nil, false
		}
		if len(types) != 1 {
			s.types = nil
			s.template = append(s.template, pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_RSA))
		}
		s.template = append(s.template, pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true))
	default:
		s.usage = f.Usage
	}
	return s, true
}

// filtersCandidates reports whether a condition is left to check on the
// attributes of each candidate.
func (s *keySearch) filtersCandidates() bool {
	return s.labelPrefix != "" || len(s.types) > 0 || s.usage != 0
}

// match reports whether key passes the conditions the template does not
// have.
func (s *keySearch) match(key *cryptoprov.KeyInfo) bool {
	if !strings.HasPrefix(key.Label, s.labelPrefix) {
		return false
	}
	if len(s.types) > 0 && !slices.Contains(s.types, key.Type) {
		return false
	}
	return s.usage == 0 || key.Usage&s.usage != 0
}

func (lib *PKCS11Lib) listKeysOnSlot(ctx context.Context, slotID uint, req *cryptoprov.ListKeysRequest) (_ *cryptoprov.ListKeysResponse, err error) {
	defer func() { err = moduleAnswer(err) }()
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if len(req.Filter.Tags) > 0 {
		return nil, errors.Wrap(cryptoprov.ErrNotSupported, "a PKCS#11 key has no tags to filter on")
	}
	cursor, err := cryptoprov.ParsePageToken(req)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.WithStack(err)
	}
	search, ok := newKeySearch(&req.Filter)
	if !ok {
		return &cryptoprov.ListKeysResponse{Keys: []cryptoprov.KeyInfo{}}, nil
	}

	if err := lib.enter(); err != nil {
		return nil, err
	}
	defer lib.exit()

	gen := lib.loginGen.Load()
	sh, err := lib.Ctx.OpenSession(slotID, pkcs11.CKF_SERIAL_SESSION)
	if err != nil {
		return nil, errors.WithMessagef(err, "OpenSession on slot %d", slotID)
	}
	defer func() {
		_ = lib.Ctx.CloseSession(sh)
	}()
	if lib.isLoginSlot(slotID) {
		state, err := lib.ops.state(sh)
		if err != nil {
			return nil, errors.WithMessagef(err, "GetSessionInfo on slot %d", slotID)
		}
		if publicSession(state) {
			if err := lib.relogin(gen); err != nil {
				return nil, errors.WithMessage(err, "re-login for a logged-out token")
			}
		}
	}
	return lib.listKeysOnSession(ctx, sh, slotID, req, search, cursor)
}

// maxListAttempts is how often a listing reads a key that changes while it is
// read, searches again after another login, and finds a key that it cannot
// read.
const maxListAttempts = 3

// maxListSearches is how often a listing searches for one page. Another
// application that destroys the keys of the page each time, faster than they
// are read, does not keep it going for ever.
const maxListSearches = 32

// errLoginChanged is the error of a search whose handles belong to an earlier
// login. listKeysOnSession then searches again.
var errLoginChanged = errors.New("the login to the token changed during the listing")

// pageGoneError is the error of a search that found keys none of which is
// left. listKeysOnSession then searches again.
type pageGoneError struct {
	// first is the handle of the first key
	first pkcs11.ObjectHandle
	// err is the error of the last read
	err error
}

func (e *pageGoneError) Error() string { return e.err.Error() }
func (e *pageGoneError) Unwrap() error { return e.err }

// tokenLogin is the login of a token as a session sees it.
type tokenLogin struct {
	slot *slotLogins
	// count is the number of logins to the token
	count uint64
	// state is the CKS_* session state
	state uint
}

// marker names the login in a page token.
func (l tokenLogin) marker() string {
	return fmt.Sprintf("%s.%d.%d", l.slot.epoch, l.count, l.state)
}

// currentLogin returns the login that the operations after the call run
// under, for as long as sameLogin finds no other.
func (lib *PKCS11Lib) currentLogin(slotID uint, session pkcs11.SessionHandle) (tokenLogin, error) {
	// the count before the state here, and after it in sameLogin: between a
	// logged-in state and another one, a logout needs a login that is counted
	slot := lib.logins.slot(slotID)
	count := slot.count()
	state, err := lib.ops.state(session)
	if err != nil {
		return tokenLogin{}, errors.WithMessage(err, "GetSessionInfo")
	}
	return tokenLogin{
		slot:  slot,
		count: count,
		state: state,
	}, nil
}

// sameLogin returns errLoginChanged when the token was logged out, or in,
// after currentLogin returned login.
func (lib *PKCS11Lib) sameLogin(session pkcs11.SessionHandle, login tokenLogin) error {
	state, err := lib.ops.state(session)
	if err != nil {
		return errors.WithMessage(err, "GetSessionInfo")
	}
	if state != login.state || login.slot.count() != login.count {
		return errors.WithStack(errLoginChanged)
	}
	return nil
}

// sameSearchLogin returns an error when a search under login may have missed a
// private key because the token was logged out meanwhile. withSession runs the
// operation again for that error.
func (lib *PKCS11Lib) sameSearchLogin(session pkcs11.SessionHandle, login tokenLogin) error {
	err := lib.sameLogin(session, login)
	if errors.Is(err, errLoginChanged) {
		return errors.WithMessage(pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN), "the login to the token changed during the search")
	}
	return err
}

// privateKeysVisible returns an error when a search under login may have missed
// a private key: as sameSearchLogin, and when the token needs a login that the
// session does not have.
func (lib *PKCS11Lib) privateKeysVisible(slotID uint, session pkcs11.SessionHandle, login tokenLogin) error {
	if publicSession(login.state) {
		info, err := lib.Ctx.GetTokenInfo(slotID)
		if err != nil {
			return errors.WithMessagef(err, "GetTokenInfo on slot %d", slotID)
		}
		if info.Flags&pkcs11.CKF_LOGIN_REQUIRED != 0 {
			return errors.WithMessage(pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN), "the token is logged out")
		}
	}
	return lib.sameSearchLogin(session, login)
}

// listKeysOnSession returns the page of the search that starts at cursor, on
// the session sh of slotID.
//
// The search is run again when the token was logged in to meanwhile, since a
// logout makes the handles of all private keys invalid, and when every key it
// found was destroyed, so that the page has the keys that took their place.
// A token that is logged out is an error: it would seem to have no keys. So is
// a page token of another login: the token may have another search order since,
// in which the offset is another place (XPKI-142).
func (lib *PKCS11Lib) listKeysOnSession(ctx context.Context, sh pkcs11.SessionHandle, slotID uint, req *cryptoprov.ListKeysRequest, search *keySearch, cursor cryptoprov.PageCursor) (*cryptoprov.ListKeysResponse, error) {
	loggedIn := lib.isLoginSlot(slotID)
	var (
		loginChanges int
		unreadable   pkcs11.ObjectHandle
		unreadCount  int
	)
	for searches := 1; ; searches++ {
		login, err := lib.currentLogin(slotID, sh)
		if err != nil {
			return nil, err
		}
		if publicSession(login.state) {
			if loggedIn {
				return nil, errors.WithMessage(pkcs11.Error(pkcs11.CKR_USER_NOT_LOGGED_IN), "the token was logged out during the listing")
			}
		} else {
			loggedIn = true
		}
		if req.PageToken != "" && cursor.Marker != login.marker() {
			return nil, errors.Wrap(cryptoprov.ErrInvalidPageToken, "the login to the token changed after the page before")
		}

		res, err := lib.listKeysWindow(ctx, sh, login, req, search, cursor.Offset)
		var pageGone *pageGoneError
		switch {
		case err == nil:
			return res, nil
		case errors.Is(err, errLoginChanged):
			loginChanges++
			if loginChanges == maxListAttempts || searches >= maxListSearches {
				return nil, err
			}
		case errors.As(err, &pageGone):
			// other keys each time are progress; the same one is a key
			// that the token finds and does not let read
			if unreadCount == 0 || pageGone.first != unreadable {
				unreadable, unreadCount = pageGone.first, 0
			}
			unreadCount++
			if unreadCount == maxListAttempts || searches == maxListSearches {
				return nil, pageGone.err
			}
		default:
			return nil, err
		}
		logger.KV(xlog.DEBUG, "reason", "search_again", "offset", cursor.Offset, "err", err)
	}
}

// listKeysWindow is one search of listKeysOnSession, under login. It returns
// errLoginChanged or a pageGoneError for a search to run again.
func (lib *PKCS11Lib) listKeysWindow(ctx context.Context, sh pkcs11.SessionHandle, login tokenLogin, req *cryptoprov.ListKeysRequest, search *keySearch, offset int) (*cryptoprov.ListKeysResponse, error) {
	limit := req.Limit(cryptoprov.DefaultPageSize)
	// with conditions to check on each candidate, a call examines a batch
	// of them and may return a short page
	window := limit
	if search.filtersCandidates() {
		window = max(limit, findObjectsBatchSize)
	}
	handles, more, err := lib.findObjectsWindow(ctx, sh, search.template, offset, window)
	if err != nil {
		return nil, err
	}
	// a search of a logged-out token finds no private key
	if err := lib.sameLogin(sh, login); err != nil {
		return nil, err
	}

	details := req.Fields.Has(cryptoprov.KeyFieldMetadata) || search.usage != 0
	res := &cryptoprov.ListKeysResponse{
		Keys: make([]cryptoprov.KeyInfo, 0, min(limit, len(handles))),
	}
	examined, gone := 0, 0
	for _, handle := range handles {
		if len(res.Keys) == limit {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, errors.WithStack(err)
		}
		examined++
		key, err := lib.listedKey(sh, handle, details)
		if isP11Error(err, goneObjectErrors) {
			// destroyed, unless a logout made the handle invalid
			if lerr := lib.sameLogin(sh, login); lerr != nil {
				return nil, lerr
			}
			logger.KV(xlog.DEBUG, "reason", "key_gone", "err", err)
			gone++
			if gone == examined && examined == len(handles) {
				return nil, &pageGoneError{first: handles[0], err: err}
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if search.match(key) {
			res.Keys = append(res.Keys, *key)
		}
	}
	if examined < len(handles) || more {
		// the next search does not find the keys that are gone, and has the
		// others at positions that much lower
		res.NextPageToken, err = cryptoprov.NewPageToken(req, cryptoprov.PageCursor{
			Marker: login.marker(),
			Offset: offset + examined - gone,
		})
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

// listedKey is keyInfoOfObject for a listing: a key that another application
// changes between the calls that read the size and the value of an attribute
// is read again.
func (lib *PKCS11Lib) listedKey(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle, details bool) (*cryptoprov.KeyInfo, error) {
	for attempt := 1; ; attempt++ {
		key, err := lib.keyInfoOfObject(session, handle, details)
		if attempt == maxListAttempts || !isP11Error(err, changedObjectErrors) {
			return key, err
		}
	}
}

// findObjectsWindow runs the search for template and returns the handles at
// positions offset to offset+window-1 of its order, and whether the search
// has objects after them. The search is finished before it returns, so the
// session is free for attribute reads.
func (lib *PKCS11Lib) findObjectsWindow(ctx context.Context, sh pkcs11.SessionHandle, template []*pkcs11.Attribute, offset, window int) (handles []pkcs11.ObjectHandle, more bool, err error) {
	if err := lib.Ctx.FindObjectsInit(sh, template); err != nil {
		return nil, false, errors.WithStack(err)
	}
	defer func() {
		_ = lib.Ctx.FindObjectsFinal(sh)
	}()

	skip := offset
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, errors.WithStack(err)
		}
		// one more than the window tells whether the search goes on
		want := min(findObjectsBatchSize, skip+window-len(handles)+1)
		batch, _, err := lib.Ctx.FindObjects(sh, want)
		if err != nil {
			return nil, false, errors.WithStack(err)
		}
		if len(batch) == 0 {
			return handles, false, nil
		}
		for _, handle := range batch {
			switch {
			case skip > 0:
				skip--
			case len(handles) < window:
				handles = append(handles, handle)
			default:
				return handles, true, nil
			}
		}
	}
}

// keyAttributesRead is a test hook that runs each time the attributes of a
// key object are read for a listing or for KeyInfo.
var keyAttributesRead = func() {}

// keyInfoOfObject reads the description of the key object handle: ID, label,
// type, class and the constant state, and with details the usage, the size
// and, for an ML-DSA key, the parameter set.
func (lib *PKCS11Lib) keyInfoOfObject(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle, details bool) (*cryptoprov.KeyInfo, error) {
	keyAttributesRead()
	attributes, err := lib.ops.attributes(session, handle, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_ID, 0),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, 0),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, 0),
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, 0),
	})
	if err != nil {
		return nil, errors.WithMessagef(err, "GetAttributeValue on key")
	}

	keyID := string(attributes[0].Value)
	keyType, class, err := keyTypeAndClass(attributes[2], attributes[3])
	if err != nil {
		return nil, errors.WithMessagef(err, "key %q", keyID)
	}
	key := &cryptoprov.KeyInfo{
		ID:    keyID,
		Label: string(attributes[1].Value),
		Class: class,
		State: cryptoprov.KeyStateEnabled,
	}
	if _, ok := keyTypes[keyType]; ok {
		key.Type = keyType
	} else if keyType != "" {
		setMeta(key, metaKeyType, keyType)
	}
	if details {
		if err := lib.readKeyDetails(session, handle, key); err != nil {
			return nil, errors.WithMessagef(err, "key %q", keyID)
		}
	}
	return key, nil
}

// readKeyDetails sets the usage of key from CKA_SIGN and CKA_DECRYPT, its
// size from the attribute of its type: CKA_MODULUS, CKA_EC_PARAMS or
// CKA_PARAMETER_SET, and the Meta entries of protectionAttributes. They are
// read in one call; when the token refuses one of them
// (optionalAttributeErrors) they are read one by one and the refused ones
// are left out.
func (lib *PKCS11Lib) readKeyDetails(session pkcs11.SessionHandle, handle pkcs11.ObjectHandle, key *cryptoprov.KeyInfo) error {
	types := []uint{pkcs11.CKA_SIGN, pkcs11.CKA_DECRYPT}
	for _, p := range protectionAttributes {
		types = append(types, p.attribute)
	}
	switch key.Type {
	case certutil.KeyTypeRSA:
		types = append(types, pkcs11.CKA_MODULUS)
	case certutil.KeyTypeECDSA:
		types = append(types, pkcs11.CKA_EC_PARAMS)
	case certutil.KeyTypeMLDSA:
		types = append(types, ckaParameterSet)
	}

	template := make([]*pkcs11.Attribute, len(types))
	for i, t := range types {
		template[i] = pkcs11.NewAttribute(t, nil)
	}
	values := make(map[uint][]byte, len(types))
	attributes, err := lib.ops.attributes(session, handle, template)
	switch {
	case err == nil:
		for _, a := range attributes {
			values[a.Type] = a.Value
		}
	case isP11Error(err, optionalAttributeErrors):
		for _, t := range types {
			one, err := lib.ops.attributes(session, handle, []*pkcs11.Attribute{pkcs11.NewAttribute(t, nil)})
			if err != nil {
				if !isP11Error(err, optionalAttributeErrors) {
					return errors.WithMessage(err, "GetAttributeValue on key")
				}
				logger.KV(xlog.DEBUG, "reason", "attribute_unavailable", "attribute", t, "err", err)
				continue
			}
			values[t] = one[0].Value
		}
	default:
		return errors.WithMessage(err, "GetAttributeValue on key")
	}

	if isTrue(values[pkcs11.CKA_SIGN]) {
		key.Usage |= cryptoprov.KeyUsageSign
	}
	for _, p := range protectionAttributes {
		if value, ok := values[p.attribute]; ok && len(value) > 0 {
			setMeta(key, p.meta, strconv.FormatBool(isTrue(value)))
		}
	}
	// only an RSA key decrypts: a token may set CKA_DECRYPT on a key of
	// another type by default, which grants nothing
	if key.Type == certutil.KeyTypeRSA && isTrue(values[pkcs11.CKA_DECRYPT]) {
		key.Usage |= cryptoprov.KeyUsageEncrypt
	}
	switch key.Type {
	case certutil.KeyTypeRSA:
		key.Size = new(big.Int).SetBytes(values[pkcs11.CKA_MODULUS]).BitLen()
	case certutil.KeyTypeECDSA:
		if curve, err := unmarshalEcParams(values[pkcs11.CKA_EC_PARAMS]); err == nil {
			key.Size = curve.Params().BitSize
		}
	case certutil.KeyTypeMLDSA:
		if set, err := bytesToUlong(values[ckaParameterSet]); err == nil {
			if params, ok := mldsaParameterSets[set]; ok {
				key.Size = mldsaSizes[set]
				setMeta(key, cryptoprov.MetaParameterSet, params.String())
			}
		}
	}
	return nil
}

// setMeta sets the Meta entry name of key, creating the map.
func setMeta(key *cryptoprov.KeyInfo, name, value string) {
	if key.Meta == nil {
		key.Meta = map[string]string{}
	}
	key.Meta[name] = value
}

// isTrue reports whether value is a CK_BBOOL that is CK_TRUE.
func isTrue(value []byte) bool {
	return len(value) > 0 && value[0] != 0
}

func (lib *PKCS11Lib) keyInfoOnSlot(ctx context.Context, slotID uint, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	if err := fields.Validate(); err != nil {
		return nil, err
	}
	var res *cryptoprov.KeyInfo
	err := lib.withSessionCtx(ctx, slotID, func(session pkcs11.SessionHandle) error {
		var err error
		res, err = lib.keyInfoOnSession(session, slotID, keyID, fields.Has(cryptoprov.KeyFieldPublicKey))
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// objectGone reports whether err, of a read of an object that a search under
// login found, means that the object was destroyed since. After a logout the
// handle is invalid too.
func (lib *PKCS11Lib) objectGone(session pkcs11.SessionHandle, login tokenLogin, err error) bool {
	return isP11Error(err, goneObjectErrors) && lib.sameLogin(session, login) == nil
}

func (lib *PKCS11Lib) keyInfoOnSession(session pkcs11.SessionHandle, slotID uint, keyID string, includePublic bool) (*cryptoprov.KeyInfo, error) {
	login, err := lib.currentLogin(slotID, session)
	if err != nil {
		return nil, err
	}
	privHandle, err := lib.findKey(session, keyID, "", pkcs11.CKO_PRIVATE_KEY, ^uint(0))
	if errors.Is(err, errKeyNotFound) {
		if lerr := lib.sameSearchLogin(session, login); lerr != nil {
			return nil, errors.WithMessagef(lerr, "private key %q", keyID)
		}
	}
	if err != nil {
		return nil, keyError(err, "private key %q", keyID)
	}
	key, err := lib.keyInfoOfObject(session, privHandle, true)
	if err != nil {
		if lib.objectGone(session, login, err) {
			return nil, keyError(errors.WithStack(errKeyNotFound), "private key %q", keyID)
		}
		return nil, err
	}
	if includePublic {
		key.PublicKey, err = lib.getPublicKeyPEM(session, slotID, key.ID)
		if err != nil {
			if lib.objectGone(session, login, err) {
				err = errors.WithStack(errKeyNotFound)
			}
			if errors.Is(err, errKeyNotFound) {
				if lerr := lib.sameSearchLogin(session, login); lerr != nil {
					return nil, errors.WithMessagef(lerr, "public key %q", keyID)
				}
			}
			return nil, keyError(err, "reason='failed on GetPublicKey', slotID=%d, keyID=%q", slotID, key.ID)
		}
	}
	return key, nil
}

func (lib *PKCS11Lib) destroyKeyOnSlot(ctx context.Context, slotID uint, keyID string) error {
	err := lib.withSessionCtx(ctx, slotID, func(session pkcs11.SessionHandle) error {
		return lib.destroyKeyPairOnSession(session, slotID, keyID)
	})
	if err != nil {
		return keyError(err, "unable to destroy key %q", keyID)
	}
	return nil
}
