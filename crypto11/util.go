//go:build cgo && !xpki_without_pkcs11

package crypto11

import (
	"context"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/miekg/pkcs11"
)

// CurrentSlotID returns current slot ID
func (lib *PKCS11Lib) CurrentSlotID() uint {
	return lib.Slot.id
}

// TokensInfo returns the tokens of the module that have a serial number or
// a label.
func (lib *PKCS11Lib) TokensInfo() ([]*SlotTokenInfo, error) {
	if err := lib.enter(); err != nil {
		return nil, err
	}
	defer lib.exit()
	tokens, err := slotTokens(lib.Ctx)
	return tokens, moduleAnswer(err)
}

// slotTokens returns the tokens of the slots of the module ctx that have a
// serial number or a label. A slot whose token information cannot be read
// is logged and left out.
func slotTokens(ctx *pkcs11.Ctx) ([]*SlotTokenInfo, error) {
	list := []*SlotTokenInfo{}
	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	logger.KV(xlog.TRACE, "slots", len(slots))

	for _, slotID := range slots {
		si, err := ctx.GetSlotInfo(slotID)
		if err != nil {
			return nil, errors.WithMessagef(err, "GetSlotInfo: %d", slotID)
		}
		ti, err := ctx.GetTokenInfo(slotID)
		if err != nil {
			logger.KV(xlog.ERROR, "reason", "GetTokenInfo", "slotID", slotID, "ManufacturerID", si.ManufacturerID, "SlotDescription", si.SlotDescription, "err", err)
		} else if ti.SerialNumber != "" || ti.Label != "" {
			list = append(list, &SlotTokenInfo{
				id:           slotID,
				description:  si.SlotDescription,
				label:        ti.Label,
				manufacturer: strings.TrimSpace(ti.ManufacturerID),
				model:        strings.TrimSpace(ti.Model),
				serial:       ti.SerialNumber,
				flags:        ti.Flags,
			})
		}
	}
	return list, nil
}

// tokenInfos converts list to cryptoprov.TokenInfo, with Current set for the
// token in slot current when it is not nil.
func tokenInfos(list []*SlotTokenInfo, current *uint) []cryptoprov.TokenInfo {
	res := make([]cryptoprov.TokenInfo, len(list))
	for i, ti := range list {
		res[i] = cryptoprov.TokenInfo{
			SlotID:       ti.id,
			Description:  ti.description,
			Label:        ti.label,
			Manufacturer: ti.manufacturer,
			Model:        ti.model,
			Serial:       ti.serial,
			Current:      current != nil && ti.id == *current,
		}
	}
	return res
}

// ListModuleTokens returns the tokens of the PKCS#11 module at path that
// have a serial number or a label, for an application that lets the
// operator choose the token of a configuration. It needs no token
// configuration: it selects no token, opens no session and logs in to
// nothing, so no PIN is asked for and no retry counter changes. No token is
// Current.
//
// The module is shared with every PKCS11Lib open on the same file, as Init
// shares it: when none is open, it is loaded and initialized for the call
// and finalized and unloaded before the call returns. Loading a module runs
// its code in this process, so an application confirms the path first. ctx
// is checked before the module is loaded; a PKCS#11 call that has started
// is not interrupted.
func ListModuleTokens(ctx context.Context, path string) (_ []cryptoprov.TokenInfo, err error) {
	defer func() { err = moduleAnswer(err) }()
	if err := ctx.Err(); err != nil {
		return nil, errors.WithStack(err)
	}
	if path == "" {
		return nil, errors.New("crypto11: empty module path")
	}
	mod, err := openModule(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if rerr := mod.release(); rerr != nil {
			err = errors.Join(err, rerr)
		}
	}()

	list, err := slotTokens(mod.ctx)
	if err != nil {
		return nil, errors.WithMessagef(err, "failed to list the tokens of %s", path)
	}
	return tokenInfos(list, nil), nil
}

func (lib *PKCS11Lib) destroyKeyPairOnSession(session pkcs11.SessionHandle, slotID uint, keyID string) error {
	login, err := lib.currentLogin(slotID, session)
	if err != nil {
		return err
	}
	// A missing half of the pair is tolerated; any other lookup failure
	// (session or token error) is returned before anything is destroyed,
	// so a transient error can not delete only one object of the pair.
	privHandle, err := lib.findKey(session, keyID, "", pkcs11.CKO_PRIVATE_KEY, ^uint(0))
	if err != nil && !errors.Is(err, errKeyNotFound) {
		return errors.WithMessagef(err, "find private key: slot=%d, key=%s", slotID, keyID)
	}
	pubHandle, err := lib.findKey(session, keyID, "", pkcs11.CKO_PUBLIC_KEY, ^uint(0))
	if err != nil && !errors.Is(err, errKeyNotFound) {
		return errors.WithMessagef(err, "find public key: slot=%d, key=%s", slotID, keyID)
	}
	if privHandle == 0 {
		// nor may the public key be destroyed alone, and the call succeed,
		// because the private one is invisible (XPKI-144)
		if err := lib.privateKeysVisible(slotID, session, login); err != nil {
			return errors.WithMessagef(err, "find private key: slot=%d, key=%s", slotID, keyID)
		}
	}
	if privHandle == 0 && pubHandle == 0 {
		return errors.WithMessagef(errKeyNotFound, "slot=%d, key=%s", slotID, keyID)
	}

	if privHandle != 0 {
		err = lib.Ctx.DestroyObject(session, privHandle)
		if err != nil {
			return errors.WithStack(err)
		}
	}

	if pubHandle != 0 {
		err = lib.Ctx.DestroyObject(session, pubHandle)
		if err != nil {
			return errors.WithStack(err)
		}
	}
	return nil
}

// getPublicKeyPEM retrieves public key for the specified key on session
func (lib *PKCS11Lib) getPublicKeyPEM(session pkcs11.SessionHandle, slotID uint, keyID string) (string, error) {
	priv, err := lib.findKeyPairOnSession(session, slotID, keyID, "")
	if err != nil {
		return "", errors.WithMessagef(err, "unable to find key: slot=%d, key=%s", slotID, keyID)
	}

	pub, err := ConvertToPublic(priv)
	if err != nil {
		return "", errors.WithStack(err)
	}

	pemKey, err := certutil.EncodePublicKeyToPEM(pub)
	if err != nil {
		return "", errors.WithStack(err)
	}

	return string(pemKey), nil
}
