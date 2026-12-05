package oid

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// TLS extension numbers a TLS feature extension usually lists.
const (
	// TLSFeatureStatusRequest is status_request: the server must staple an
	// OCSP response ("OCSP Must-Staple").
	TLSFeatureStatusRequest TLSFeature = 5
	// TLSFeatureStatusRequestV2 is status_request_v2.
	TLSFeatureStatusRequestV2 TLSFeature = 17
)

// tlsFeatureNames names the TLS extensions of a TLS feature extension.
var tlsFeatureNames = map[TLSFeature]string{
	TLSFeatureStatusRequest:   "status_request",
	TLSFeatureStatusRequestV2: "status_request_v2",
}

// maxTLSFeature is the largest TLS extension number.
const maxTLSFeature = 0xffff

// TLSFeature is the number of a TLS extension. In YAML and JSON it is its
// name, "status_request" or "status_request_v2", or the number.
type TLSFeature int

// String returns the name of the TLS extension, or its number.
func (f TLSFeature) String() string {
	if name, ok := tlsFeatureNames[f]; ok {
		return name
	}
	return strconv.Itoa(int(f))
}

// MarshalText returns the name of the TLS extension, or its number.
func (f TLSFeature) MarshalText() ([]byte, error) {
	return []byte(f.String()), nil
}

// UnmarshalText reads the name or the number of a TLS extension.
func (f *TLSFeature) UnmarshalText(text []byte) error {
	value := strings.TrimSpace(string(text))
	for feature, name := range tlsFeatureNames {
		if strings.EqualFold(name, value) {
			*f = feature
			return nil
		}
	}
	number, err := strconv.Atoi(value)
	if err != nil || number < 0 || number > maxTLSFeature {
		return errors.Errorf("unknown TLS feature: %q", value)
	}
	*f = TLSFeature(number)
	return nil
}

// UnmarshalJSON reads the name of a TLS extension, or its number as a
// string or a JSON number.
func (f *TLSFeature) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		text = string(data)
	}
	return f.UnmarshalText([]byte(text))
}

// TLSFeatures is the value of the TLS feature extension (RFC 7633): the
// TLS extensions a server presenting the certificate must support.
//
//	[status_request]
type TLSFeatures []TLSFeature

// MarshalDER returns the DER of the sequence of TLS extension numbers; it
// needs one or more.
func (f TLSFeatures) MarshalDER() ([]byte, error) {
	if len(f) == 0 {
		return nil, errors.New("tls feature: no features")
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for _, feature := range f {
				if feature < 0 || feature > maxTLSFeature {
					b.SetError(errors.Errorf("tls feature: invalid feature %d", int(feature)))
					return
				}
				b.AddASN1Int64(int64(feature))
			}
		})
	})
}

// UnmarshalDER decodes a sequence of TLS extension numbers.
func (f *TLSFeatures) UnmarshalDER(der []byte) error {
	const what = "tls feature"
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	var list TLSFeatures
	for !body.Empty() {
		feature, err := readInt(&body, cbasn1.INTEGER, what)
		if err != nil {
			return err
		}
		list = append(list, TLSFeature(feature))
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*f = list
	return nil
}

// QCStatement is one statement of a qualified certificate.
type QCStatement struct {
	// ID is the statement identifier, such as "qc compliance".
	ID ID `json:"id" yaml:"id"`
	// Info is the DER of the optional statement information.
	Info HexBytes `json:"info,omitempty" yaml:"info,omitempty"`
}

// QCStatements is the value of the qualified certificate statements
// extension (RFC 3739, 3.2.6; ETSI EN 319 412-5).
type QCStatements []QCStatement

// MarshalDER returns the DER of the sequence of statements.
func (q QCStatements) MarshalDER() ([]byte, error) {
	return marshalTypedList("qc statements", len(q), func(i int) (ID, []byte) {
		return q[i].ID, q[i].Info
	})
}

// UnmarshalDER decodes a sequence of statements.
func (q *QCStatements) UnmarshalDER(der []byte) error {
	var list QCStatements
	err := unmarshalTypedList("qc statements", der, func(id ID, value []byte) {
		list = append(list, QCStatement{
			ID:   id,
			Info: value,
		})
	})
	if err != nil {
		return err
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*q = list
	return nil
}

// SMIMECapability is one capability of an S/MIME client.
type SMIMECapability struct {
	// ID identifies the capability, usually an algorithm.
	ID ID `json:"id" yaml:"id"`
	// Parameters is the DER of the optional parameters.
	Parameters HexBytes `json:"parameters,omitempty" yaml:"parameters,omitempty"`
}

// SMIMECapabilities is the value of the S/MIME capabilities extension
// (RFC 4262): the algorithms the subject supports, in order of preference.
type SMIMECapabilities []SMIMECapability

// MarshalDER returns the DER of the sequence of capabilities.
func (c SMIMECapabilities) MarshalDER() ([]byte, error) {
	return marshalTypedList("s/mime capabilities", len(c), func(i int) (ID, []byte) {
		return c[i].ID, c[i].Parameters
	})
}

// UnmarshalDER decodes a sequence of capabilities.
func (c *SMIMECapabilities) UnmarshalDER(der []byte) error {
	var list SMIMECapabilities
	err := unmarshalTypedList("s/mime capabilities", der, func(id ID, value []byte) {
		list = append(list, SMIMECapability{
			ID:         id,
			Parameters: value,
		})
	})
	if err != nil {
		return err
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*c = list
	return nil
}

// marshalTypedList returns the DER of a SEQUENCE OF SEQUENCE { identifier,
// optional DER value }; it needs one item or more.
func marshalTypedList(what string, count int, item func(i int) (ID, []byte)) ([]byte, error) {
	if count == 0 {
		return nil, errors.Errorf("%s: no items", what)
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			for i := range count {
				id, value := item(i)
				if len(value) > 0 {
					input := cryptobyte.String(value)
					var element cryptobyte.String
					var tag cbasn1.Tag
					if !input.ReadAnyASN1Element(&element, &tag) || !input.Empty() {
						b.SetError(errors.Errorf("%s: the value of %s is not one DER element", what, id.String()))
						return
					}
				}
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					addObjectIdentifier(b, id, what)
					b.AddBytes(value)
				})
			}
		})
	})
}

// unmarshalTypedList decodes the list marshalTypedList writes.
func unmarshalTypedList(what string, der []byte, add func(id ID, value []byte)) error {
	body, err := readSequence(der, what)
	if err != nil {
		return err
	}
	for !body.Empty() {
		var seq, element cryptobyte.String
		var tag cbasn1.Tag
		if !body.ReadASN1(&seq, cbasn1.SEQUENCE) {
			return errors.Errorf("invalid %s", what)
		}
		id, err := readObjectIdentifier(&seq, what)
		if err != nil {
			return err
		}
		if !seq.Empty() && (!seq.ReadAnyASN1Element(&element, &tag) || !seq.Empty()) {
			return errors.Errorf("invalid %s", what)
		}
		add(id, element)
	}
	return nil
}

// Hash and signature algorithms of a signed certificate timestamp, as
// numbered by TLS 1.2 (RFC 5246, 7.4.1.4.1).
var (
	sctHashNames = map[uint8]string{
		2: "sha1",
		3: "sha224",
		4: "sha256",
		5: "sha384",
		6: "sha512",
	}
	sctSignatureNames = map[uint8]string{
		1: "rsa",
		2: "dsa",
		3: "ecdsa",
	}
)

const (
	// sctVersion1 is the encoded version of an SCT of RFC 6962.
	sctVersion1 = 0
	// sctLogIDSize is the size of the SHA-256 hash of a log's public key.
	sctLogIDSize = 32
	// sctMaxTimestamp is the last millisecond of the year 9999, the last
	// time that RFC 3339 text has.
	sctMaxTimestamp = 253402300799999
	// sctAlgorithmSeparator separates the signature and hash algorithms.
	sctAlgorithmSeparator = "-"
)

// SCTAlgorithm is the signature algorithm of a signed certificate
// timestamp. In YAML and JSON it is "ecdsa-sha256" or "rsa-sha256"; an
// algorithm without a name is written by its TLS numbers, "3-4".
type SCTAlgorithm struct {
	// Hash is the TLS HashAlgorithm.
	Hash uint8
	// Signature is the TLS SignatureAlgorithm.
	Signature uint8
}

// String returns the name of the algorithm.
func (a SCTAlgorithm) String() string {
	return sctAlgorithmName(sctSignatureNames, a.Signature) +
		sctAlgorithmSeparator +
		sctAlgorithmName(sctHashNames, a.Hash)
}

func sctAlgorithmName(names map[uint8]string, number uint8) string {
	if name, ok := names[number]; ok {
		return name
	}
	return strconv.Itoa(int(number))
}

func sctAlgorithmNumber(names map[uint8]string, text string) (uint8, bool) {
	for number, name := range names {
		if strings.EqualFold(name, text) {
			return number, true
		}
	}
	number, err := strconv.ParseUint(text, 10, 8)
	return uint8(number), err == nil
}

// MarshalText returns the name of the algorithm.
func (a SCTAlgorithm) MarshalText() ([]byte, error) {
	return []byte(a.String()), nil
}

// UnmarshalText reads the name of the algorithm.
func (a *SCTAlgorithm) UnmarshalText(text []byte) error {
	signature, hash, found := strings.Cut(strings.TrimSpace(string(text)), sctAlgorithmSeparator)
	signatureNumber, okSignature := sctAlgorithmNumber(sctSignatureNames, signature)
	hashNumber, okHash := sctAlgorithmNumber(sctHashNames, hash)
	if !found || !okSignature || !okHash {
		return errors.Errorf("unknown SCT algorithm: %q", string(text))
	}
	a.Signature, a.Hash = signatureNumber, hashNumber
	return nil
}

// SCT is one signed certificate timestamp of RFC 6962.
type SCT struct {
	// Version is 1.
	Version int `json:"version" yaml:"version"`
	// LogID is the SHA-256 hash of the log's public key.
	LogID Base64Bytes `json:"log_id" yaml:"log_id"`
	// Timestamp is when the log promised to include the certificate, with
	// millisecond precision.
	Timestamp time.Time `json:"timestamp" yaml:"timestamp"`
	// Extensions is the opaque extensions field, usually empty.
	Extensions HexBytes `json:"extensions,omitempty" yaml:"extensions,omitempty"`
	// Algorithm is the algorithm of the signature.
	Algorithm SCTAlgorithm `json:"algorithm" yaml:"algorithm"`
	// Signature is the log's signature.
	Signature Base64Bytes `json:"signature" yaml:"signature"`
}

// SCTList is the value of the signed certificate timestamp list extension
// (RFC 6962, 3.3): the promises of Certificate Transparency logs to
// include the certificate.
type SCTList []SCT

// MarshalDER returns the DER of the OCTET STRING that holds the list; it
// needs one timestamp or more.
func (l SCTList) MarshalDER() ([]byte, error) {
	const what = "sct list"
	if len(l) == 0 {
		return nil, errors.Errorf("%s: no timestamps", what)
	}
	return buildDER(func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				for i := range l {
					sct := &l[i]
					millis := sct.Timestamp.UnixMilli()
					if sct.Version != sctVersion1+1 || len(sct.LogID) != sctLogIDSize || millis < 0 || millis > sctMaxTimestamp {
						b.SetError(errors.Errorf("%s: invalid version, log_id or timestamp", what))
						return
					}
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8(sctVersion1)
						b.AddBytes(sct.LogID)
						b.AddUint64(uint64(sct.Timestamp.UnixMilli()))
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							b.AddBytes(sct.Extensions)
						})
						b.AddUint8(sct.Algorithm.Hash)
						b.AddUint8(sct.Algorithm.Signature)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							b.AddBytes(sct.Signature)
						})
					})
				}
			})
		})
	})
}

// UnmarshalDER decodes the OCTET STRING that holds the list.
func (l *SCTList) UnmarshalDER(der []byte) error {
	const what = "sct list"
	invalid := errors.Errorf("invalid %s", what)
	body, err := readElement(der, cbasn1.OCTET_STRING, what)
	if err != nil {
		return err
	}
	var entries cryptobyte.String
	if !body.ReadUint16LengthPrefixed(&entries) || !body.Empty() {
		return invalid
	}
	var list SCTList
	for !entries.Empty() {
		var entry, extensions, signature cryptobyte.String
		var version uint8
		var millis uint64
		var logID []byte
		var sct SCT
		if !entries.ReadUint16LengthPrefixed(&entry) || !entry.ReadUint8(&version) {
			return invalid
		}
		if version != sctVersion1 {
			return errors.Errorf("%s: unsupported version %d", what, int(version)+1)
		}
		if !entry.ReadBytes(&logID, sctLogIDSize) ||
			!entry.ReadUint64(&millis) ||
			!entry.ReadUint16LengthPrefixed(&extensions) ||
			!entry.ReadUint8(&sct.Algorithm.Hash) ||
			!entry.ReadUint8(&sct.Algorithm.Signature) ||
			!entry.ReadUint16LengthPrefixed(&signature) ||
			!entry.Empty() {
			return invalid
		}
		if millis > sctMaxTimestamp {
			return errors.Errorf("%s: timestamp %d is out of range", what, millis)
		}
		sct.Version = sctVersion1 + 1
		sct.LogID = logID
		sct.Timestamp = time.UnixMilli(int64(millis)).UTC()
		if len(extensions) > 0 {
			sct.Extensions = HexBytes(extensions)
		}
		sct.Signature = Base64Bytes(signature)
		list = append(list, sct)
	}
	if err := checkEncodes(list); err != nil {
		return err
	}
	*l = list
	return nil
}
