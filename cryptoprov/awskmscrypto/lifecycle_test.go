//go:build !xpki_without_aws

package awskmscrypto_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	lifecycleClosers = 3
	// closeBlockedFor is how long Close must stay blocked while an operation
	// runs, and lifecycleTimeout how long a test waits for one to end.
	closeBlockedFor  = 50 * time.Millisecond
	lifecycleTimeout = 10 * time.Second
)

// kmsMethods are the requests of the provider, as fakeKMS counts them.
var kmsMethods = []string{
	"CreateKey", "CreateAlias", "ListKeys", "ListAliases", "ListResourceTags",
	"ScheduleKeyDeletion", "DescribeKey", "GetPublicKey", "Sign",
}

func totalCalls(client *fakeKMS) int {
	var total int
	for _, name := range kmsMethods {
		total += client.CallCount(name)
	}
	return total
}

// closeAll calls Close of provider lifecycleClosers times at once and returns
// a channel that is closed when every call has returned nil.
func closeAll(t *testing.T, provider *awskmscrypto.Provider) <-chan struct{} {
	t.Helper()
	var closers sync.WaitGroup
	for range lifecycleClosers {
		closers.Go(func() {
			assert.NoError(t, provider.Close())
		})
	}
	closed := make(chan struct{})
	go func() {
		closers.Wait()
		close(closed)
	}()
	return closed
}

func requireBlocked(t *testing.T, closed <-chan struct{}) {
	t.Helper()
	select {
	case <-closed:
		require.Fail(t, "Close returned while an operation was in flight")
	case <-time.After(closeBlockedFor):
	}
}

func requireClosed(t *testing.T, closed <-chan struct{}) {
	t.Helper()
	select {
	case <-closed:
	case <-time.After(lifecycleTimeout):
		require.Fail(t, "Close does not return")
	}
}

// TestClose checks that a closed provider and the signers it returned refuse
// every operation that calls KMS, without a request, and that what needs no
// request still works.
func TestClose(t *testing.T) {
	t.Parallel()

	client := newFakeKMS()
	provider := newProvider(t, client)
	keyID := client.mustAddKey(t, "closed", types.KeySpecEccNistP256, types.KeyUsageTypeSignVerify)
	key, err := provider.GetKey(t.Context(), keyID)
	require.NoError(t, err)
	signer := key.(*awskmscrypto.Signer)
	digest := sha256.Sum256([]byte("to be signed"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	require.NoError(t, provider.Close())
	require.NoError(t, provider.Close())
	before := totalCalls(client)

	for name, op := range map[string]func() error{
		"Sign": func() error {
			_, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			return err
		},
		"SignContext": func() error {
			_, err := signer.SignContext(t.Context(), rand.Reader, digest[:], crypto.SHA256)
			return err
		},
		"GenerateKey": func() error {
			_, err := provider.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
				Label: "label",
				Type:  certutil.KeyTypeECDSA,
				Size:  256,
			})
			return err
		},
		"GetKey": func() error {
			_, err := provider.GetKey(t.Context(), keyID)
			return err
		},
		"ExportKey": func() error {
			_, _, err := provider.ExportKey(t.Context(), keyID)
			return err
		},
		"ListKeys": func() error {
			_, err := provider.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
			return err
		},
		"KeyInfo": func() error {
			_, err := provider.KeyInfo(t.Context(), keyID, keyFieldsPublic)
			return err
		},
		"DestroyKey": func() error {
			return provider.DestroyKey(t.Context(), keyID)
		},
	} {
		assert.ErrorIs(t, op(), awskmscrypto.ErrClosed, name)
	}
	assert.Equal(t, before, totalCalls(client), "no request after Close")

	id, label, err := provider.IdentifyKey(t.Context(), signer)
	require.NoError(t, err)
	assert.Equal(t, keyID, id)
	assert.Equal(t, "closed", label)
	assert.NotNil(t, signer.Public())
	assert.Equal(t, "KMS", provider.Model())
}

// TestClose_WaitsForSign overlaps a blocked signing request with concurrent
// Close calls: they return after it, and it succeeds.
func TestClose_WaitsForSign(t *testing.T) {
	t.Parallel()

	client := newFakeKMS()
	provider := newProvider(t, client)
	keyID := client.mustAddKey(t, "sign", types.KeySpecEccNistP256, types.KeyUsageTypeSignVerify)
	key, err := provider.GetKey(t.Context(), keyID)
	require.NoError(t, err)

	started := make(chan struct{})
	release := make(chan struct{})
	client.sign = func(*kms.SignInput) (*kms.SignOutput, error) {
		close(started)
		<-release
		return &kms.SignOutput{Signature: []byte("signature")}, nil
	}
	signed := make(chan error, 1)
	go func() {
		digest := sha256.Sum256([]byte("to be signed"))
		_, err := cryptoprov.SignContext(context.WithoutCancel(t.Context()), key.(crypto.Signer), rand.Reader, digest[:], crypto.SHA256)
		signed <- err
	}()
	<-started

	closed := closeAll(t, provider)
	requireBlocked(t, closed)
	close(release)
	requireClosed(t, closed)
	assert.NoError(t, <-signed)
}

// TestClose_WaitsForGenerateKey closes the provider between the requests of a
// key generation: it completes, so that no key is left without a signer.
func TestClose_WaitsForGenerateKey(t *testing.T) {
	t.Parallel()

	client := newFakeKMS()
	provider := newProvider(t, client)
	started := make(chan struct{})
	release := make(chan struct{})
	client.createAlias = func(*kms.CreateAliasInput) (*kms.CreateAliasOutput, error) {
		close(started)
		<-release
		return &kms.CreateAliasOutput{}, nil
	}

	type result struct {
		key crypto.PrivateKey
		err error
	}
	generated := make(chan result, 1)
	go func() {
		key, err := provider.GenerateKey(context.WithoutCancel(t.Context()), &cryptoprov.GenerateKeyRequest{
			Label: "label",
			Type:  certutil.KeyTypeECDSA,
			Size:  256,
		})
		generated <- result{key: key, err: err}
	}()
	<-started

	closed := closeAll(t, provider)
	requireBlocked(t, closed)
	close(release)
	requireClosed(t, closed)

	res := <-generated
	require.NoError(t, res.err)
	assert.NotNil(t, res.key)
	assert.Zero(t, client.CallCount("ScheduleKeyDeletion"))

	// the signer of the key is stopped too
	digest := sha256.Sum256([]byte("to be signed"))
	_, err := res.key.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
	assert.ErrorIs(t, err, awskmscrypto.ErrClosed)
}

// TestClose_Role checks that a closed provider does not assume its role again.
func TestClose_Role(t *testing.T) {
	setPodIdentity(t)
	kmsServer := newKMSEndpoint(t)
	sts := newSTSEndpoint(t)

	provider, err := awskmscrypto.InitWithCredentials(tokenCfg(orgAttributes(kmsServer)), &cryptoprov.AWSCredentials{
		RoleARN:    orgRole,
		ExternalID: externalID,
	})
	require.NoError(t, err)
	require.NoError(t, provider.Close())

	_, err = provider.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
	require.ErrorIs(t, err, awskmscrypto.ErrClosed)
	assert.Empty(t, sts.Requests())
	assert.Empty(t, kmsServer.Requests())
}

// TestNewSigner_OwnClient checks that a signer that NewSigner made over a
// client of the caller belongs to no provider.
func TestNewSigner_OwnClient(t *testing.T) {
	t.Parallel()

	client := newFakeKMS()
	provider := newProvider(t, client)
	keyID := client.mustAddKey(t, "own", types.KeySpecEccNistP256, types.KeyUsageTypeSignVerify)
	pub, err := client.GetPublicKey(t.Context(), &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	require.NoError(t, err)
	key, err := provider.GetKey(t.Context(), keyID)
	require.NoError(t, err)
	require.NoError(t, provider.Close())

	signer := awskmscrypto.NewSigner(keyID, "own", pub.SigningAlgorithms, key.(crypto.Signer).Public(), client)
	digest := sha256.Sum256([]byte("to be signed"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	assert.NoError(t, err)
}

// stalledDeletion is a KMS that does not answer ScheduleKeyDeletion.
type stalledDeletion struct {
	*fakeKMS
}

func (stalledDeletion) ScheduleKeyDeletion(ctx context.Context, _ *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestClose_StalledDiscard checks that the deletion of a key whose creation did
// not complete ends when KMS does not answer it, and Close with it: the deletion
// does not end with the context of the caller.
func TestClose_StalledDiscard(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		client := newFakeKMS()
		client.getPublicKey = func(*kms.GetPublicKeyInput) (*kms.GetPublicKeyOutput, error) {
			return nil, context.DeadlineExceeded
		}
		provider := awskmscrypto.NewTestProvider(testTokenCfg(), stalledDeletion{fakeKMS: client})

		start := time.Now()
		generated := make(chan error, 1)
		go func() {
			_, err := provider.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
				Label: "stalled",
				Type:  certutil.KeyTypeECDSA,
				Size:  256,
			})
			generated <- err
		}()
		synctest.Wait() // the deletion is in flight

		require.NoError(t, provider.Close())
		assert.Equal(t, awskmscrypto.DiscardTimeout, time.Since(start))
		require.ErrorContains(t, <-generated, "failed to get public key", "the creation error is returned")
	})
}
