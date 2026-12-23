//go:build !xpki_without_aws

package awskmscrypto

import (
	"sync"

	"github.com/cockroachdb/errors"
)

// lifecycle lets Close refuse new operations and wait for those in flight. A
// provider shares it with its signers. A nil lifecycle, the one of a signer
// that NewSigner made, is never closed.
type lifecycle struct {
	mu     sync.RWMutex
	closed bool
	active sync.WaitGroup
}

// enter registers an operation that calls KMS and returns what ends it, or
// ErrClosed after close. An operation is a whole method of the provider, not
// one request, so that Close does not stop it halfway; operations do not nest.
func (l *lifecycle) enter() (exit func(), err error) {
	if l == nil {
		return func() {}, nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return nil, errors.WithStack(ErrClosed)
	}
	l.active.Add(1)
	return l.active.Done, nil
}

// close refuses new operations and waits for those in flight.
func (l *lifecycle) close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.active.Wait()
}
