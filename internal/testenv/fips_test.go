package testenv

import (
	"fmt"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
)

// fipsRecorder captures how requireFIPS140 ends a test.
type fipsRecorder struct {
	testing.TB
	skipped string
	failed  string
}

func (r *fipsRecorder) Helper() {}

func (r *fipsRecorder) Skipf(format string, args ...any) {
	r.skipped = fmt.Sprintf(format, args...)
}

func (r *fipsRecorder) Fatalf(format string, args ...any) {
	r.failed = fmt.Sprintf(format, args...)
}

func TestRequireFIPS140(t *testing.T) {
	t.Parallel()
	const unsupported = "panic: fips140: FIPS 140-3 mode is incompatible with the purego build tag"
	exit := errors.New("exit status 2")

	r := &fipsRecorder{TB: t}
	requireFIPS140(r, "PASS", nil)
	assert.Empty(t, r.skipped)
	assert.Empty(t, r.failed)

	r = &fipsRecorder{TB: t}
	requireFIPS140(r, unsupported, exit)
	assert.Equal(t, "this build has no FIPS 140-3 mode: "+unsupported, r.skipped)
	assert.Empty(t, r.failed)

	r = &fipsRecorder{TB: t}
	requireFIPS140(r, "panic: other", exit)
	assert.Empty(t, r.skipped)
	assert.Equal(t, "the test binary does not start in FIPS 140-3 mode: exit status 2: panic: other", r.failed)

	// the binary of this test starts in that mode, or the build has none
	r = &fipsRecorder{TB: t}
	RequireFIPS140(r)
	assert.Empty(t, r.failed)
}
