//go:build headless

package cli

// MultiProgress is a zero-overhead no-op progress bar stub for headless builds.
type MultiProgress struct{}

func NewMultiProgress(_ int64) *MultiProgress {
	return &MultiProgress{}
}

func (mp *MultiProgress) AddBar(_ string, _ int64) func(int64) {
	return func(int64) {}
}

func (mp *MultiProgress) Abort() {}

func (mp *MultiProgress) ForceComplete() {}

func (mp *MultiProgress) Wait() {}
