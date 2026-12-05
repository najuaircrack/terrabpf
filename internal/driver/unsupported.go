//go:build !linux || (!amd64 && !arm64)

package driver

import "context"

func Apply(context.Context, Target, ApplyOptions, Policy) (State, error) {
	return State{}, ErrUnsupported
}

func Inspect(context.Context, Target, bool) (State, error) {
	return State{}, ErrUnsupported
}

func Detach(context.Context, Target) error {
	return ErrUnsupported
}
