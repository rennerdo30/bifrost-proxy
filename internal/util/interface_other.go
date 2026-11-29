//go:build !linux && !darwin && !windows

package util

import (
	"errors"
	"net"
)

func bindInterfaceSocket(_ uintptr, _ string, _ *net.Interface) error {
	return errors.ErrUnsupported
}
