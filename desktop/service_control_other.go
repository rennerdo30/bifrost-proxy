//go:build !windows

package main

import "errors"

// errServiceUnsupported is returned by the controller on platforms without
// service-mode support.
var errServiceUnsupported = errors.New("controlling the client service is not supported on this platform")

// noServiceController is used where service mode is not implemented: the GUI
// always embeds its own client there.
type noServiceController struct{}

func newServiceController(string) serviceController { return noServiceController{} }

func (noServiceController) Installed() bool        { return false }
func (noServiceController) Running() (bool, error) { return false, errServiceUnsupported }
func (noServiceController) Start() error           { return errServiceUnsupported }
func (noServiceController) Stop() error            { return errServiceUnsupported }
func (noServiceController) ConfigPath() string     { return "" }
