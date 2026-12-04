// Package vm defines the microVM backend interface and its Apple Virtualization.framework implementation.
// It sits at layer 4 with zero internal package imports and never attaches a virtual network device.
package vm

import (
	"errors"
	"io"
	"net"
)

// Config configures one microVM instance.
type Config struct {
	Kernel    string
	Initrd    string
	Cmdline   string
	CPUs      uint
	MemMiB    uint64
	Console   io.Writer
	Disk      string
	MachineID []byte
}

// Machine is the hypervisor interface required by cmd/airlock.
type Machine interface {
	ListenVsock(port uint32) (net.Listener, error)
	Start() error
	Wait() error
	Stop() error
}

// ValidateConfig checks static Config invariants before invoking Virtualization.framework.
func ValidateConfig(cfg Config) error {
	if cfg.Kernel == "" {
		return errors.New("vm: kernel path is required")
	}
	if cfg.Initrd == "" {
		return errors.New("vm: initrd path is required")
	}
	if cfg.CPUs == 0 {
		return errors.New("vm: cpu count must be at least 1")
	}
	if cfg.MemMiB < 256 {
		return errors.New("vm: memory must be at least 256 MiB")
	}
	return nil
}
