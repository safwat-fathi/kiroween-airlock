//go:build darwin

package vm

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/Code-Hex/vz/v3"
)

// VM wraps an Apple Virtualization.framework Linux microVM with no network device.
type VM struct {
	vm          *vz.VirtualMachine
	sock        *vz.VirtioSocketDevice
	devNull     *os.File
	consoleW    *os.File
	consoleDone chan struct{}
	stopOnce    sync.Once
}

var _ Machine = (*VM)(nil)

// New builds and validates a Virtualization.framework microVM from cfg. No network device is ever attached.
func New(cfg Config) (*VM, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}

	boot, err := vz.NewLinuxBootLoader(
		cfg.Kernel,
		vz.WithInitrd(cfg.Initrd),
		vz.WithCommandLine(cfg.Cmdline),
	)
	if err != nil {
		return nil, fmt.Errorf("vm: boot loader: %w", err)
	}

	vmCfg, err := vz.NewVirtualMachineConfiguration(boot, cfg.CPUs, cfg.MemMiB<<20)
	if err != nil {
		return nil, fmt.Errorf("vm: configuration: %w", err)
	}

	var platOpts []vz.GenericPlatformConfigurationOption
	if len(cfg.MachineID) > 0 {
		mid, merr := vz.NewGenericMachineIdentifierWithData(cfg.MachineID)
		if merr != nil {
			return nil, fmt.Errorf("vm: machine id: %w", merr)
		}
		platOpts = append(platOpts, vz.WithGenericMachineIdentifier(mid))
	} else {
		mid, merr := vz.NewGenericMachineIdentifier()
		if merr != nil {
			return nil, fmt.Errorf("vm: new machine id: %w", merr)
		}
		platOpts = append(platOpts, vz.WithGenericMachineIdentifier(mid))
	}
	plat, err := vz.NewGenericPlatformConfiguration(platOpts...)
	if err != nil {
		return nil, fmt.Errorf("vm: platform: %w", err)
	}
	vmCfg.SetPlatformVirtualMachineConfiguration(plat)

	// airlock:allow-host-fs VM serial console stdin uses /dev/null, not a project path
	devNull, err := os.Open("/dev/null")
	if err != nil {
		return nil, fmt.Errorf("vm: open /dev/null: %w", err)
	}
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		_ = devNull.Close()
		return nil, fmt.Errorf("vm: console pipe: %w", err)
	}
	serialAtt, err := vz.NewFileHandleSerialPortAttachment(devNull, pipeW)
	if err != nil {
		_ = devNull.Close()
		_ = pipeR.Close()
		_ = pipeW.Close()
		return nil, fmt.Errorf("vm: serial attachment: %w", err)
	}
	serialCfg, err := vz.NewVirtioConsoleDeviceSerialPortConfiguration(serialAtt)
	if err != nil {
		_ = devNull.Close()
		_ = pipeR.Close()
		_ = pipeW.Close()
		return nil, fmt.Errorf("vm: serial port: %w", err)
	}
	vmCfg.SetSerialPortsVirtualMachineConfiguration([]*vz.VirtioConsoleDeviceSerialPortConfiguration{serialCfg})

	sockCfg, err := vz.NewVirtioSocketDeviceConfiguration()
	if err != nil {
		_ = devNull.Close()
		_ = pipeR.Close()
		_ = pipeW.Close()
		return nil, fmt.Errorf("vm: socket device: %w", err)
	}
	vmCfg.SetSocketDevicesVirtualMachineConfiguration([]vz.SocketDeviceConfiguration{sockCfg})

	entropyCfg, err := vz.NewVirtioEntropyDeviceConfiguration()
	if err != nil {
		_ = devNull.Close()
		_ = pipeR.Close()
		_ = pipeW.Close()
		return nil, fmt.Errorf("vm: entropy device: %w", err)
	}
	vmCfg.SetEntropyDevicesVirtualMachineConfiguration([]*vz.VirtioEntropyDeviceConfiguration{entropyCfg})

	if cfg.Disk != "" {
		diskAtt, derr := vz.NewDiskImageStorageDeviceAttachment(cfg.Disk, false)
		if derr != nil {
			_ = devNull.Close()
			_ = pipeR.Close()
			_ = pipeW.Close()
			return nil, fmt.Errorf("vm: disk attachment: %w", derr)
		}
		blkCfg, berr := vz.NewVirtioBlockDeviceConfiguration(diskAtt)
		if berr != nil {
			_ = devNull.Close()
			_ = pipeR.Close()
			_ = pipeW.Close()
			return nil, fmt.Errorf("vm: block device: %w", berr)
		}
		vmCfg.SetStorageDevicesVirtualMachineConfiguration([]vz.StorageDeviceConfiguration{blkCfg})
	}

	// Never configure a network device: guest must stay NIC-less.
	if ok, verr := vmCfg.Validate(); !ok || verr != nil {
		_ = devNull.Close()
		_ = pipeR.Close()
		_ = pipeW.Close()
		return nil, fmt.Errorf("vm: validate config: %w", verr)
	}

	machine, err := vz.NewVirtualMachine(vmCfg)
	if err != nil {
		_ = devNull.Close()
		_ = pipeR.Close()
		_ = pipeW.Close()
		return nil, fmt.Errorf("vm: create machine: %w", err)
	}
	socks := machine.SocketDevices()
	if len(socks) == 0 {
		_ = devNull.Close()
		_ = pipeR.Close()
		_ = pipeW.Close()
		return nil, errors.New("vm: no virtio socket device created")
	}

	consoleOut := cfg.Console
	if consoleOut == nil {
		consoleOut = io.Discard
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer pipeR.Close()
		_, _ = io.Copy(consoleOut, pipeR)
	}()

	return &VM{
		vm:          machine,
		sock:        socks[0],
		devNull:     devNull,
		consoleW:    pipeW,
		consoleDone: done,
	}, nil
}

// ListenVsock listens for guest-initiated virtio-vsock connections on port.
func (v *VM) ListenVsock(port uint32) (net.Listener, error) {
	return v.sock.Listen(port)
}

// DialVsock connects to a guest-side listener on port.
func (v *VM) DialVsock(port uint32) (*vz.VirtioSocketConnection, error) {
	return v.sock.Connect(port)
}

// Start boots the virtual machine.
func (v *VM) Start() error {
	return v.vm.Start()
}

// Wait blocks until the VM stops or enters the error state, then drains the serial console.
func (v *VM) Wait() error {
	defer v.closeConsole()

	st := v.vm.State()
	if st == vz.VirtualMachineStateStopped {
		return nil
	}
	if st == vz.VirtualMachineStateError {
		return errors.New("vm: entered error state")
	}
	for s := range v.vm.StateChangedNotify() {
		switch s {
		case vz.VirtualMachineStateStopped:
			return nil
		case vz.VirtualMachineStateError:
			return errors.New("vm: entered error state")
		}
	}
	return nil
}

// Stop forces the virtual machine off.
func (v *VM) Stop() error {
	var err error
	v.stopOnce.Do(func() {
		if v.vm.CanStop() {
			err = v.vm.Stop()
		}
		v.closeConsole()
	})
	return err
}

func (v *VM) closeConsole() {
	if v.consoleW != nil {
		_ = v.consoleW.Close()
	}
	if v.devNull != nil {
		_ = v.devNull.Close()
	}
	if v.consoleDone != nil {
		select {
		case <-v.consoleDone:
		case <-time.After(500 * time.Millisecond):
		}
	}
}
