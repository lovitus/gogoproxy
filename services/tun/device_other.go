//go:build !linux

package tun

import (
	"errors"
	"fmt"
	"syscall"

	singtun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
)

func openDevice(opts *singtun.Options) (*device, error) {
	network, err := singtun.NewNetworkUpdateMonitor(opts.Logger)
	if err != nil {
		return nil, err
	}
	if err := network.Start(); err != nil {
		return nil, errors.Join(err, network.Close())
	}
	monitor, err := singtun.NewDefaultInterfaceMonitor(network, opts.Logger, singtun.DefaultInterfaceMonitorOptions{InterfaceFinder: opts.InterfaceFinder})
	if err != nil {
		return nil, errors.Join(err, network.Close())
	}
	monitor.RegisterMyInterface(opts.Name)
	if err := monitor.Start(); err != nil {
		return nil, errors.Join(err, monitor.Close(), network.Close())
	}
	opts.InterfaceMonitor = monitor
	native, err := singtun.New(*opts)
	if err != nil {
		return nil, errors.Join(err, monitor.Close(), network.Close())
	}
	d := &device{native: native, activate: native.Start, close: func() error {
		return errors.Join(native.Close(), monitor.Close(), network.Close())
	}}
	if opts.AutoRoute {
		d.control = func(network, address string, conn syscall.RawConn) error {
			if M.ParseSocksaddr(address).Addr.IsLoopback() {
				return nil
			}
			iface := monitor.DefaultInterface()
			if iface == nil || iface.Name == opts.Name {
				return fmt.Errorf("no default interface outside TUN %s", opts.Name)
			}
			return control.BindToInterface0(opts.InterfaceFinder, conn, network, address, iface.Name, iface.Index, false)
		}
	}
	return d, nil
}
