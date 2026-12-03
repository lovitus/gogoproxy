package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/sagernet/netlink"
	singtun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"golang.org/x/sys/unix"
)

// All instances bypass TUN routing for sockets they open on the underlay.
const tunOutboundMark = 1 << 29

func openDevice(opts *singtun.Options) (*device, error) {
	req, err := unix.NewIfreq(opts.Name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, os.NewSyscallError("open /dev/net/tun", err)
	}
	// sing-tun uses zero as the sentinel for opening its own device.
	if fd == 0 {
		fd, err = unix.FcntlInt(0, unix.F_DUPFD_CLOEXEC, 1)
		_ = unix.Close(0)
		if err != nil {
			return nil, err
		}
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		_ = unix.Close(fd)
		return nil, os.NewSyscallError("TUNSETIFF", err)
	}
	opts.Name = req.Name()
	opts.FileDescriptor = fd
	opts.EXP_ExternalConfiguration = true
	native, err := singtun.New(*opts)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	d := &device{native: native, activate: native.Start, close: native.Close}
	link, err := netlink.LinkByName(opts.Name)
	if err == nil {
		err = configureLinuxLink(link, opts)
	}
	if err != nil {
		return nil, errors.Join(err, native.Close())
	}
	if opts.AutoRoute {
		routing := linuxRouting{link: link, table: 100000 + link.Attrs().Index}
		d.control = control.RoutingMark(tunOutboundMark)
		d.activate = func() error {
			if err := native.Start(); err != nil {
				return err
			}
			return routing.start(opts)
		}
		d.close = func() error {
			return errors.Join(routing.close(), native.Close())
		}
	}
	return d, nil
}

func configureLinuxLink(link netlink.Link, opts *singtun.Options) error {
	if err := netlink.LinkSetMTU(link, int(opts.MTU)); err != nil {
		return err
	}
	for _, prefixes := range [][]netip.Prefix{opts.Inet4Address, opts.Inet6Address} {
		for _, p := range prefixes {
			addr := netlink.Addr{IPNet: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
			if p.Addr().Is6() {
				addr.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(link, &addr); err != nil {
				return fmt.Errorf("add TUN address %s: %w", p, err)
			}
		}
	}
	return netlink.LinkSetUp(link)
}

type linuxRouting struct {
	link  netlink.Link
	table int
	rules []*netlink.Rule
}

func (r *linuxRouting) start(opts *singtun.Options) error {
	// The default routes belong to the exclusive, nonpersistent link. The
	// kernel removes them with the device, including on abnormal exit.
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: r.table}, netlink.RT_FILTER_TABLE)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	if len(routes) != 0 {
		return fmt.Errorf("TUN route table %d already contains routes", r.table)
	}
	existing, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return err
	}
	for _, rule := range existing {
		if rule.Table == r.table {
			return fmt.Errorf("TUN route table %d already referenced by a policy rule", r.table)
		}
	}
	for _, ip := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		family := netlink.FAMILY_V4
		if ip.Is6() {
			family = netlink.FAMILY_V6
			if len(opts.Inet6Address) == 0 {
				data, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
				if errors.Is(err, os.ErrNotExist) || err == nil && strings.TrimSpace(string(data)) == "1" {
					continue
				}
			}
		}
		// In strict mode the unconfigured family also goes to the device;
		// JudgeFlow drops it before any outbound socket is opened.
		route := netlink.Route{LinkIndex: r.link.Attrs().Index, Table: r.table,
			Dst: &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(0, ip.BitLen())}}
		if err := netlink.RouteAdd(&route); err != nil {
			return fmt.Errorf("add TUN default route for %s: %w", ip, err)
		}
		rule := netlink.NewRule()
		rule.Family, rule.Table, rule.Priority = family, r.table, singtun.DefaultIPRoute2RuleIndex
		rule.MarkSet, rule.Mask = true, tunOutboundMark
		if err := netlink.RuleAdd(rule); err != nil {
			return fmt.Errorf("add TUN policy rule: %w", err)
		}
		r.rules = append(r.rules, rule)
	}
	return nil
}

func (r *linuxRouting) close() error {
	var err error
	for _, rule := range r.rules {
		if e := netlink.RuleDel(rule); e != nil && !errors.Is(e, unix.ENOENT) {
			err = errors.Join(err, e)
		}
	}
	return err
}
