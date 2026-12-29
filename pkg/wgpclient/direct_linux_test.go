//go:build linux && !android

package wgpclient

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestIntersect(t *testing.T) {
	assert.Equal(t, pfx("10.1.0.0/16", "10.2.3.4/32", "10.1.0.0/16", "10.2.3.0/24", "11.0.0.0/8", "2001:db8::/32"),
		intersect(pfx("10.1.0.0/16", "10.2.3.4/32", "10.0.0.0/7", "2001:db8::/32", "192.0.2.0/24"),
			pfx("10.1.0.0/16", "10.2.3.0/24", "11.0.0.0/8", "2000::/3")))
}

const (
	siteA   = "9.9.9.9:80" // direct in most steps
	siteB   = "9.9.9.8:80"
	black   = "6.6.6.6:80"
	dnsSite = "8.8.8.8:53"
	siteA6  = "[2001:db8:9::9]:80"
	siteB6  = "[2001:db8:9::8]:80"
)

// TestDirectRouting runs in network namespaces: this process is the client, two more answer for the same internet
// addresses, one behind the uplink and one behind the "tunnel" (a veth pair). They say who they are, and who asked.
// Needs root; the part with direct programs also iptables with the cgroup match and a writable cgroup v2.
func TestDirectRouting(t *testing.T) {
	const roleKey = "WGP_TEST_ROLE"
	switch role := os.Getenv(roleKey); role {
	case "":
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestDirectRouting$", "-test.v", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), roleKey+"=client")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
		out, err := cmd.CombinedOutput()
		if errors.Is(err, unix.EPERM) || os.Geteuid() != 0 {
			t.Skip("needs root and network namespaces")
		}
		t.Log("in its namespace:\n" + string(out))
		require.NoError(t, err)
	case "client":
		testDirectRouting(t, func(role string) *exec.Cmd {
			cmd := exec.Command("/proc/self/exe", "-test.run=^TestDirectRouting$")
			cmd.Env = append(os.Environ(), roleKey+"="+role)
			cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
			cmd.Stderr = os.Stderr
			return cmd
		})
	case "program":
		require.NoError(t, JoinDirect("iatest0"))
		for !DirectReady("iatest0") {
			time.Sleep(20 * time.Millisecond)
		}
		for _, a := range []string{siteB, black, dnsSite, siteB6} {
			fmt.Println("RESULT", a, ask(a, ""))
		}
		for _, a := range []string{siteB, black, dnsSite} { // on the uplink's own device
			d := net.Dialer{Timeout: time.Second, Control: func(_, _ string, c syscall.RawConn) (err error) {
				_ = c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), "up0") })
				return err
			}}
			c, err := d.Dial("tcp", a)
			fmt.Println("RESULT bound", a, err == nil && strings.HasPrefix(siteConn{c, nil}.say(), "uplink"))
		}
		c := dialSite(siteB, "")
		fmt.Println("RESULT open", c.say())
		_, _ = os.Stdin.Read(make([]byte, 1))
		fmt.Println("RESULT open", c.say())
		os.Exit(0)
	default: // uplink or tunnel
		serveSites(role)
	}
}

func serveSites(role string) {
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	var link netlink.Link
	for link == nil {
		time.Sleep(10 * time.Millisecond)
		link, _ = netlink.LinkByName("peer")
	}
	lo, err := netlink.LinkByName("lo")
	check(err)
	check(netlink.LinkSetUp(lo))
	net4, net6 := map[string]string{"uplink": "10.0.1.1/24", "tunnel": "10.0.2.1/24"}[role],
		map[string]string{"uplink": "2001:db8:1::1/64", "tunnel": "fd00:2::1/64"}[role]
	addr := func(l netlink.Link, s string) {
		a, err := netlink.ParseAddr(s)
		check(err)
		a.Flags = unix.IFA_F_NODAD
		check(netlink.AddrReplace(l, a))
	}
	addr(link, net4)
	addr(link, net6)
	check(netlink.LinkSetUp(link))
	for _, s := range []string{siteA, siteB, black, dnsSite, siteA6, siteB6} {
		a := netip.MustParseAddrPort(s).Addr()
		addr(link, netip.PrefixFrom(a, a.BitLen()).String())
	}
	for _, d := range []string{"0.0.0.0/0", "2000::/3"} { // answer whoever asks, through the same link
		check(netlink.RouteReplace(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipNet(netip.MustParsePrefix(d))}))
	}
	serve := func(l net.Listener) {
		for {
			c, err := l.Accept()
			check(err)
			go func() {
				defer c.Close()
				from := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
				for r := bufio.NewReader(c); ; {
					if _, err := r.ReadString('\n'); err != nil {
						return
					}
					fmt.Fprintf(c, "%s %s\n", role, from)
				}
			}()
		}
	}
	http, err := net.Listen("tcp", ":80")
	check(err)
	dns, err := net.Listen("tcp", ":53")
	check(err)
	go serve(dns)
	fmt.Println("ready")
	serve(http)
}

type siteConn struct {
	net.Conn
	err error
}

// say asks the site who it is; the answer is "<uplink or tunnel> <the address it saw>".
func (c siteConn) say() string {
	if c.err != nil {
		return c.err.Error()
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte("?\n"))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err.Error()
	}
	return strings.TrimSpace(line)
}

func dialSite(addr, from string) siteConn {
	d := net.Dialer{Timeout: 3 * time.Second}
	if from != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(from)}
	}
	c, err := d.Dial("tcp", addr)
	return siteConn{c, err}
}

func ask(addr, from string) string {
	c := dialSite(addr, from)
	if c.err == nil {
		defer c.Close()
	}
	return c.say()
}

func testDirectRouting(t *testing.T, start func(role string) *exec.Cmd) {
	const name, up, tun, tun6 = "iatest0", "uplink 10.0.1.2", "tunnel 10.0.2.2", "tunnel fd00:2::2"
	up6 := "uplink 2001:db8:1::2"
	if _, err := netlink.RuleList(netlink.FAMILY_V6); err != nil { // e.g. WSL: IPv6 must stay in the tunnel
		up6 = tun6
	}
	for _, k := range []string{"all", "default"} { // strict, the hardest case
		require.NoError(t, os.WriteFile("/proc/sys/net/ipv4/conf/"+k+"/rp_filter", []byte("1"), 0o644))
	}
	lo, _ := netlink.LinkByName("lo")
	require.NoError(t, netlink.LinkSetUp(lo))
	links := map[string]netlink.Link{}
	for role, l := range map[string]struct{ name, a4, a6 string }{
		"uplink": {"up0", "10.0.1.2/24", "2001:db8:1::2/64"}, "tunnel": {name, "10.0.2.2/32", "fd00:2::2/128"}} {
		cmd := start(role)
		cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWNET
		out, _ := cmd.StdoutPipe()
		require.NoError(t, cmd.Start())
		defer cmd.Process.Kill()
		attrs := netlink.NewLinkAttrs()
		attrs.Name = l.name
		require.NoError(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "peer", PeerNamespace: netlink.NsPid(cmd.Process.Pid)}))
		link, err := netlink.LinkByName(l.name)
		require.NoError(t, err)
		for _, s := range []string{l.a4, l.a6} {
			a, _ := netlink.ParseAddr(s)
			if a.IP.To4() == nil {
				a.Flags = unix.IFA_F_NODAD
			}
			require.NoError(t, netlink.AddrReplace(link, a))
		}
		require.NoError(t, netlink.LinkSetUp(link))
		_, err = bufio.NewReader(out).ReadString('\n')
		require.NoError(t, err)
		links[role] = link
	}
	for _, gw := range []string{"10.0.1.1", "2001:db8:1::1"} {
		require.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: links["uplink"].Attrs().Index, Gw: net.ParseIP(gw)}))
	}

	var dnsSet []string
	SetDns = func(_ string, dns []string) error { dnsSet = dns; return nil }
	// the config's network 10.0.0.0/16 contains the uplink's 10.0.1.0/24, which must keep winning
	cfg := &Config{Addresses: pfx("10.0.2.2/32", "fd00:2::2/128"), Dns: []string{"10.0.2.1", "lan"},
		PeerAllowedIps: pfx("0.0.0.0/0", "::/0", "10.0.0.0/16", "fd00:2::/64")}
	client := newTunnel(cfg, name, false).(*linuxTunnel)
	allowed := allowedIps(cfg.PeerAllowedIps, false, nil, client.LocalPrefixes(), nil)
	require.NoError(t, client.applyRoutes(links["tunnel"], allowed, true))
	before := hostState(t)
	require.NotContains(t, before, "rule 32700")
	keep := pfx("6.6.6.6/32", "10.0.0.0/16")
	direct := Direct{AppsAllowed: true, Keep: keep, Prefixes: pfx("9.9.9.9/32", "2001:db8:9::9/128"), Dns: netip.MustParseAddr("10.0.2.2")}
	nothing := Direct{AppsAllowed: true, Keep: keep}

	require.NoError(t, client.ApplyDirect(nothing))
	assert.Equal(t, before, hostState(t), "nothing direct changes nothing")
	assert.Equal(t, cfg.Dns, dnsSet)
	assert.Equal(t, tun, ask(siteA, ""))
	assert.Equal(t, tun6, ask(siteA6, ""))
	inTunnel, inTunnel6 := dialSite(siteA, ""), dialSite(siteA6, "")
	assert.Equal(t, tun, inTunnel.say())

	require.NoError(t, client.ApplyDirect(direct))
	t.Log(hostState(t))
	assert.Equal(t, []string{"10.0.2.2", "lan"}, dnsSet)
	for a, want := range map[string]string{siteA: up, siteA6: up6, siteB: tun, siteB6: tun6, black: tun,
		"10.0.1.1:80": up, "10.0.2.1:80": tun} {
		assert.Equal(t, want, ask(a, ""), a)
	}
	assert.Equal(t, tun, inTunnel.say(), "an open connection stays in the tunnel when its address becomes direct")
	assert.Equal(t, tun6, inTunnel6.say())
	assert.Equal(t, "tunnel 10.0.1.2", ask(black, "10.0.1.2"), "a blackhole stays in the tunnel, whatever the source")
	beside, beside6 := dialSite(siteA, ""), dialSite(siteA6, "")
	assert.Equal(t, up, beside.say())
	assert.Equal(t, up6, beside6.say())

	// the address expires, then nothing at all is direct: the open connections still are
	for _, d := range []Direct{{AppsAllowed: true, Keep: keep, Prefixes: pfx("9.9.9.7/32")}, nothing, {}} {
		require.NoError(t, client.ApplyDirect(d))
		assert.Equal(t, up, beside.say())
		assert.Equal(t, up6, beside6.say())
		assert.Equal(t, tun, inTunnel.say())
		assert.Equal(t, tun, ask(siteA, ""))
		assert.Equal(t, tun6, ask(siteA6, ""))
	}
	assert.Equal(t, cfg.Dns, dnsSet)
	beside.Close()
	beside6.Close()
	require.Eventually(t, func() bool { return client.ApplyDirect(Direct{}) == nil && hostState(t) == before }, 5*time.Second,
		50*time.Millisecond, "back to the routes in main once the last direct connection is closed")
	assert.Equal(t, tun, inTunnel.say())
	assert.Equal(t, tun6, inTunnel6.say())

	// what a killed process left is taken over, or removed
	require.NoError(t, client.ApplyDirect(direct))
	client = newTunnel(cfg, name, false).(*linuxTunnel)
	require.NoError(t, client.applyRoutes(links["tunnel"], allowed, true))
	require.NoError(t, client.ApplyDirect(nothing))
	assert.Equal(t, before, hostState(t))

	many := direct
	for i := range 5000 {
		many.Prefixes = append(many.Prefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{20, byte(i >> 8), byte(i), 1}), 32))
		many.Keep = append(many.Keep, netip.PrefixFrom(netip.AddrFrom4([4]byte{30, byte(i >> 8), byte(i), 0}), 24))
	}
	begin := time.Now()
	require.NoError(t, client.ApplyDirect(many))
	all := time.Since(begin)
	many.Prefixes = append(slices.Clone(many.Prefixes), pfx("9.9.9.8/32")...)
	begin = time.Now()
	require.NoError(t, client.ApplyDirect(many))
	t.Logf("5000 direct and 5000 kept networks: %s, one more address: %s", all, time.Since(begin))
	assert.Equal(t, up, ask(siteB, ""))
	require.NoError(t, client.ApplyDirect(direct))

	t.Run("programs", func(t *testing.T) { testDirectProgram(t, client, start, direct, up, up6) })

	require.NoError(t, client.ApplyDirect(direct))
	require.NoError(t, client.Remove())
	after := hostState(t)
	assert.NotContains(t, after, "rule 32700")
	assert.NotContains(t, after, "table 1")
	assert.Equal(t, up, ask(siteB, ""))
}

func testDirectProgram(t *testing.T, client *linuxTunnel, start func(string) *exec.Cmd, direct Direct, up, up6 string) {
	probe := client.name + ".probe"
	dir, err := directCgroup(probe)
	if err == nil {
		dir = strings.TrimSuffix(dir, ".direct")
		if err = os.Mkdir(dir, 0o755); err == nil {
			err = ipt(ipFamilies[0], "-t", "mangle", "-A", "OUTPUT", "-m", "cgroup", "--path", probe, "-j", "ACCEPT")
			_ = ipt(ipFamilies[0], "-t", "mangle", "-F", "OUTPUT")
			_ = os.Remove(dir)
		}
		if err == nil {
			err = ipt(ipFamilies[0], "-t", "nat", "-L")
		}
	}
	if err != nil {
		t.Skip("no direct programs here: ", err)
	}
	cmd := start("program")
	in, _ := cmd.StdinPipe()
	pipe, _ := cmd.StdoutPipe()
	require.NoError(t, cmd.Start())
	defer cmd.Process.Kill()
	require.Eventually(t, func() bool {
		return client.ApplyDirect(direct) == nil && DirectReady(client.name)
	}, 5*time.Second, 50*time.Millisecond)
	t.Log(hostState(t))
	out := bufio.NewReader(pipe)
	next := func() string {
		line, _ := out.ReadString('\n')
		return strings.TrimPrefix(strings.TrimSpace(line), "RESULT ")
	}
	assert.Equal(t, siteB+" "+up, next())
	assert.Equal(t, black+" tunnel 10.0.2.2", next(), "a blackhole stays in the tunnel")
	assert.Equal(t, dnsSite+" tunnel 10.0.2.2", next(), "DNS stays in the tunnel")
	assert.Equal(t, siteB6+" "+up6, next())
	assert.Equal(t, "bound "+siteB+" true", next())
	assert.Equal(t, "bound "+black+" false", next(), "a blackhole is not reached through a device either")
	assert.Equal(t, "bound "+dnsSite+" false", next())
	assert.Equal(t, "open "+up, next())
	assert.Equal(t, "tunnel 10.0.2.2", ask(siteB, ""), "other programs use the tunnel")
	require.NoError(t, ipt(ipFamilies[0], "-t", "mangle", "-F")) // somebody reloads a firewall
	require.NoError(t, client.ApplyDirect(direct))
	require.NoError(t, client.ApplyDirect(direct))
	_, _ = in.Write([]byte("\n"))
	assert.Equal(t, "open "+up, next())
	_, _ = io.Copy(io.Discard, out)
	_ = cmd.Wait()
	require.Eventually(t, func() bool { return client.ApplyDirect(direct) == nil && !DirectReady(client.name) }, 5*time.Second,
		50*time.Millisecond)
	for _, table := range []string{"mangle", "nat"} {
		listed, _ := exec.Command("iptables", "-t", table, "-S").CombinedOutput()
		assert.NotContains(t, string(listed), client.name)
	}
}

// hostState lists the ip rules, and the routes of all tables but local, in a fixed order.
func hostState(t *testing.T) string {
	t.Helper()
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	require.NoError(t, err)
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	require.NoError(t, err)
	var out []string
	for _, r := range rules {
		out = append(out, fmt.Sprintf("rule %d family %d %s", r.Priority, r.Family, r))
	}
	for _, r := range routes {
		if r.Table != unix.RT_TABLE_LOCAL {
			out = append(out, fmt.Sprintf("table %d %s dev %d type %d", r.Table, r.Dst, r.LinkIndex, r.Type))
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}
