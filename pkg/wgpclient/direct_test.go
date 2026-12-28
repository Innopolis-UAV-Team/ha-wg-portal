package wgpclient

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/h44z/wg-portal/pkg/clientapi"
)

type fakeDirectTunnel struct {
	fakeTunnel
	direct  Direct
	flushes int
}

func (t *fakeDirectTunnel) ApplyDirect(d Direct) error { t.direct = d; return nil }
func (t *fakeDirectTunnel) FlushDns()                  { t.flushes++ }

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func dnsAnswer(t *testing.T, name string, qtype dnsmessage.Type, ttl uint32, addrs ...string) []byte {
	t.Helper()
	n := dnsmessage.MustNewName(name)
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 9, Response: true},
		Questions: []dnsmessage.Question{{Name: n, Type: qtype, Class: dnsmessage.ClassINET}}}
	for _, a := range addrs {
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: ttl},
			Body:   &dnsmessage.AResource{A: netip.MustParseAddr(a).As4()}})
	}
	raw, err := m.Pack()
	require.NoError(t, err)
	return raw
}

func TestDirector(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	tun := &fakeDirectTunnel{}
	user := UserDirect{Entries: []string{"mine.test", "198.51.0.0/16", "10.11.12.7", "not valid!"}, Apps: []string{`C:\a.exe`}}
	cfg := &Config{Addresses: pfx("127.0.0.1/32"), Dns: []string{"10.11.12.1", "lan"}}
	d := newDirector(cfg, tun, func() time.Time { return now })
	d.user = func() UserDirect { return user }
	nets := directNets{full: true, vpn: pfx("10.11.12.0/24"), local: pfx("192.168.77.0/24")}

	// without the coordinator's rules, which hold the blackholes, nothing is direct
	d.sync(nets)
	assert.Equal(t, Direct{}, tun.direct)
	assert.Contains(t, d.report().Problem, "coordinator")

	d.saved = savedRules{Hash: "1", Rules: &clientapi.DirectRules{Domains: []string{"admin.test"},
		Prefixes: []string{"203.0.113.0/24"}, Blackhole: []string{"198.51.100.0/24", "192.168.0.0/16"}}}
	d.sync(nets)
	defer d.stop()
	assert.True(t, tun.direct.AppsAllowed)
	assert.Equal(t, user.Apps, tun.direct.Apps)
	assert.Contains(t, d.report().Problem, "not valid!")
	in := func(ps []netip.Prefix, a string) bool {
		for _, p := range ps {
			if p.Contains(netip.MustParseAddr(a)) {
				return true
			}
		}
		return false
	}
	for a, want := range map[string]bool{
		"203.0.113.9":  true,  // the admins'
		"198.51.1.1":   true,  // the user's
		"198.51.100.5": false, // blackholed inside the user's network
		"10.11.12.7":   false, // the VPN's own
	} {
		assert.Equal(t, want, in(tun.direct.Prefixes, a), a)
	}
	// direct apps: the VPN and the blackholes stay in the tunnel, the host's own network does not
	for a, want := range map[string]bool{"10.11.12.7": true, "198.51.100.5": true, "192.168.1.1": true, "192.168.77.5": false,
		"203.0.113.9": false} {
		assert.Equal(t, want, in(tun.direct.Keep, a), a)
	}
	assert.Equal(t, 1, tun.flushes)
	d.sync(nets)
	assert.Equal(t, 1, tun.flushes, "nothing changed")

	// a website's address is direct before its answer goes out, and outlives a short TTL; never a blackholed one
	resp := dnsAnswer(t, "www.mine.test.", dnsmessage.TypeA, 60, "192.0.2.1", "198.51.100.5", "10.11.12.9")
	assert.Equal(t, resp, d.answer(resp))
	assert.True(t, in(tun.direct.Prefixes, "192.0.2.1"))
	assert.False(t, in(tun.direct.Prefixes, "198.51.100.5"))
	assert.False(t, in(tun.direct.Prefixes, "10.11.12.9"))
	d.answer(dnsAnswer(t, "other.test.", dnsmessage.TypeA, 60, "192.0.2.2"))
	assert.False(t, in(tun.direct.Prefixes, "192.0.2.2"))
	var https dnsmessage.Message // browsers must fall back to the A record
	require.NoError(t, https.Unpack(d.answer(dnsAnswer(t, "mine.test.", 65, 60, "192.0.2.1"))))
	assert.Empty(t, https.Answers)
	aaaa := dnsAnswer(t, "mine.test.", dnsmessage.TypeAAAA, 60, "192.0.2.1")
	assert.NotEqual(t, aaaa, d.answer(aaaa), "no IPv6 beside the tunnel: the website must use IPv4")
	nets.local = append(nets.local, pfx("2001:db8::/64")...)
	d.sync(nets)
	assert.Equal(t, aaaa, d.answer(aaaa))
	now = now.Add(minLearned - time.Second)
	d.sync(nets)
	assert.True(t, in(tun.direct.Prefixes, "192.0.2.1"))
	now = now.Add(2 * time.Second)
	d.sync(nets)
	assert.False(t, in(tun.direct.Prefixes, "192.0.2.1"))

	// a new blackhole and a removed rule take a learned address back
	d.answer(resp)
	d.saved.Hash, d.saved.Rules = "2", &clientapi.DirectRules{Domains: []string{"admin.test"}, Blackhole: []string{"192.0.2.0/24"}}
	d.sync(nets)
	assert.False(t, in(tun.direct.Prefixes, "192.0.2.1"))
	d.saved.Hash, d.saved.Rules = "3", &clientapi.DirectRules{Domains: []string{"admin.test"}, Blackhole: []string{"192.0.3.0/24"}}
	d.sync(nets)
	d.answer(resp)
	user = UserDirect{IgnoreAdmin: true, Entries: []string{"198.51.100.0/24"}}
	d.sync(nets)
	assert.Equal(t, pfx("198.51.100.0/24"), tun.direct.Prefixes)
	assert.True(t, in(tun.direct.Keep, "192.0.3.1"), "blackholes apply without the admins' list")

	d.sync(directNets{full: false}) // split tunnel: direct anyway
	assert.Equal(t, Direct{}, tun.direct)
}

// Windows: the forwarder runs without any rule, and a missing name gets an empty answer; everything else passes
func TestNoNXDomain(t *testing.T) {
	tun := &fakeDirectTunnel{}
	cfg := &Config{Addresses: pfx("127.0.0.1/32"), Dns: []string{"10.11.12.1"}}
	d := newDirector(cfg, tun, time.Now)
	missing := func(code dnsmessage.RCode) []byte {
		raw, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 9, Response: true, RCode: code}, Questions: []dnsmessage.Question{
			{Name: dnsmessage.MustNewName("gone.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
		require.NoError(t, err)
		return raw
	}
	assert.Equal(t, missing(dnsmessage.RCodeNameError), d.answer(missing(dnsmessage.RCodeNameError)), "not asked for")

	d.noNXDomain = true
	assert.Equal(t, missing(dnsmessage.RCodeSuccess), d.answer(missing(dnsmessage.RCodeNameError)))
	assert.Equal(t, missing(dnsmessage.RCodeServerFailure), d.answer(missing(dnsmessage.RCodeServerFailure)))

	for _, full := range []bool{true, false} { // the DNS lock is on in a split tunnel too
		d.sync(directNets{full: full})
		if !d.dns.Listening(cfg.Addresses[0].Addr()) {
			t.Skip("cannot listen on port 53 here")
		}
		assert.Equal(t, Direct{Dns: cfg.Addresses[0].Addr()}, tun.direct)
	}
	d.stop()
	assert.Equal(t, Direct{}, tun.direct)
	assert.False(t, d.dns.Listening(cfg.Addresses[0].Addr()))

	cfg.Dns = []string{"lan"} // only a search domain: nobody to ask
	d.sync(directNets{})
	assert.Equal(t, Direct{}, tun.direct)
}

// the rules are cached for the next start
func TestSavedDirectRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state-x.json")
	_, err := LoadDirectRules(path)
	require.Error(t, err)
	want := &clientapi.DirectRules{Domains: []string{"a.test"}}
	require.NoError(t, saveJson(directRulesPath(path), savedRules{Hash: "h", Rules: want}))
	got, err := LoadDirectRules(path)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
