package routelist

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

type testRR struct {
	name  string
	ttl   uint32
	cname string
	addr  string
}

func buildResponse(t *testing.T, question string, rcode dnsmessage.RCode, answers ...testRR) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true, RCode: rcode})
	require.NoError(t, b.StartQuestions())
	require.NoError(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(question),
		Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
	require.NoError(t, b.StartAnswers())
	for _, a := range answers {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(a.name), Class: dnsmessage.ClassINET, TTL: a.ttl}
		switch {
		case a.cname != "":
			require.NoError(t, b.CNAMEResource(h, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(a.cname)}))
		case netip.MustParseAddr(a.addr).Is4():
			require.NoError(t, b.AResource(h, dnsmessage.AResource{A: netip.MustParseAddr(a.addr).As4()}))
		default:
			require.NoError(t, b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(a.addr).As16()}))
		}
	}
	msg, err := b.Finish()
	require.NoError(t, err)
	return msg
}

func TestDomainMatcher(t *testing.T) {
	m := Matcher{"blocked.test": Blackhole, "example.com": Bypass}
	for name, want := range map[string]Kind{
		"example.com.":         Bypass,
		"WWW.Example.com.":     Bypass, // subdomain, case insensitive
		"a.b.blocked.test":     Blackhole,
		"notexample.com.":      "",                          // suffix match is label based
		"example.com.evil.net": "",
	} {
		got, _ := m.Match(name)
		assert.Equal(t, want, got, name)
	}
}

func TestAnswer(t *testing.T) {
	m := Matcher{"blocked.test": Blackhole, "video.example": Bypass, "cdn.example": Bypass}

	// direct match, TTL clamped to the 10 min minimum
	kind, hits := Answer(buildResponse(t, "www.video.example.", dnsmessage.RCodeSuccess,
		testRR{name: "www.video.example.", ttl: 5, addr: "192.0.2.1"},
		testRR{name: "www.video.example.", ttl: 900, addr: "2001:db8::1"}), m)
	assert.Equal(t, []Hit{
		{Addr: netip.MustParseAddr("192.0.2.1"), Timeout: 600},
		{Addr: netip.MustParseAddr("2001:db8::1"), Timeout: 900},
	}, hits)

	// the question does not match, but a CNAME owner in the chain does; TTL clamped to 1 day
	kind, hits = Answer(buildResponse(t, "unlisted.test.", dnsmessage.RCodeSuccess,
		testRR{name: "unlisted.test.", ttl: 60, cname: "edge.cdn.example."},
		testRR{name: "edge.cdn.example.", ttl: 60, cname: "host.provider.net."},
		testRR{name: "host.provider.net.", ttl: 999999, addr: "198.51.100.7"}), m)
	assert.Equal(t, []Hit{
		{Addr: netip.MustParseAddr("198.51.100.7"), Timeout: 24 * 60 * 60},
	}, hits)

	// a chain through a bypassed and a blackholed name is blackholed
	kind, hits = Answer(buildResponse(t, "www.video.example.", dnsmessage.RCodeSuccess,
		testRR{name: "www.video.example.", ttl: 60, cname: "x.blocked.test."},
		testRR{name: "x.blocked.test.", ttl: 120, addr: "203.0.113.5"}), m)
	require.Len(t, hits, 1)
	assert.Equal(t, Blackhole, kind)

	// no match, NXDOMAIN and garbage yield nothing
	for _, msg := range [][]byte{
		buildResponse(t, "other.test.", dnsmessage.RCodeSuccess, testRR{name: "other.test.", ttl: 60, addr: "192.0.2.2"}),
		buildResponse(t, "www.video.example.", dnsmessage.RCodeNameError),
		{1, 2, 3},
	} {
		kind, hits = Answer(msg, m)
		assert.Empty(t, kind)
		assert.Empty(t, hits)
	}

	// a blackholed name is known as such without any address (an HTTPS record carries some of its own)
	kind, _ = Answer(buildResponse(t, "blocked.test.", dnsmessage.RCodeSuccess), m)
	assert.Equal(t, Blackhole, kind)
	kind, _ = Answer(buildResponse(t, "unlisted.test.", dnsmessage.RCodeSuccess,
		testRR{name: "unlisted.test.", ttl: 60, cname: "x.blocked.test."}), m)
	assert.Equal(t, Blackhole, kind)
	var refused dnsmessage.Message
	require.NoError(t, refused.Unpack(Empty(buildResponse(t, "blocked.test.", dnsmessage.RCodeSuccess,
		testRR{name: "blocked.test.", ttl: 60, addr: "192.0.2.2"}), dnsmessage.RCodeNameError)))
	assert.Equal(t, dnsmessage.RCodeNameError, refused.RCode)
	assert.Equal(t, uint16(7), refused.ID)
	assert.Len(t, refused.Questions, 1)
	assert.Empty(t, refused.Answers)
}

func TestNormalizeUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.53":       "192.0.2.53:53",
		" 192.0.2.53:5353": "192.0.2.53:5353",
		"dns.example":      "dns.example:53",
		"2001:db8::53":     "[2001:db8::53]:53",
		"[2001:db8::53]:5": "[2001:db8::53]:5",
		"":                 "",
		"host:notaport":    "",
		"https://portal.example/api/v1/client/dns-query": "https://portal.example/api/v1/client/dns-query",
		"https:///dns-query":                             "",
		"https://a.example/q,b":                          "",
	} {
		got, _ := NormalizeUpstream(in)
		assert.Equal(t, want, got, in)
	}
}

func TestExchangeDoh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write(append([]byte("answer to "), body...))
	}))
	defer srv.Close()

	resp, err := Exchange([]byte("q"), "udp", srv.URL+"/dns-query")
	assert.NoError(t, err)
	assert.Equal(t, "answer to q", string(resp))

	srv.Config.Handler = http.NotFoundHandler() // a non-200 status is a failed upstream
	_, err = Exchange([]byte("q"), "udp", srv.URL+"/dns-query")
	assert.Error(t, err)
}

func TestForwarderOnlyThisHost(t *testing.T) {
	own, other := &net.UDPAddr{IP: net.ParseIP("10.11.12.3"), Port: 53}, &net.UDPAddr{IP: net.ParseIP("10.11.12.4"), Port: 4000}
	self := &net.UDPAddr{IP: net.ParseIP("10.11.12.3"), Port: 4000}
	f := NewForwarder(nil)
	assert.True(t, f.allowed(own, other)) // a jumper serves its clients
	f.OnlyThisHost = true
	assert.True(t, f.allowed(own, self))
	assert.False(t, f.allowed(own, other))
}

func TestFitUdp(t *testing.T) {
	query := func(ednsSize int) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7})
		require.NoError(t, b.StartQuestions())
		require.NoError(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("big.example."),
			Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
		if ednsSize > 0 {
			require.NoError(t, b.StartAdditionals())
			var h dnsmessage.ResourceHeader
			require.NoError(t, h.SetEDNS0(ednsSize, dnsmessage.RCodeSuccess, false))
			require.NoError(t, b.OPTResource(h, dnsmessage.OPTResource{}))
		}
		msg, err := b.Finish()
		require.NoError(t, err)
		return msg
	}
	var answers []testRR
	for i := 1; i <= 30; i++ { // about 840 bytes: over 512, under 1232
		answers = append(answers, testRR{name: "big.example.", ttl: 60, addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}).String()})
	}
	big := buildResponse(t, "big.example.", dnsmessage.RCodeSuccess, answers...)
	require.Greater(t, len(big), 512)

	assert.Equal(t, big, fitUdp(query(1232), big)) // fits the client's EDNS size
	short := fitUdp(query(0), big)                 // no EDNS: 512 bytes at most
	var m dnsmessage.Message
	require.NoError(t, m.Unpack(short))
	assert.True(t, m.Truncated)
	assert.Equal(t, uint16(7), m.ID)
	assert.Equal(t, "big.example.", m.Questions[0].Name.String())
	assert.Empty(t, m.Answers)
}

func TestForwardTriesFailedUpstreamLast(t *testing.T) {
	var deadHits int
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		deadHits++
		w.WriteHeader(http.StatusForbidden)
	}))
	defer dead.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("a")) }))
	defer good.Close()

	f := NewForwarder(func(resp []byte) []byte { return resp })
	f.upstreams.Store(&[]string{dead.URL, good.URL})
	assert.Equal(t, "a", string(f.forward([]byte("q"), "udp")))
	assert.Equal(t, "a", string(f.forward([]byte("q"), "udp")))
	assert.Equal(t, 1, deadHits, "a failed upstream is skipped while another answers")

	f.failed.Store(dead.URL, time.Now().Add(-time.Second)) // retry time reached
	f.forward([]byte("q"), "udp")
	assert.Equal(t, 2, deadHits)

	f.upstreams.Store(&[]string{dead.URL}) // the only upstream is still tried
	assert.Nil(t, f.forward([]byte("q"), "udp"))
	assert.Equal(t, 3, deadHits)
}

func TestForwardKeepsUpstreamThatFailedOneQuery(t *testing.T) {
	pihole := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q, _ := io.ReadAll(r.Body); string(q) == "slow external" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("internal"))
	}))
	defer pihole.Close()
	public := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("public")) }))
	defer public.Close()

	f := NewForwarder(func(resp []byte) []byte { return resp })
	f.upstreams.Store(&[]string{pihole.URL, public.URL})
	assert.Equal(t, "internal", string(f.forward([]byte("name"), "udp")))
	assert.Equal(t, "public", string(f.forward([]byte("slow external"), "udp")))
	assert.Equal(t, "internal", string(f.forward([]byte("name"), "udp")), "one failed query must not move the others")

	f.answered.Store(pihole.URL, time.Now().Add(-upstreamRetry)) // silent for long enough: now it counts as down
	assert.Equal(t, "public", string(f.forward([]byte("slow external"), "udp")))
	assert.Equal(t, "public", string(f.forward([]byte("name"), "udp")))
}
