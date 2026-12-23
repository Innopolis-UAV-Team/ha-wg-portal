package awg

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"maps"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func opts(override map[string]string) map[string]string {
	o := map[string]string{"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "20", "S2": "24", "S3": "16", "S4": "12",
		"HeaderProtectionKey": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}
	maps.Copy(o, override)
	return o
}

func TestParse(t *testing.T) {
	p, err := Parse(opts(map[string]string{"H1": "1", "H4": "4"}))
	require.NoError(t, err)
	assert.NoError(t, p.CheckMtu(1408))
	assert.ErrorContains(t, p.CheckMtu(1409), "at most 1408")
	for range 50 {
		for _, j := range p.Junk() {
			assert.True(t, len(j) >= 40 && len(j) <= 70)
		}
	}
	for name, bad := range map[string]map[string]string{
		"S2 must be at least 12":       {"S2": "11"},
		"S3 must be at most S1":        {"S3": "200"},
		"S1 must be at most":           {"S1": "1200"},
		"H1 must be 1":                 {"H1": "5"},
		"Jmin <= Jmax":                 {"Jmin": "80"},
		"Jc must be a number":          {"Jc": "-1"},
		`"I1" is not supported`:        {"I1": "<b 0x01>"},
		"HeaderProtectionKey must be":  {"HeaderProtectionKey": "short"},
		"HeaderProtectionKey is missi": {"HeaderProtectionKey": base64.StdEncoding.EncodeToString(make([]byte, 32))},
	} {
		_, err := Parse(opts(bad))
		assert.ErrorContains(t, err, name)
	}
	_, err = Parse(opts(map[string]string{"HeaderProtectionKey": opts(nil)["HeaderProtectionKey"] + "\n"}))
	assert.ErrorContains(t, err, "HeaderProtectionKey must be", "a line break")
}

func TestRoundTrip(t *testing.T) {
	p, err := Parse(opts(nil))
	require.NoError(t, err)
	for typ, size := range map[int]int{TypeInitiation: 148, TypeResponse: 92, TypeCookie: 64, TypeData: 32, 4 << 8: 1440} {
		if typ > TypeData {
			typ = TypeData
		}
		msg := make([]byte, size)
		_, _ = rand.Read(msg)
		copy(msg, []byte{byte(typ), 0, 0, 0})
		pkt, got := p.Encode(nil, msg)
		require.Equal(t, typ, got)
		assert.Len(t, pkt, size+p.s[typ])
		assert.False(t, bytes.Contains(pkt, msg[:8]), "the header is masked")
		plain, got := p.Decode(pkt)
		assert.Equal(t, typ, got)
		assert.Equal(t, msg, plain)
	}

	junk := make([]byte, 168)
	for size := range len(junk) {
		_, _ = rand.Read(junk)
		_, typ := p.Decode(junk[:size])
		assert.Zero(t, typ)
		_, typ = p.Encode(nil, append([]byte{9}, junk[:size]...))
		assert.Zero(t, typ, "not WireGuard")
	}
}

// Two jumpers derive the same profile from their own keys, and their translators carry WireGuard both ways.
func TestMeshLink(t *testing.T) {
	var keys [2]*ecdh.PrivateKey
	for i := range keys {
		keys[i], _ = ecdh.X25519().GenerateKey(rand.Reader)
	}
	var profiles [2]*Profile
	for i := range 200 { // many links: every derived profile must pass the checks of Parse
		if i > 0 {
			keys[1], _ = ecdh.X25519().GenerateKey(rand.Reader)
		}
		var err error
		profiles[0], err = MeshProfile(keys[0].Bytes(), keys[1].PublicKey().Bytes())
		require.NoError(t, err)
		profiles[1], err = MeshProfile(keys[1].Bytes(), keys[0].PublicKey().Bytes())
		require.NoError(t, err)
		require.Equal(t, profiles[0], profiles[1])
		p := profiles[0]
		require.True(t, p.jmin <= p.jmax && p.jmax <= maxDatagram && p.s[4] <= 20 && p.s[3]+64 <= p.s[1]+148, "%+v", p)
		for typ := TypeInitiation; typ <= TypeData; typ++ {
			require.GreaterOrEqual(t, p.s[typ], 12)
		}
	}
	_, err := MeshProfile(keys[0].Bytes(), make([]byte, 32))
	assert.Error(t, err)

	port := func() int {
		c, err := net.ListenUDP("udp4", nil)
		require.NoError(t, err)
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	ports := [2]int{port(), port()}
	localhost := net.IPv4(127, 0, 0, 1)
	var tunnels [2]*net.UDPConn
	for i := range tunnels {
		tunnel := net.UDPAddr{IP: localhost, Port: port()}
		peer := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(ports[1-i]))
		c, err := DialMesh(profiles[i], peer, ports[i], tunnel.AddrPort())
		require.NoError(t, err)
		defer c.Close()
		tunnels[i], err = net.DialUDP("udp4", &tunnel, net.UDPAddrFromAddrPort(c.Addr()))
		require.NoError(t, err)
		defer tunnels[i].Close()
	}
	message := func(typ byte, size int) []byte {
		msg := make([]byte, size)
		_, _ = rand.Read(msg)
		copy(msg, []byte{typ, 0, 0, 0})
		return msg
	}
	for i, msg := range [][]byte{message(TypeInitiation, 148), message(TypeResponse, 92), message(TypeData, 1452)} {
		from, to := tunnels[i%2], tunnels[1-i%2]
		_, err := from.Write(msg)
		require.NoError(t, err)
		buf := make([]byte, BufferSize)
		_ = to.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := to.Read(buf)
		require.NoError(t, err)
		assert.Equal(t, msg, buf[:n])
	}
}
