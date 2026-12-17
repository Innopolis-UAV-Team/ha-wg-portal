package awg

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"maps"
	"testing"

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
