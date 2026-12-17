package clientapi

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTransportLine(t *testing.T) {
	for line, want := range map[string]Transport{
		"awg 51801 HeaderProtectionKey=a2V5PT0= Jc=4": {Kind: "awg", Port: 51801,
			Awg: map[string]string{"Jc": "4", "HeaderProtectionKey": "a2V5PT0="}},
		"tls 443 /secret": {Kind: "tls", Port: 443, Path: "/secret"},
	} {
		got, err := ParseTransport(line)
		assert.NoError(t, err)
		assert.Equal(t, want, got)
		assert.Equal(t, line, got.String())
	}
	for _, bad := range []string{"", "awg", "awg x", "awg 0", "awg 70000"} {
		_, err := ParseTransport(bad)
		assert.Error(t, err, bad)
	}
}
