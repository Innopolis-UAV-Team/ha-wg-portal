package tlsws

import (
	"context"
	"encoding/hex"
	"math/rand/v2"
	"net"
	"slices"

	utls "github.com/refraction-networking/utls"
)

// trustAnchors is the body of Chrome 159's trust_anchors extension: the root store it ships with.
const trustAnchors = "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df130214" +
	"08839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c" +
	"08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d6790907" +
	"04d679090804d679090a04d679090b04d679090c04d679090d04d679090f"

// chrome is the ClientHello Chrome 159 sends for a WebSocket (captured 2026-12-17): uTLS's newest Chrome profile (133),
// with HTTP/1.1 only, as a WebSocket needs, and what Chrome added since.
// shortcut: it ages with Chrome, capture it again when uTLS has a newer profile or the transport gets blocked
func chrome() (*utls.ClientHelloSpec, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_133)
	if err != nil {
		return nil, err
	}
	anchors, err := hex.DecodeString(trustAnchors)
	if err != nil {
		return nil, err
	}
	for i, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ALPNExtension:
			e.AlpnProtocols = []string{"http/1.1"}
		case *utls.SignatureAlgorithmsExtension:
			grease := utls.SignatureScheme(0x0a0a + 0x1010*rand.IntN(16))
			e.SupportedSignatureAlgorithms = slices.Concat([]utls.SignatureScheme{grease, 0x0904, 0x0905, 0x0906}, // ML-DSA
				e.SupportedSignatureAlgorithms)
		case *utls.ApplicationSettingsExtensionNew: // only goes with HTTP/2; the order is random anyway
			spec.Extensions[i] = &utls.GenericExtension{Id: 51764, Data: anchors}
		}
	}
	return &spec, nil
}

func handshake(ctx context.Context, conn net.Conn, cfg *utls.Config) (net.Conn, error) {
	spec, err := chrome()
	if err != nil {
		return nil, err
	}
	c := utls.UClient(conn, cfg, utls.HelloCustom)
	if err := c.ApplyPreset(spec); err != nil {
		return nil, err
	}
	return c, c.HandshakeContext(ctx)
}
