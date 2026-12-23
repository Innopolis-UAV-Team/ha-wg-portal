// Package awg translates between WireGuard and AmneziaWG v3 messages, see "Strategy 1" in docs/design/transports.md.
// It supports header protection with the standard message types only: unmasked and stripped of its padding, a message
// is byte-for-byte WireGuard, so no WireGuard key is involved.
package awg

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	mrand "math/rand/v2"
	"strconv"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20"
)

// WireGuard message types; Decode and Encode return them.
const (
	TypeInitiation = 1
	TypeResponse   = 2
	TypeCookie     = 3
	TypeData       = 4

	// MaxMtu is the largest tunnel MTU plus S4: room for the IPv6, UDP and WireGuard headers on a 1500 path.
	MaxMtu = 1420

	dataHeader  = 16
	dataMin     = 32
	maxDatagram = 1280 // junk and handshakes stay below every path MTU: a fragmented one looks suspicious
)

// sizes of the handshake messages by type; a data message has at least dataMin bytes.
var sizes = [...]int{TypeInitiation: 148, TypeResponse: 92, TypeCookie: 64}

// Profile is a checked AmneziaWG profile, shared by both ends.
type Profile struct {
	jc, jmin, jmax int
	s              [5]int // padding by message type
	key            [chacha20.KeySize]byte
}

// Parse checks the profile lines of an AmneziaWG config (name -> value). Every option outside the supported profile
// is an error: the other end would use it and the two would not understand each other.
func Parse(opts map[string]string) (*Profile, error) {
	p := &Profile{}
	ints := map[string]*int{"Jc": &p.jc, "Jmin": &p.jmin, "Jmax": &p.jmax,
		"S1": &p.s[1], "S2": &p.s[2], "S3": &p.s[3], "S4": &p.s[4]}
	for name, value := range opts {
		switch name {
		case "HeaderProtectionKey":
			key, err := base64.StdEncoding.DecodeString(value)
			// re-encoded, as the decoder skips line breaks and those would break the config line of the client
			if err != nil || len(key) != len(p.key) || base64.StdEncoding.EncodeToString(key) != value {
				return nil, fmt.Errorf("HeaderProtectionKey must be %d bytes in base64", len(p.key))
			}
			copy(p.key[:], key)
		case "H1", "H2", "H3", "H4":
			if value != name[1:] {
				return nil, fmt.Errorf("%s must be %s (or left out): only the standard message types are supported",
					name, name[1:])
			}
		default:
			dst, ok := ints[name]
			if !ok {
				return nil, fmt.Errorf("option %q is not supported", name)
			}
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("%s must be a number, got %q", name, value)
			}
			*dst = n
		}
	}
	if p.key == [chacha20.KeySize]byte{} {
		return nil, fmt.Errorf("HeaderProtectionKey is missing")
	}
	for t := TypeInitiation; t <= TypeData; t++ {
		if p.s[t] < chacha20.NonceSize {
			return nil, fmt.Errorf("S%d must be at least %d, header protection needs it", t, chacha20.NonceSize)
		}
		if t != TypeData && p.s[t]+sizes[t] > maxDatagram {
			return nil, fmt.Errorf("S%d must be at most %d", t, maxDatagram-sizes[t])
		}
	}
	if p.jc > 128 || p.jmin > p.jmax || p.jmax > maxDatagram {
		return nil, fmt.Errorf("junk: Jc must be at most 128 and Jmin <= Jmax <= %d", maxDatagram)
	}
	// the cookie reply is the one answer to an unauthenticated initiation: it must not be larger
	if sizes[TypeCookie]+p.s[TypeCookie] > sizes[TypeInitiation]+p.s[TypeInitiation] {
		return nil, fmt.Errorf("S3 must be at most S1 + %d, or the server could amplify an attack",
			sizes[TypeInitiation]-sizes[TypeCookie])
	}
	return p, nil
}

// MeshProfile returns the profile of the link between two jumpers. Both derive the same one from their own private and
// the other's public WireGuard key, so there is nothing to configure, and each link looks different.
func MeshProfile(private, public []byte) (*Profile, error) {
	priv, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	r := blake2s.Sum256(append([]byte("wg-portal mesh sizes"), shared...))
	n := func(i, from, count int) int { return from + int(r[i])%count }
	return &Profile{
		key: blake2s.Sum256(append([]byte("wg-portal mesh key"), shared...)),
		jc:  n(0, 3, 5), jmin: n(1, 40, 40), jmax: n(2, 200, 256),
		// S4 is at most 20: MTU 1420 still fits a 1500 path over IPv4
		s: [5]int{TypeInitiation: n(3, 16, 64), TypeResponse: n(4, 16, 64), TypeCookie: n(5, 16, 64), TypeData: n(6, 12, 9)},
	}, nil
}

// CheckMtu reports whether data messages of a tunnel with this MTU still fit the path with their padding.
func (p *Profile) CheckMtu(mtu int) error {
	if mtu+p.s[TypeData] > MaxMtu {
		return fmt.Errorf("MTU %d + S4 %d is more than %d: AmneziaWG needs an MTU of at most %d here", mtu,
			p.s[TypeData], MaxMtu, MaxMtu-p.s[TypeData])
	}
	return nil
}

// messageType returns the type of a WireGuard message, 0 if msg is none.
func messageType(msg []byte) int {
	if len(msg) < dataMin {
		return 0
	}
	t := binary.LittleEndian.Uint32(msg)
	if t == TypeData || (t >= TypeInitiation && t <= TypeCookie && len(msg) == sizes[t]) {
		return int(t)
	}
	return 0
}

// mask is how much of a message header protection covers: all of a handshake message, the header of a data message.
func mask(msg []byte, t int) []byte {
	if t == TypeData {
		return msg[:dataHeader]
	}
	return msg
}

// Encode appends the AmneziaWG form of the WireGuard message msg to dst and returns it with the message's type; 0
// if msg is no WireGuard message.
func (p *Profile) Encode(dst, msg []byte) ([]byte, int) {
	t := messageType(msg)
	if t == 0 {
		return dst, 0
	}
	start := len(dst)
	dst = append(dst, make([]byte, p.s[t])...)
	padding := dst[start:]
	_, _ = rand.Read(padding) // never fails
	dst = append(dst, msg...)
	out := mask(dst[start+p.s[t]:], t)
	p.cipher(padding).XORKeyStream(out, out)
	return dst, t
}

// Decode returns the WireGuard message inside the AmneziaWG datagram pkt (unmasked in place) and its type; 0 for
// anything else: junk, signature packets, garbage.
func (p *Profile) Decode(pkt []byte) ([]byte, int) {
	if len(pkt) < chacha20.NonceSize+dataMin {
		return nil, 0
	}
	c := p.cipher(pkt)
	var key [4]byte // keystream bytes 0-3, over the type field
	c.XORKeyStream(key[:], key[:])
	for t := TypeInitiation; t <= TypeData; t++ {
		n := len(pkt) - p.s[t]
		if t == TypeData && n < dataMin || t != TypeData && n != sizes[t] {
			continue
		}
		msg := pkt[p.s[t]:]
		if binary.LittleEndian.Uint32(msg)^binary.LittleEndian.Uint32(key[:]) != uint32(t) {
			continue
		}
		subtle.XORBytes(msg, msg[:4], key[:])
		rest := mask(msg, t)[4:]
		c.XORKeyStream(rest, rest)
		return msg, t
	}
	return nil, 0
}

func (p *Profile) cipher(pkt []byte) *chacha20.Cipher {
	c, err := chacha20.NewUnauthenticatedCipher(p.key[:], pkt[:chacha20.NonceSize])
	if err != nil {
		panic(err) // only for a wrong key or nonce size
	}
	return c
}

// Junk returns the datagrams of random bytes the client sends before an initiation.
func (p *Profile) Junk() [][]byte {
	out := make([][]byte, p.jc)
	for i := range out {
		out[i] = make([]byte, p.jmin+mrand.IntN(p.jmax-p.jmin+1))
		_, _ = rand.Read(out[i])
	}
	return out
}

// Mac1 checks the mac1 of handshake initiations to one WireGuard public key.
type Mac1 [blake2s.Size]byte

func NewMac1(publicKey []byte) Mac1 {
	return blake2s.Sum256(append([]byte("mac1----"), publicKey...))
}

// Verify reports whether the initiation msg (as returned by Decode) was made for the public key.
func (m Mac1) Verify(msg []byte) bool {
	const offset = 116
	h, err := blake2s.New128(m[:])
	if err != nil {
		panic(err) // only for a wrong key size
	}
	h.Write(msg[:offset])
	return subtle.ConstantTimeCompare(h.Sum(nil), msg[offset:offset+blake2s.Size128]) == 1
}
