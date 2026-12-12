package clientapi

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func newKeys(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// sharedKey returns the key both sides derive, and checks they agree.
func sharedKey(t *testing.T) (k []byte, clientPub string) {
	t.Helper()
	clientPriv, clientPub := newKeys(t)
	coordPriv, coordPub := newKeys(t)
	kc, err := DeriveKey(clientPriv, coordPub)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := DeriveKey(coordPriv, clientPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kc, ks) || len(kc) != 32 {
		t.Fatalf("client and coordinator keys differ")
	}
	return kc, clientPub
}

func TestRequestRoundTripAndTampering(t *testing.T) {
	k, peer := sharedKey(t)
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"Version":"1"}`)
	header, reqSig := SignRequest(k, peer, "POST", "/api/v1/client/poll", now.Unix(), body)

	a, err := ParseAuthorization(header)
	if err != nil || a.Peer != peer || a.Ts != now.Unix() || a.Sig != reqSig {
		t.Fatalf("parse: %+v, %v", a, err)
	}
	if err := VerifyRequest(k, a, "POST", "/api/v1/client/poll", body, now.Add(30*time.Second)); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}

	otherK, _ := sharedKey(t)
	for name, verify := range map[string]func() error{
		"method": func() error { return VerifyRequest(k, a, "PUT", "/api/v1/client/poll", body, now) },
		"path":   func() error { return VerifyRequest(k, a, "POST", "/api/v1/client/exit", body, now) },
		"body":   func() error { return VerifyRequest(k, a, "POST", "/api/v1/client/poll", []byte(`{}`), now) },
		"key":    func() error { return VerifyRequest(otherK, a, "POST", "/api/v1/client/poll", body, now) },
		"ts": func() error {
			b := a
			b.Ts++
			return VerifyRequest(k, b, "POST", "/api/v1/client/poll", body, now)
		},
	} {
		if err := verify(); !errors.Is(err, ErrBadSignature) {
			t.Errorf("tampered %s: got %v", name, err)
		}
	}

	for _, skew := range []time.Duration{61 * time.Second, -61 * time.Second} {
		if err := VerifyRequest(k, a, "POST", "/api/v1/client/poll", body, now.Add(skew)); !errors.Is(err, ErrStale) {
			t.Errorf("skew %v: got %v", skew, err)
		}
	}
}

func TestResponseBoundToRequest(t *testing.T) {
	k, peer := sharedKey(t)
	_, sig1 := SignRequest(k, peer, "POST", "/api/v1/client/poll", 100, nil)
	_, sig2 := SignRequest(k, peer, "POST", "/api/v1/client/poll", 101, nil)
	body := []byte(`{"Mode":"client"}`)
	header := SignResponse(k, sig1, 200, body)

	if ts, err := VerifyResponse(k, sig1, header, body); err != nil || ts != 200 {
		t.Fatalf("valid response rejected: %d, %v", ts, err)
	}
	if _, err := VerifyResponse(k, sig2, header, body); !errors.Is(err, ErrBadSignature) {
		t.Errorf("response to another request: got %v", err)
	}
	if _, err := VerifyResponse(k, sig1, header, []byte(`{"Mode":"exit"}`)); !errors.Is(err, ErrBadSignature) {
		t.Errorf("tampered body: got %v", err)
	}
	if _, err := VerifyResponse(k, sig1, "", body); !errors.Is(err, ErrMalformed) {
		t.Errorf("unsigned response: got %v", err)
	}
}

func TestDeriveKeyRejectsLowOrderPoint(t *testing.T) {
	priv, _ := newKeys(t)
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := DeriveKey(priv, zero); err == nil {
		t.Fatal("all-zero shared secret accepted")
	}
}

func TestParseAuthorizationMalformed(t *testing.T) {
	for _, h := range []string{"", "Bearer x", "WGP-HMAC peer=a, ts=x, sig=b", "WGP-HMAC peer=a, ts=1"} {
		if _, err := ParseAuthorization(h); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: got %v", h, err)
		}
	}
}
