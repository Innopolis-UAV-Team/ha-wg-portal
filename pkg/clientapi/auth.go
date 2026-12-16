// Package clientapi is the contract of the coordinator client API (docs/design/jumpers.md): the message types and
// the signing of requests and responses. It is shared by the coordinator and wgp-client, so it stays dependency-free.
package clientapi

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// HeaderResponseSig carries the response signature, bound to the request signature.
	HeaderResponseSig = "X-WGP-Sig"
	// MaxSkew is the accepted difference between the request timestamp and the receiver's clock.
	MaxSkew = 60 * time.Second

	scheme = "WGP-HMAC "
	info   = "wgp-client-auth v1"
)

var (
	ErrMalformed    = errors.New("malformed client auth")
	ErrBadSignature = errors.New("bad signature")
	// ErrStale means the signature is valid, but the timestamp is more than MaxSkew off.
	ErrStale = errors.New("stale timestamp")
)

// DeriveKey returns K = HKDF-SHA256(X25519(private, public), info "wgp-client-auth v1"). Keys are base64 as in
// WireGuard configs. Low-order public keys (an all-zero shared secret) are rejected by crypto/ecdh.
func DeriveKey(privateKey, publicKey string) ([]byte, error) {
	rawPriv, err := base64.StdEncoding.DecodeString(privateKey)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	rawPub, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(rawPriv)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(rawPub)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, secret, nil, info, sha256.Size)
}

func mac(k []byte, parts ...string) string {
	h := hmac.New(sha256.New, k)
	h.Write([]byte(strings.Join(parts, "\n")))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func bodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func requestSig(k []byte, method, path string, ts int64, body []byte) string {
	return mac(k, method, path, strconv.FormatInt(ts, 10), bodyHash(body))
}

func responseSig(k []byte, reqSig string, ts int64, body []byte) string {
	return mac(k, "resp", reqSig, strconv.FormatInt(ts, 10), bodyHash(body))
}

// Auth is a parsed Authorization header.
type Auth struct {
	Peer string // the client's public key
	Ts   int64
	Sig  string
}

// SignRequest returns the Authorization header value and the request signature (to verify the response).
func SignRequest(k []byte, peer, method, path string, ts int64, body []byte) (header, sig string) {
	sig = requestSig(k, method, path, ts, body)
	return fmt.Sprintf("%speer=%s, ts=%d, sig=%s", scheme, peer, ts, sig), sig
}

// ParseAuthorization parses "WGP-HMAC peer=<key>, ts=<unix>, sig=<base64>".
func ParseAuthorization(header string) (Auth, error) {
	rest, ok := strings.CutPrefix(header, scheme)
	if !ok {
		return Auth{}, ErrMalformed
	}
	var a Auth
	for _, kv := range strings.Split(rest, ",") {
		name, v, _ := strings.Cut(strings.TrimSpace(kv), "=") // values are base64 and may end with '='
		switch name {
		case "peer":
			a.Peer = v
		case "ts":
			ts, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return Auth{}, ErrMalformed
			}
			a.Ts = ts
		case "sig":
			a.Sig = v
		}
	}
	if a.Peer == "" || a.Ts == 0 || a.Sig == "" {
		return Auth{}, ErrMalformed
	}
	return a, nil
}

// VerifyRequest checks the signature in constant time, then the timestamp. ErrStale is only returned for a
// correctly signed request, so the caller may answer it with a signed timestamp.
func VerifyRequest(k []byte, a Auth, method, path string, body []byte, now time.Time) error {
	if !hmac.Equal([]byte(requestSig(k, method, path, a.Ts, body)), []byte(a.Sig)) {
		return ErrBadSignature
	}
	if d := now.Sub(time.Unix(a.Ts, 0)); d > MaxSkew || d < -MaxSkew {
		return ErrStale
	}
	return nil
}

// SignResponse returns the X-WGP-Sig header value for a response to the request with signature reqSig.
func SignResponse(k []byte, reqSig string, ts int64, body []byte) string {
	return fmt.Sprintf("ts=%d, sig=%s", ts, responseSig(k, reqSig, ts, body))
}

// VerifyResponse checks the X-WGP-Sig header of a response to the request with signature reqSig and returns
// the signed server time (the only trustworthy source for a clock offset).
func VerifyResponse(k []byte, reqSig, header string, body []byte) (int64, error) {
	var ts int64
	var sig string
	for _, kv := range strings.Split(header, ",") {
		name, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		switch name {
		case "ts":
			ts, _ = strconv.ParseInt(v, 10, 64)
		case "sig":
			sig = v
		}
	}
	if ts == 0 || sig == "" {
		return 0, ErrMalformed
	}
	if !hmac.Equal([]byte(responseSig(k, reqSig, ts, body)), []byte(sig)) {
		return 0, ErrBadSignature
	}
	return ts, nil
}
