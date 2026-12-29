package apple

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const pingTimeout = 2 * time.Second // as the core's own ping

// pinger is the VPN interface with pings of our own in it: they enter the tunnel as if the system had sent them, and
// their answers do not reach the system.
type pinger struct {
	tun.Device
	src netip.Addr
	id  uint16 // tells our answers from those to a ping app

	mu      sync.Mutex
	seq     uint16
	queue   [][]byte
	waiting map[uint16]wait
}

type wait struct {
	ip   netip.Addr
	done chan struct{}
}

func newPinger(dev tun.Device, src netip.Addr) *pinger {
	return &pinger{Device: dev, src: src, id: uint16(rand.Uint32()), waiting: map[uint16]wait{}}
}

// ping: shortcut: IPv4 only, the nodes and exits have IPv4 tunnel addresses; add ICMPv6 when that changes.
func (p *pinger) ping(ctx context.Context, ip netip.Addr) (time.Duration, bool) {
	if !p.src.Is4() || !ip.Is4() {
		return 0, false
	}
	w := wait{ip: ip, done: make(chan struct{})}
	p.mu.Lock()
	p.seq++
	seq := p.seq
	p.waiting[seq] = w
	p.queue = append(p.queue, echoRequest(p.src, ip, p.id, seq))
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiting, seq)
		p.mu.Unlock()
	}()
	start := time.Now()
	if err := p.File().SetReadDeadline(time.Unix(1, 0)); err != nil { // wakes Read
		return 0, false
	}
	timeout := time.NewTimer(pingTimeout)
	defer timeout.Stop()
	select {
	case <-w.done:
		return time.Since(start), true
	case <-timeout.C:
	case <-ctx.Done():
	}
	return 0, false
}

func (p *pinger) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		if n := p.queued(bufs, sizes, offset); n > 0 {
			return n, nil
		}
		n, err := p.Device.Read(bufs, sizes, offset)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return n, err
		}
		if err := p.File().SetReadDeadline(time.Time{}); err != nil { // before looking at the queue: no wake is lost
			return 0, err
		}
	}
}

func (p *pinger) queued(bufs [][]byte, sizes []int, offset int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := min(len(p.queue), len(bufs))
	for i, pkt := range p.queue[:n] {
		sizes[i] = copy(bufs[i][offset:], pkt)
	}
	p.queue = p.queue[n:]
	return n
}

func (p *pinger) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		if !p.answered(b[offset:]) {
			continue
		}
		rest := slices.Clone(bufs[:i])
		for _, b := range bufs[i+1:] {
			if !p.answered(b[offset:]) {
				rest = append(rest, b)
			}
		}
		if len(rest) > 0 {
			if _, err := p.Device.Write(rest, offset); err != nil {
				return 0, err
			}
		}
		return len(bufs), nil
	}
	return p.Device.Write(bufs, offset)
}

// answered takes the packet if it answers one of our pings. WireGuard has checked that its source is the peer's.
func (p *pinger) answered(pkt []byte) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 1 {
		return false
	}
	h := int(pkt[0]&15) * 4
	if len(pkt) < h+8 || pkt[h] != 0 || binary.BigEndian.Uint16(pkt[h+4:]) != p.id {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	seq := binary.BigEndian.Uint16(pkt[h+6:])
	w, ok := p.waiting[seq]
	if !ok || !bytes.Equal(w.ip.AsSlice(), pkt[12:16]) {
		return false
	}
	delete(p.waiting, seq)
	close(w.done)
	return true
}

func echoRequest(src, dst netip.Addr, id, seq uint16) []byte {
	b := make([]byte, 28)
	b[0], b[8], b[9] = 0x45, 64, 1 // IPv4 without options, TTL, ICMP
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:], src.AsSlice())
	copy(b[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(b[10:], checksum(b[:20]))
	b[20] = 8
	binary.BigEndian.PutUint16(b[24:], id)
	binary.BigEndian.PutUint16(b[26:], seq)
	binary.BigEndian.PutUint16(b[22:], checksum(b[20:]))
	return b
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
