package wireguard

import (
	"context"
	"encoding/base64"
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/config"
	"github.com/h44z/wg-portal/internal/domain"
	"github.com/h44z/wg-portal/pkg/clientapi"
)

func TestValidateTransports(t *testing.T) {
	profile := map[string]string{"S1": "20", "S2": "20", "S3": "20", "S4": "20",
		"HeaderProtectionKey": base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))}
	other := domain.Interface{Identifier: "wg1", ListenPort: 51802,
		Transports: []clientapi.Transport{{Kind: "awg", Port: 51801}}}
	cfg := &config.Config{}
	cfg.Ha.Role = config.HaRoleOrchestrator
	db := &mockDB{interfaces: []domain.Interface{other}}
	m := Manager{cfg: cfg, db: db}
	ctx := context.Background()
	iface := func(mod func(*domain.Interface)) *domain.Interface {
		i := &domain.Interface{Identifier: "wg0", Type: domain.InterfaceTypeServer, ListenPort: 51820, Mtu: 1400,
			PeerDefMtu: 1400, Transports: []clientapi.Transport{{Kind: "awg", Awg: profile}}}
		if mod != nil {
			mod(i)
		}
		return i
	}
	peer := func(mtu int) domain.Peer {
		p := domain.Peer{DisplayName: "phone", InterfaceIdentifier: "wg0"}
		p.Interface.Mtu.SetValue(mtu)
		return p
	}

	ok := iface(nil)
	require.NoError(t, m.validateTransports(ctx, ok, []domain.Peer{peer(0), peer(1280)}))
	assert.Equal(t, 51803, ok.Transports[0].Port, "the lowest port no interface uses")
	require.NoError(t, m.validateTransports(ctx, ok, nil), "saving again keeps the port")
	assert.Equal(t, 51803, ok.Transports[0].Port)

	for want, bad := range map[string]*domain.Interface{
		"interface: MTU 1420":   iface(func(i *domain.Interface) { i.Mtu = 0 }),
		"peer defaults: MTU":    iface(func(i *domain.Interface) { i.PeerDefMtu = 1401 }),
		"only server":           iface(func(i *domain.Interface) { i.Type = domain.InterfaceTypeClient }),
		"a free port":           iface(func(i *domain.Interface) { i.Transports[0].Port = 51801 }),
		"in 51801-51809":        iface(func(i *domain.Interface) { i.Transports[0].Port = 443 }),
		"the only transport is": iface(func(i *domain.Interface) { i.Transports[0].Kind = "tls" }),
		"AmneziaWG profile": iface(func(i *domain.Interface) {
			i.Transports[0].Awg = maps.Clone(profile)
			i.Transports[0].Awg["S4"] = "4"
		}),
	} {
		err := m.validateTransports(ctx, bad, nil)
		assert.ErrorContains(t, err, want)
		assert.ErrorIs(t, err, domain.ErrInvalidData)
	}
	assert.ErrorContains(t, m.validateTransports(ctx, iface(nil), []domain.Peer{peer(1420)}), "peer phone: MTU 1420")

	// a peer saved later must fit too
	db.iface = ok
	small, large := peer(1400), peer(1420)
	assert.NoError(t, m.validatePeer(ctx, &small))
	assert.ErrorIs(t, m.validatePeer(ctx, &large), domain.ErrInvalidData)

	cfg.Ha.Role = config.HaRoleNode
	assert.ErrorContains(t, m.validateTransports(ctx, iface(nil), nil), "HA cluster", "never dropped from the shared database")
	cfg.Ha.Role = ""
	left := iface(nil)
	assert.NoError(t, m.validateTransports(ctx, left, nil))
	assert.Empty(t, left.Transports, "no HA any more")
}
