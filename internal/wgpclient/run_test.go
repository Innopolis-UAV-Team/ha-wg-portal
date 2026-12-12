package wgpclient

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/h44z/wg-portal/internal/clientapi"
)

func TestStateCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	_, err := loadState(path)
	require.Error(t, err)
	want := &clientapi.PollResponse{Mode: clientapi.ModeExit, ExitPort: 51901,
		Jumpers: []clientapi.Jumper{{NodeId: "a", MeshIndex: 1, Ip: "203.0.113.10"}}}
	require.NoError(t, saveState(path, want))
	got, err := loadState(path)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
