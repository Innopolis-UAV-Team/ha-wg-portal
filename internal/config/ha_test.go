package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The orchestrator reads the statistics the active node replicates, so they must stay enabled for the API.
func TestApplyHaRoleOverrides_OrchestratorKeepsStatistics(t *testing.T) {
	cfg := &Config{Ha: HaConfig{Role: HaRoleOrchestrator}}
	cfg.Statistics.CollectPeerData = true
	cfg.Statistics.CollectInterfaceData = true

	applyHaRoleOverrides(cfg)

	require.True(t, cfg.Statistics.CollectPeerData)
	require.True(t, cfg.Statistics.CollectInterfaceData)
	require.False(t, cfg.Core.ImportExisting)
}

// coordinator_ips are pinned in managed clients' configs, so a hostname or typo must fail the start.
func TestHaValidate_CoordinatorIps(t *testing.T) {
	require.NoError(t, HaConfig{CoordinatorIps: []string{"192.0.2.1", "2001:db8::1"}}.Validate())
	require.ErrorContains(t, HaConfig{CoordinatorIps: []string{"coord.example.com"}}.Validate(), "coordinator_ips")
	require.Error(t, HaConfig{Role: HaRoleNode, NodeId: "a", CoordinatorIps: []string{"192.0.2.300"}}.Validate())
}
