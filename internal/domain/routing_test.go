package domain

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultRouteHelpers(t *testing.T) {
	assert.True(t, HasDefaultRoute("10.0.0.0/24, 0.0.0.0/0"))
	assert.True(t, HasDefaultRoute("::/0"))
	assert.False(t, HasDefaultRoute("10.0.0.0/24"))
	assert.False(t, HasDefaultRoute(""))

	cidrs, _ := CidrsFromString("10.0.0.1/32,0.0.0.0/0,::/0,fd00::/64")
	assert.Equal(t, "10.0.0.1/32,fd00::/64", CidrsToString(StripDefaultRoutes(cidrs)))

	assert.True(t, IsExitRoutingTable(ExitRoutingTable(3)))
	assert.False(t, IsExitRoutingTable(20003))
}
