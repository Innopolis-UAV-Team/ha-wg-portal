<script setup>
import {computed, onMounted, onUnmounted, ref} from "vue";
import {notify} from "@kyvg/vue3-notification";
import {apiWrapper} from "@/helpers/fetch-wrapper";

const status = ref({Role: '', Nodes: [], MeshLinks: [], JoinTokens: []})
const loaded = ref(false) // a failed load must not read as "not an orchestrator"
const newToken = ref('')
const tokenForm = ref({ValidHours: 24, Uses: 1})
const busy = ref(false)
let timer = null

const isOrchestrator = computed(() => status.value.Role === 'orchestrator')
const meshBadge = {up: 'bg-success', down: 'bg-danger', unknown: 'bg-secondary'}
const orchestratorUrl = computed(() => window.location.origin + window.location.pathname.replace(/\/app\/?$/, ''))

async function load() {
  try {
    status.value = await apiWrapper.get('/ha/status')
    loaded.value = true
  } catch (e) {
    notify({title: "Failed to load HA status", text: e.toString(), type: 'error'})
  }
}

async function run(title, fn) {
  busy.value = true
  try {
    await fn()
    notify({title, type: 'success'})
  } catch (e) {
    notify({title: title + " failed", text: e.toString(), type: 'error'})
  } finally {
    busy.value = false
    await load()
  }
}

const setNode = (node, title, change) => run(title, () => apiWrapper.put(`/ha/nodes/${encodeURIComponent(node.NodeId)}`,
    {Endpoint: node.Endpoint, Draining: node.Draining, ...change}))
const editEndpoint = (node) => {
  const endpoint = window.prompt(`Endpoint (host:port) of ${node.NodeId} for plain clients' configs, empty for the public IP:`,
      node.Endpoint)
  if (endpoint !== null) setNode(node, `Endpoint of ${node.NodeId} saved`, {Endpoint: endpoint.trim()})
}
const editTlsHost = (node) => {
  const host = window.prompt(`DNS name of ${node.NodeId} for WebSocket over TLS, empty for the one in its endpoint. ` +
      `It must point to ${node.PublicIp}, and is visible to the network: no "vpn" in it.`, node.TlsHost)
  if (host !== null) setNode(node, `TLS host of ${node.NodeId} saved`, {TlsHost: host.trim()})
}
const editExtraIps = (node) => {
  const ips = window.prompt(`Other public IPs of ${node.NodeId} (a second interface), comma-separated, empty for none. ` +
      `Managed clients try them, in this order, before they leave the node.`, (node.ExtraIps || []).join(', '))
  if (ips !== null) setNode(node, `Extra IPs of ${node.NodeId} saved`, {ExtraIps: ips.split(/[\s,]+/).filter(Boolean)})
}
const toggleDrain = (node) => setNode(node, node.Draining ? `${node.NodeId} serves again` : `${node.NodeId} is draining`,
    {Draining: !node.Draining})
const removeNode = (node) => run(`Removed ${node.NodeId}`,
    () => apiWrapper.delete(`/ha/nodes/${encodeURIComponent(node.NodeId)}`))
const revokeToken = (t) => run("Join token revoked", () => apiWrapper.delete(`/ha/join-tokens/${t.Id}`))
const createToken = () => run("Join token created", async () => {
  const resp = await apiWrapper.post('/ha/join-tokens', {
    ValidHours: Number(tokenForm.value.ValidHours), Uses: Number(tokenForm.value.Uses),
  })
  newToken.value = resp.Token
})

const joinCommand = computed(() =>
    `WG_PORTAL_HA_ORCHESTRATOR_URL=${orchestratorUrl.value} WG_PORTAL_HA_JOIN_TOKEN=${newToken.value} docker compose -f docker-compose.ha-node.yml up -d`)

function age(ts) {
  if (!ts) return 'never'
  const s = Math.round((Date.now() - new Date(ts).getTime()) / 1000)
  if (s < 120) return `${s}s ago`
  return s < 7200 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`
}

onMounted(async () => {
  await load()
  timer = setInterval(load, 10000)
})
onUnmounted(() => clearInterval(timer))
</script>

<template>
  <div class="page-header">
    <h1>High Availability</h1>
  </div>

  <p class="lead" v-if="loaded && !isOrchestrator">
    This instance is not an HA orchestrator (role: {{ status.Role || 'unknown' }}). Set <code>ha.role: orchestrator</code> to manage a cluster.
  </p>

  <template v-if="isOrchestrator">
    <p class="lead">
      WireGuard nodes (jumpers). All of them serve clients at the same time; each has its own static DNS record. The
      coordinator probes every node through the tunnel; the result is shown here and sent to managed clients.
    </p>

    <h3 class="mt-4">Nodes</h3>
    <div class="table-responsive">
      <p v-if="status.Nodes.length === 0">No nodes registered yet. Create a join token below and start a node with it.</p>
      <table v-else class="table table-sm align-middle">
        <thead>
        <tr>
          <th scope="col">Node</th>
          <th scope="col" title="Managed clients try the extra IPs below it before they leave the node">Public IP</th>
          <th scope="col" title="What plain clients' configs can use; the public IP and client port unless set">Endpoint</th>
          <th scope="col" title="DNS name for the WebSocket over TLS transport; the one in the endpoint unless set">TLS host</th>
          <th scope="col">Probe</th>
          <th scope="col">Heartbeat</th>
          <th scope="col" class="text-center" title="Clients with a recent handshake on this node's kernel">Connected</th>
          <th scope="col" class="text-end">Actions</th>
        </tr>
        </thead>
        <tbody>
        <tr v-for="node in status.Nodes" :key="node.NodeId">
          <td>
            {{ node.NodeId }}
            <span v-if="node.Draining" class="badge bg-warning text-dark ms-1"
                  title="Still serves, but managed clients move away and pick it last">draining</span>
          </td>
          <td>
            <code>{{ node.PublicIp }}</code>
            <span v-for="ip in node.ExtraIps || []" :key="ip"><br><code>{{ ip }}</code></span>
            <button class="btn btn-sm btn-link" :disabled="busy" @click="editExtraIps(node)"
                    :aria-label="`Edit the extra IPs of ${node.NodeId}`"
                    title="Other public IPs, which managed clients try before leaving the node">
              <i class="fa-solid fa-pen"></i>
            </button>
          </td>
          <td>
            <code>{{ node.EffectiveEndpoint }}</code>
            <span v-if="!node.Endpoint" class="text-muted small ms-1" title="Not set: the public IP and client port">auto</span>
            <button class="btn btn-sm btn-link" :disabled="busy" @click="editEndpoint(node)"
                    :aria-label="`Edit the endpoint of ${node.NodeId}`" title="Edit endpoint">
              <i class="fa-solid fa-pen"></i>
            </button>
          </td>
          <td>
            <code v-if="node.EffectiveTlsHost">{{ node.EffectiveTlsHost }}</code>
            <span v-else class="text-muted small">none</span>
            <span v-if="node.EffectiveTlsHost && !node.TlsHost" class="text-muted small ms-1" title="Not set: the name in the endpoint">auto</span>
            <button class="btn btn-sm btn-link" :disabled="busy" @click="editTlsHost(node)"
                    :aria-label="`Edit the TLS host of ${node.NodeId}`" title="Edit TLS host">
              <i class="fa-solid fa-pen"></i>
            </button>
          </td>
          <td>
            <span class="badge" :class="node.LastProbeOk ? 'bg-success' : 'bg-danger'">
              {{ node.LastProbeOk ? 'ok' : (node.LastProbeAt ? `failing (${node.ConsecutiveFails})` : 'pending') }}
            </span>
            <small class="text-muted ms-1">{{ node.LastProbeResult }} · {{ age(node.LastProbeAt) }}</small>
          </td>
          <td>{{ age(node.LastHeartbeat) }}</td>
          <td class="text-center">{{ node.ConnectedPeers }}</td>
          <td class="text-end text-nowrap">
            <button class="btn btn-sm btn-outline-secondary me-1" :disabled="busy" @click="toggleDrain(node)"
                    :title="node.Draining ? 'Let managed clients pick this node again' : 'Move managed clients away (decommission)'">
              {{ node.Draining ? 'Undrain' : 'Drain' }}
            </button>
            <button class="btn btn-sm btn-outline-danger" :disabled="busy || !node.Draining" @click="removeNode(node)"
                    :aria-label="`Remove ${node.NodeId}`" title="Remove this node from the cluster (drain it first)">
              <i class="fa-solid fa-trash"></i>
            </button>
          </td>
        </tr>
        </tbody>
      </table>
    </div>
    <p class="text-muted small">
      Exit health per node is shown under <RouterLink :to="{ name: 'routing' }">Routing</RouterLink>.
    </p>

    <template v-if="status.MeshLinks.length > 0">
      <h3 class="mt-4">Mesh links</h3>
      <p class="text-muted small">
        They carry the traffic between clients on different nodes. A link is down after 3 minutes without a handshake.
      </p>
      <div class="table-responsive">
        <table class="table table-sm align-middle">
          <thead>
          <tr>
            <th scope="col">Nodes</th>
            <th scope="col">State</th>
            <th scope="col">Last handshake</th>
          </tr>
          </thead>
          <tbody>
          <tr v-for="l in status.MeshLinks" :key="`${l.NodeA}/${l.NodeB}`">
            <td>{{ l.NodeA }} ↔ {{ l.NodeB }}</td>
            <td>
              <span class="badge" :class="meshBadge[l.State]">{{ l.State }}</span>
              <small v-if="l.State === 'down'" class="ms-1">
                Clients on {{ l.NodeA }} and clients on {{ l.NodeB }} cannot reach each other.
              </small>
              <small v-if="l.State === 'unknown'" class="text-muted ms-1">
                Neither node reports it: they are offline or run an older version.
              </small>
            </td>
            <td>{{ l.State === 'unknown' ? '' : age(l.LastHandshake) }}</td>
          </tr>
          </tbody>
        </table>
      </div>
    </template>

    <h3 class="mt-4">Join tokens</h3>
    <form class="row g-2 align-items-end" @submit.prevent="createToken">
      <div class="col-6 col-md-2">
        <label class="form-label" for="haTokenHours">Valid (hours)</label>
        <input id="haTokenHours" v-model="tokenForm.ValidHours" class="form-control" min="1" type="number">
      </div>
      <div class="col-6 col-md-2">
        <label class="form-label" for="haTokenUses">Uses</label>
        <input id="haTokenUses" v-model="tokenForm.Uses" class="form-control" min="1" type="number">
      </div>
      <div class="col-auto">
        <button class="btn btn-primary" :disabled="busy" type="submit"><i class="fa-solid fa-plus"></i> Create join token</button>
      </div>
    </form>

    <div v-if="newToken" class="alert alert-info mt-3" role="status">
      <p class="mb-1"><strong>Copy this token now, it is shown only once:</strong></p>
      <code class="user-select-all">{{ newToken }}</code>
      <p class="mt-2 mb-1">Start a node with:</p>
      <code class="user-select-all">{{ joinCommand }}</code>
    </div>

    <div class="table-responsive mt-3" v-if="status.JoinTokens.length > 0">
      <table class="table table-sm align-middle">
        <thead>
        <tr>
          <th scope="col">Id</th>
          <th scope="col">Created</th>
          <th scope="col">Expires</th>
          <th scope="col" class="text-center">Uses left</th>
          <th scope="col" class="text-end">Actions</th>
        </tr>
        </thead>
        <tbody>
        <tr v-for="t in status.JoinTokens" :key="t.Id">
          <td><code>{{ t.Id }}</code></td>
          <td>{{ new Date(t.CreatedAt).toLocaleString() }} ({{ t.CreatedBy }})</td>
          <td>{{ new Date(t.ExpiresAt).toLocaleString() }}</td>
          <td class="text-center">{{ t.UsesLeft }}</td>
          <td class="text-end">
            <button class="btn btn-sm btn-outline-danger" :disabled="busy" @click="revokeToken(t)" title="Revoke token">
              <i class="fa-solid fa-trash"></i>
            </button>
          </td>
        </tr>
        </tbody>
      </table>
    </div>
  </template>
</template>
