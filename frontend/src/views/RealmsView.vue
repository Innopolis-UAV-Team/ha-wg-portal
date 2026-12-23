<script setup>
import {computed, onMounted, ref} from "vue";
import {notify} from "@kyvg/vue3-notification";
import {apiWrapper} from "@/helpers/fetch-wrapper";
import Modal from "@/components/Modal.vue";

const realms = ref([])
const users = ref([])
const outdated = ref([]) // HA nodes that do not isolate realms yet
const edited = ref(null) // the realm in the dialog
const pick = ref('')
const busy = ref(false)

const interfaces = computed(() => realms.value.filter(r => !r.Id).map(r => r.InterfaceIdentifier))

async function load() {
  try {
    realms.value = await apiWrapper.get('/realms/all') || []
    users.value = await apiWrapper.get('/user/all') || []
    const status = await apiWrapper.get('/ha/status')
    outdated.value = (status.Nodes || []).filter(n => !n.EnforcesRealms).map(n => n.NodeId)
  } catch (e) {
    notify({title: "Failed to load realms", text: e.toString(), type: 'error'})
  }
}

async function run(title, fn) {
  busy.value = true
  try {
    await fn()
    notify({title: title + " done", type: 'success'})
    edited.value = null
  } catch (e) {
    notify({title: title + " failed", text: e.toString(), type: 'error'})
  } finally {
    busy.value = false
    await load()
  }
}

function edit(realm) {
  pick.value = ''
  edited.value = realm ? {...realm, Users: [...realm.Users]} :
    {Id: '', Name: '', InterfaceIdentifier: interfaces.value[0], Subnet: '', Users: []}
}

function addUser() {
  const id = pick.value.trim()
  if (!id) return true
  if (!users.value.some(u => u.Identifier === id)) {
    notify({title: "No user " + id, type: 'warn'})
    return false
  }
  if (!edited.value.Users.includes(id)) edited.value.Users.push(id)
  pick.value = ''
  return true
}

// a user typed without Add counts too
const save = () => addUser() && run("Save realm:", () => edited.value.Id ?
  apiWrapper.put(`/realms/${edited.value.Id}`, edited.value) : apiWrapper.post('/realms/new', edited.value))

function remove(realm) {
  const peers = realm.Peers ? `Its ${realm.Peers} peers join the main realm: they reach its peers, and the other way round. ` : ''
  if (!confirm(`Delete the realm ${realm.Name}? ${peers}Its users get addresses of the main realm from then on.`)) return
  run("Delete realm:", () => apiWrapper.delete(`/realms/${realm.Id}`))
}

onMounted(load)
</script>

<template>
  <div class="page-header">
    <h1>Realms</h1>
  </div>

  <p class="lead">
    Isolated parts of the VPN. Peers reach the peers of their own realm and the internet, but no other realm. New peers
    of a user get the next free address of the user's realm.
  </p>

  <div v-if="outdated.length && realms.some(r => r.Id)" class="alert alert-danger">
    <strong>Not isolated yet:</strong> all traffic between realms passes through {{ outdated.join(', ') }}, which
    needs an update to a version with realms.
  </div>

  <button class="btn btn-primary mb-3" type="button" :disabled="!interfaces.length" @click="edit(null)">
    <i class="fa-solid fa-plus"></i> New realm
  </button>
  <p v-if="realms.length === 0">No server interfaces found.</p>
  <div v-else class="table-responsive">
    <table class="table align-middle">
      <thead>
      <tr>
        <th scope="col">Realm</th>
        <th scope="col">Interface</th>
        <th scope="col">Subnets</th>
        <th scope="col">Peers</th>
        <th scope="col" title="When none is left, the realm gets another subnet">Free addresses</th>
        <th scope="col">Users</th>
        <th scope="col"></th>
      </tr>
      </thead>
      <tbody>
      <tr v-for="r in realms" :key="r.InterfaceIdentifier + r.Id">
        <td><strong v-if="r.Id">{{ r.Name }}</strong><em v-else title="The default peer networks of the interface">main</em></td>
        <td>{{ r.InterfaceIdentifier }}</td>
        <td><code v-for="s in r.Subnets" :key="s" class="me-2">{{ s }}</code></td>
        <td>{{ r.Peers }}</td>
        <td>{{ r.Free }}</td>
        <td><span v-if="r.Id">{{ r.Users.join(', ') || 'none' }}</span><em v-else>everyone else</em></td>
        <td class="text-end text-nowrap">
          <template v-if="r.Id">
            <button class="btn btn-sm btn-outline-primary me-1" type="button" title="Edit realm" :disabled="busy" @click="edit(r)"><i class="fa-solid fa-pen"></i></button>
            <button class="btn btn-sm btn-outline-danger" type="button" title="Delete realm" :disabled="busy" @click="remove(r)"><i class="fa-solid fa-trash"></i></button>
          </template>
        </td>
      </tr>
      </tbody>
    </table>
  </div>

  <Modal :title="edited?.Id ? 'Edit realm' : 'New realm'" :visible="!!edited" @close="edited = null">
    <template #default>
      <div v-if="edited">
        <label class="form-label" for="realmName">Name</label>
        <input id="realmName" v-model="edited.Name" class="form-control" type="text">
        <template v-if="!edited.Id">
          <label class="form-label mt-3" for="realmInterface">Interface</label>
          <select id="realmInterface" v-model="edited.InterfaceIdentifier" class="form-select">
            <option v-for="i in interfaces" :key="i">{{ i }}</option>
          </select>
          <label class="form-label mt-3" for="realmSubnet">Subnet</label>
          <input id="realmSubnet" v-model="edited.Subnet" class="form-control" type="text" placeholder="the next free one">
          <small class="form-text text-muted">Peers that already have an address in the subnet move into the realm; their
            configs stay as they are.</small>
        </template>
        <label class="form-label mt-3 d-block" for="realmUser">Users</label>
        <span v-for="(u, i) in edited.Users" :key="u" class="badge bg-secondary me-1 mb-2">{{ u }}
          <button class="btn-close btn-close-white ms-1" type="button" :aria-label="`Remove ${u}`" @click="edited.Users.splice(i, 1)"></button>
        </span>
        <form class="input-group" @submit.prevent="addUser">
          <input id="realmUser" v-model="pick" class="form-control" list="realm-users" placeholder="user" type="text">
          <datalist id="realm-users">
            <option v-for="u in users" :key="u.Identifier" :value="u.Identifier">{{ u.Firstname }} {{ u.Lastname }}</option>
          </datalist>
          <button class="btn btn-secondary" type="submit">Add</button>
        </form>
        <small class="form-text text-muted">Applies to their new peers. Existing peers keep their address and realm.</small>
      </div>
    </template>
    <template #footer>
      <button class="btn btn-primary me-1" type="button" :disabled="busy || !edited?.Name.trim()" @click="save">Save</button>
      <button class="btn btn-secondary" type="button" @click="edited = null">{{ $t('general.close') }}</button>
    </template>
  </Modal>
</template>
