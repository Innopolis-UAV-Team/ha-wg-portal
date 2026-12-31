<script setup>
import { onMounted, ref } from "vue";
import { notify } from "@kyvg/vue3-notification";
import { apiWrapper } from "@/helpers/fetch-wrapper";
import { realmLabel, requestStore } from "@/stores/requests";
import Modal from "@/components/Modal.vue";

const requests = requestStore()
const realms = ref([])
const picked = ref({}) // request id -> realm the peer is created in
const rejected = ref(null) // the request in the dialog
const reason = ref('')
const busy = ref(false)

async function load() {
  try {
    realms.value = await apiWrapper.get('/requests/realms') || []
    await requests.LoadAll()
    for (const r of requests.Pending) {
      picked.value[r.Id] ??= realms.value.find(x => x.InterfaceIdentifier === r.InterfaceIdentifier && x.Id === r.RealmId)
    }
  } catch (e) {
    notify({ title: "Failed to load requests", text: e.toString(), type: 'error' })
  }
}

async function decide(title, request, action, body) {
  busy.value = true
  try {
    await apiWrapper.post(`/requests/${request.Id}/${action}`, body)
    notify({ title, text: `${request.Name} of ${request.UserIdentifier}`, type: 'success' })
    rejected.value = null
  } catch (e) {
    notify({ title: "The request was not decided", text: e.toString(), type: 'error' })
  } finally {
    busy.value = false
    await load()
  }
}

function approve(r) {
  const realm = picked.value[r.Id]
  decide("Config created", r, 'approve', { InterfaceIdentifier: realm.InterfaceIdentifier, RealmId: realm.Id })
}

function openReject(r) {
  reason.value = ''
  rejected.value = r
}

onMounted(load)
</script>

<template>
  <div class="page-header">
    <h1>Requests</h1>
  </div>

  <p class="lead">
    Configs that users ask for. A config is only created when you approve its request, and then appears in the user's profile.
  </p>

  <p v-if="!requests.Pending.length">No requests are waiting.</p>
  <div v-else class="table-responsive">
    <table class="table align-middle">
      <thead>
      <tr>
        <th scope="col">User</th>
        <th scope="col">Name</th>
        <th scope="col">Purpose</th>
        <th scope="col">Requested</th>
        <th scope="col">Realm</th>
        <th scope="col"></th>
      </tr>
      </thead>
      <tbody>
      <tr v-for="r in requests.Pending" :key="r.Id">
        <td>{{ r.UserIdentifier }}</td>
        <td>{{ r.Name }}</td>
        <td class="text-break">{{ r.Purpose }}</td>
        <td>{{ new Date(r.CreatedAt).toLocaleString() }}</td>
        <td>
          <select v-model="picked[r.Id]" class="form-select form-select-sm" :aria-label="`Realm for ${r.Name}`">
            <option v-for="x in realms" :key="x.InterfaceIdentifier + x.Id" :value="x">{{ realmLabel(realms, x.InterfaceIdentifier, x.Id) }}</option>
          </select>
        </td>
        <td class="text-end text-nowrap">
          <button class="btn btn-sm btn-success me-1" type="button" :disabled="busy || !picked[r.Id]" @click="approve(r)">Approve</button>
          <button class="btn btn-sm btn-outline-danger" type="button" :disabled="busy" @click="openReject(r)">Reject</button>
        </td>
      </tr>
      </tbody>
    </table>
  </div>

  <template v-if="requests.Decided.length">
    <h2 class="mt-5">Decided</h2>
    <div class="table-responsive">
      <table class="table table-sm align-middle">
        <thead>
        <tr>
          <th scope="col">User</th>
          <th scope="col">Name</th>
          <th scope="col">Purpose</th>
          <th scope="col">Realm</th>
          <th scope="col">Decision</th>
          <th scope="col">By</th>
        </tr>
        </thead>
        <tbody>
        <tr v-for="r in requests.Decided" :key="r.Id">
          <td>{{ r.UserIdentifier }}</td>
          <td>{{ r.Name }}</td>
          <td class="text-break">{{ r.Purpose }}</td>
          <td>{{ realmLabel(realms, r.InterfaceIdentifier, r.RealmId) }}</td>
          <td class="text-break"><span class="badge" :class="r.Status === 'approved' ? 'bg-success' : 'bg-danger'">{{ r.Status }}</span> {{ r.Reason }}</td>
          <td>{{ r.DecidedBy }}, {{ new Date(r.DecidedAt).toLocaleString() }}</td>
        </tr>
        </tbody>
      </table>
    </div>
  </template>

  <Modal :title="`Reject ${rejected?.Name}`" :visible="!!rejected" @close="rejected = null">
    <template #default>
      <form v-if="rejected" id="rejectForm" @submit.prevent="decide('Request rejected', rejected, 'reject', { Reason: reason })">
        <label class="form-label" for="rejectReason">Reason</label>
        <textarea id="rejectReason" v-model="reason" class="form-control" rows="3" maxlength="1000" required></textarea>
        <small class="form-text text-muted">{{ rejected.UserIdentifier }} sees it in their profile.</small>
      </form>
    </template>
    <template #footer>
      <button class="btn btn-danger me-1" type="submit" form="rejectForm" :disabled="busy">Reject</button>
      <button class="btn btn-secondary" type="button" @click="rejected = null">{{ $t('general.close') }}</button>
    </template>
  </Modal>
</template>
