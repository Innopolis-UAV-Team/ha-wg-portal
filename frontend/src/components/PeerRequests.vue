<script setup>
// The requests of the current user for new peers, and the dialog for another one.
import { onMounted, ref } from "vue";
import { notify } from "@kyvg/vue3-notification";
import { apiWrapper } from "@/helpers/fetch-wrapper";
import { realmLabel } from "@/stores/requests";
import Modal from "@/components/Modal.vue";

const requests = ref([])
const realms = ref([])
const draft = ref(null) // the request in the dialog
const busy = ref(false)

const badges = { pending: 'bg-warning', approved: 'bg-success', rejected: 'bg-danger' }

async function load() {
  try {
    realms.value = await apiWrapper.get('/requests/realms') || []
    requests.value = await apiWrapper.get('/requests/mine') || []
  } catch (e) {
    notify({ title: "Failed to load requests", text: e.toString(), type: 'error' })
  }
}

function open() {
  draft.value = { Realm: realms.value.find(r => r.Own), Name: '', Purpose: '' }
}

async function send() {
  const { Realm, Name, Purpose } = draft.value
  busy.value = true
  try {
    await apiWrapper.post('/requests/new', { InterfaceIdentifier: Realm.InterfaceIdentifier, RealmId: Realm.Id, Name, Purpose })
    draft.value = null
    await load()
  } catch (e) {
    notify({ title: "Failed to send the request", text: e.toString(), type: 'error' })
  } finally {
    busy.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="mt-5 d-flex justify-content-between align-items-center">
    <h2>{{ $t('requests.headline') }}</h2>
    <button class="btn btn-primary" type="button" :disabled="!realms.length" @click="open">
      <i class="fa fa-plus me-1"></i>{{ $t('requests.button-new') }}
    </button>
  </div>
  <p v-if="!requests.length">{{ $t('requests.none') }}</p>
  <div v-else class="table-responsive">
    <table class="table table-sm align-middle">
      <thead>
      <tr>
        <th scope="col">{{ $t('requests.name') }}</th>
        <th scope="col">{{ $t('requests.realm') }}</th>
        <th scope="col">{{ $t('requests.purpose') }}</th>
        <th scope="col">{{ $t('requests.created') }}</th>
        <th scope="col">{{ $t('requests.status') }}</th>
      </tr>
      </thead>
      <tbody>
      <tr v-for="r in requests" :key="r.Id">
        <td>{{ r.Name }}</td>
        <td>{{ realmLabel(realms, r.InterfaceIdentifier, r.RealmId) }}</td>
        <td class="text-break">{{ r.Purpose }}</td>
        <td>{{ new Date(r.CreatedAt).toLocaleString() }}</td>
        <td class="text-break"><span class="badge" :class="badges[r.Status]">{{ $t('requests.' + r.Status) }}</span> {{ r.Reason }}</td>
      </tr>
      </tbody>
    </table>
  </div>

  <Modal :title="$t('requests.button-new')" :visible="!!draft" @close="draft = null">
    <template #default>
      <form v-if="draft" id="requestForm" @submit.prevent="send">
        <label class="form-label" for="requestName">{{ $t('requests.name') }}</label>
        <input id="requestName" v-model="draft.Name" class="form-control" type="text" maxlength="64" required :placeholder="$t('requests.name-placeholder')">
        <label class="form-label mt-3" for="requestRealm">{{ $t('requests.realm') }}</label>
        <select id="requestRealm" v-model="draft.Realm" class="form-select" required>
          <option v-for="r in realms" :key="r.InterfaceIdentifier + r.Id" :value="r">{{ realmLabel(realms, r.InterfaceIdentifier, r.Id) }}</option>
        </select>
        <label class="form-label mt-3" for="requestPurpose">{{ $t('requests.purpose') }}</label>
        <textarea id="requestPurpose" v-model="draft.Purpose" class="form-control" rows="3" maxlength="1000" required></textarea>
        <small class="form-text text-muted">{{ $t('requests.hint') }}</small>
      </form>
    </template>
    <template #footer>
      <button class="btn btn-primary me-1" type="submit" form="requestForm" :disabled="busy">{{ $t('requests.send') }}</button>
      <button class="btn btn-secondary" type="button" @click="draft = null">{{ $t('general.close') }}</button>
    </template>
  </Modal>
</template>
