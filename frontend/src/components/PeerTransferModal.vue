<script setup>
import Modal from "./Modal.vue";
import { peerStore } from "@/stores/peers";
import { userStore } from "@/stores/users";
import { ref, watch } from "vue";
import { notify } from "@kyvg/vue3-notification";

const peers = peerStore()
const users = userStore()

const props = defineProps({
  peerIds: Array,
  visible: Boolean,
})

const emit = defineEmits(['close', 'transferred'])

const userId = ref("")
const isSaving = ref(false)

watch(() => props.visible, async (visible) => {
  if (visible) {
    userId.value = ""
    await users.LoadUsers()
  }
})

function userLabel(user) {
  const details = [user.Firstname, user.Lastname, user.Email].filter(s => s && s !== user.Identifier).join(" ")
  return details ? `${user.Identifier} (${details})` : user.Identifier
}

async function transfer() {
  isSaving.value = true
  try {
    await peers.BulkTransfer(props.peerIds, userId.value)
  } catch (e) {
    notify({
      title: "Failed to transfer peers!",
      text: e.toString(),
      type: 'error',
    })
  } finally { // the reloaded peer list has no selection, also after an error
    isSaving.value = false
    emit('transferred')
    emit('close')
  }
}
</script>

<template>
  <Modal :title="$t('modals.peer-transfer.headline', {count: peerIds.length})" :visible="visible" @close="emit('close')">
    <template #default>
      <div class="form-group">
        <label class="form-label" for="transferUser">{{ $t('modals.peer-transfer.user.label') }}</label>
        <select id="transferUser" class="form-select" v-model="userId">
          <option value="" disabled>{{ $t('modals.peer-transfer.user.placeholder') }}</option>
          <option v-for="user in users.All" :key="user.Identifier" :value="user.Identifier" :disabled="user.Disabled">{{ userLabel(user) }}</option>
        </select>
        <small class="form-text text-muted">{{ $t('modals.peer-transfer.user.description') }}</small>
      </div>
    </template>
    <template #footer>
      <button class="btn btn-primary me-1" type="button" @click.prevent="transfer" :disabled="isSaving || !userId || peerIds.length === 0">
        <span v-if="isSaving" class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>
        {{ $t('modals.peer-transfer.button-transfer') }}
      </button>
      <button class="btn btn-secondary" type="button" @click.prevent="emit('close')">{{ $t('general.close') }}</button>
    </template>
  </Modal>
</template>
