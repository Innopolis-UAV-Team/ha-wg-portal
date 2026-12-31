<script setup>
import PeerViewModal from "../components/PeerViewModal.vue";

import { onMounted, ref, computed } from "vue";
import { useI18n } from "vue-i18n";
import { profileStore } from "@/stores/profile";
import { peerStore } from "@/stores/peers";
import UserPeerEditModal from "@/components/UserPeerEditModal.vue";
import Pagination from "@/components/Pagination.vue";
import PeerRequests from "@/components/PeerRequests.vue";
import { settingsStore } from "@/stores/settings";
import { humanFileSize } from "@/helpers/utils";

const settings = settingsStore()
const profile = profileStore()
const peers = peerStore()

const { t } = useI18n()

const viewedPeerId = ref("")
const editPeerId = ref("")

const sortKey = ref("")
const sortOrder = ref(1)
const selectAll = ref(false)

const selectedPeers = computed(() => {
  return profile.Peers.filter(peer => peer.IsSelected).map(peer => peer.Identifier);
})

function sortBy(key) {
  if (sortKey.value === key) {
    sortOrder.value = sortOrder.value * -1; // Toggle sort order
  } else {
    sortKey.value = key;
    sortOrder.value = 1; // Default to ascending
  }
  profile.sortKey = sortKey.value;
  profile.sortOrder = sortOrder.value;
}

function friendlyInterfaceName(id, name) {
  if (name) {
    return name
  }
  return id
}

async function bulkDelete() {
  const hint = settings.Setting('TrashRetentionSeconds') ? '\n\n' + t('interfaces.trash.confirm-hint') : ''
  if (confirm(t('interfaces.confirm-bulk-delete', {count: selectedPeers.value.length}) + hint)) {
    try {
      await profile.BulkDelete(selectedPeers.value)
      selectAll.value = false // reset selection
    } catch (e) {
      // notification is handled in store
    }
  }
}

async function bulkRestore() {
  try {
    await profile.BulkRestore(selectedPeers.value)
    selectAll.value = false // reset selection
  } catch (e) {
    // notification is handled in store
  }
}

async function bulkPurge() {
  if (confirm(t('interfaces.trash.confirm-bulk-purge', {count: selectedPeers.value.length}))) {
    try {
      await profile.BulkPurge(selectedPeers.value)
      selectAll.value = false // reset selection
    } catch (e) {
      // notification is handled in store
    }
  }
}

function toggleTrash() {
  profile.toggleTrash()
  selectAll.value = false
}

function purgeDate(peer) {
  return new Date(Date.parse(peer.TrashedAt) + settings.Setting('TrashRetentionSeconds') * 1000).toLocaleString()
}

function lastUsed(peer) {
  const handshake = profile.Statistics(peer.Identifier).LastHandshake
  return handshake ? new Date(handshake).toLocaleString() : t('interfaces.no-record')
}

function toggleSelectAll() {
  profile.FilteredAndPagedPeers.forEach(peer => {
    peer.IsSelected = selectAll.value;
  });
}

onMounted(async () => {
  await profile.LoadUser()
  await profile.LoadPeers()
  await profile.LoadStats()
  await profile.LoadInterfaces()
})

</script>

<template>
  <PeerViewModal :peerId="viewedPeerId" :visible="viewedPeerId !== ''" @close="viewedPeerId = ''"></PeerViewModal>
  <UserPeerEditModal :peerId="editPeerId" :visible="editPeerId !== ''" @close="editPeerId = ''; profile.LoadPeers()"></UserPeerEditModal>

  <!-- Peer list -->
  <div class="mt-4 row">
    <div class="col-12 col-lg-5">
      <h2 class="mt-2">{{ $t('profile.headline') }}</h2>
    </div>
    <div class="col-12 col-lg-3 text-lg-end" v-if="!settings.Setting('SelfProvisioning') || profile.CountInterfaces===0">
    </div>
    <div class="col-12 col-lg-4 text-lg-end">
      <div class="form-group d-inline">
        <div class="input-group mb-3">
          <input v-model="profile.filter" class="form-control" :placeholder="$t('general.search.placeholder')" type="text"
            @keyup="profile.afterPageSizeChange">
          <button class="btn btn-primary" :title="$t('general.search.button')"><i
              class="fa-solid fa-search"></i></button>
          <button class="btn btn-outline-primary" :class="{active: profile.showTrash}" :aria-pressed="profile.showTrash" :title="$t('interfaces.trash.button-toggle')" @click.prevent="toggleTrash"><i class="fa fa-trash-can"></i></button>
        </div>
      </div>
    </div>
    <div class="col-12 col-lg-3 text-lg-end" v-if="settings.Setting('SelfProvisioning') && profile.CountInterfaces>0">
      <div class="form-group">
        <div class="input-group mb-3">
          <button class="btn btn-primary" :title="$t('interfaces.button-add-peer')" @click.prevent="editPeerId = '#NEW#'">
            <i class="fa fa-plus me-1"></i><i class="fa fa-user"></i>
          </button>
          <select v-model="profile.selectedInterfaceId" :disabled="profile.CountInterfaces===0" class="form-select">
            <option v-if="profile.CountInterfaces===0" value="nothing">{{ $t('interfaces.no-interface.default-selection') }}</option>
            <option v-for="iface in profile.interfaces" :key="iface.Identifier" :value="iface.Identifier">{{ friendlyInterfaceName(iface.Identifier,iface.DisplayName) }}</option>
          </select>
        </div>
      </div>
    </div>
  </div>
  <div class="row" v-if="selectedPeers.length > 0 && profile.showTrash">
    <div class="col-12 text-lg-end">
      <a class="btn btn-outline-primary btn-sm ms-2" href="#" :title="$t('interfaces.trash.button-bulk-restore')" @click.prevent="bulkRestore"><i class="fa fa-trash-can-arrow-up"></i></a>
      <a class="btn btn-outline-danger btn-sm ms-2" href="#" :title="$t('interfaces.trash.button-bulk-purge')" @click.prevent="bulkPurge"><i class="fa fa-trash-can"></i></a>
    </div>
  </div>
  <div class="row" v-if="selectedPeers.length > 0 && !profile.showTrash">
    <div class="col-12 text-lg-end">
      <button class="btn btn-outline-danger btn-sm" :title="$t('interfaces.button-bulk-delete')" @click.prevent="bulkDelete">
        <i class="fa fa-trash-can"></i>
      </button>
    </div>
  </div>
  <div class="mt-2 table-responsive">
    <p v-if="profile.showTrash" class="text-muted">{{ $t('interfaces.trash.abstract') }}</p>
    <div v-if="profile.CountPeers === 0">
      <h4>{{ $t('profile.no-peer.headline') }}</h4>
      <p>{{ $t('profile.no-peer.abstract') }}</p>
    </div>
    <table v-if="profile.CountPeers !== 0" id="peerTable" class="table table-sm">
      <thead>
        <tr>
          <th scope="col">
            <input class="form-check-input" :title="$t('general.select-all')" type="checkbox" v-model="selectAll" @change="toggleSelectAll">
          </th><!-- select -->
          <th scope="col"></th><!-- status -->
          <th scope="col" @click="sortBy('DisplayName')">
            {{ $t("profile.table-heading.name") }}
            <i v-if="sortKey === 'DisplayName'" :class="sortOrder === 1 ? 'asc' : 'desc'"></i>
          </th>
          <th scope="col" @click="sortBy('Addresses')">
            {{ $t("profile.table-heading.ip") }}
            <i v-if="sortKey === 'Addresses'" :class="sortOrder === 1 ? 'asc' : 'desc'"></i>
          </th>
          <th v-if="profile.hasStatistics" scope="col" @click="sortBy('IsConnected')">
            {{ $t("profile.table-heading.stats") }}
            <i v-if="sortKey === 'IsConnected'" :class="sortOrder === 1 ? 'asc' : 'desc'"></i>
          </th>
          <th v-if="profile.hasStatistics" scope="col" @click="sortBy('Traffic')">RX/TX
            <i v-if="sortKey === 'Traffic'" :class="sortOrder === 1 ? 'asc' : 'desc'"></i>
          </th>
          <th v-if="profile.hasStatistics" scope="col" @click="sortBy('LastHandshake')">
            {{ $t("interfaces.table-heading.last-used") }}
            <i v-if="sortKey === 'LastHandshake'" :class="sortOrder === 1 ? 'asc' : 'desc'"></i>
          </th>
          <th v-if="profile.showTrash" scope="col">{{ $t("interfaces.table-heading.purge-date") }}</th>
          <th scope="col">{{ $t('profile.table-heading.interface') }}</th>
          <th scope="col"></th><!-- Actions -->
        </tr>
      </thead>
      <tbody>
        <tr v-for="peer in profile.FilteredAndPagedPeers" :key="peer.Identifier">
          <th scope="row">
            <input class="form-check-input" type="checkbox" v-model="peer.IsSelected">
          </th>
          <td class="text-center">
            <span v-if="peer.Disabled" class="text-danger"><i class="fa fa-circle-xmark"
                :title="peer.DisabledReason"></i></span>
            <span v-if="!peer.Disabled && peer.ExpiresAt" class="text-warning"><i class="fas fa-hourglass-end"
                :title="peer.ExpiresAt"></i></span>
          </td>
          <td><span v-if="peer.DisplayName" :title="peer.Identifier">{{ peer.DisplayName }}</span><span v-else
              :title="peer.Identifier">{{ $filters.truncate(peer.Identifier, 10) }}</span></td>
          <td>
            <span v-for="ip in peer.Addresses" :key="ip" class="badge rounded-pill bg-light">{{ ip }}</span>
          </td>
          <td v-if="profile.hasStatistics">
            <div v-if="profile.Statistics(peer.Identifier).IsConnected">
              <span class="badge rounded-pill bg-success" :title="$t('profile.peer-connected')"><i class="fa-solid fa-link"></i></span> <small class="text-muted" :title="$t('interfaces.peer-handshake') + ' ' + profile.Statistics(peer.Identifier).LastHandshake"><i class="fa-solid fa-circle-info"></i></small>
            </div>
            <div v-else>
              <span class="badge rounded-pill bg-light"><i class="fa-solid fa-link-slash"></i></span>
            </div>
          </td>
          <td v-if="profile.hasStatistics" >
            <span class="text-center" >{{ humanFileSize(profile.Statistics(peer.Identifier).BytesReceived) }} / {{ humanFileSize(profile.Statistics(peer.Identifier).BytesTransmitted) }}</span>
          </td>
          <td v-if="profile.hasStatistics">{{ lastUsed(peer) }}</td>
          <td v-if="profile.showTrash">{{ purgeDate(peer) }}</td>
          <td>{{ peer.InterfaceIdentifier }}</td>
          <td class="text-center">
            <a href="#" :title="$t('profile.button-show-peer')" @click.prevent="viewedPeerId = peer.Identifier"><i
                class="fas fa-eye me-2"></i></a>
            <a href="#" :title="$t('profile.button-edit-peer')" @click.prevent="editPeerId = peer.Identifier" v-if="!profile.showTrash && settings.Setting('SelfProvisioning') && profile.HasInterface(peer.InterfaceIdentifier)"><i
                class="fas fa-cog"></i></a>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
  <hr>
  <div class="mt-3">
    <div class="row">
      <div class="col-12 col-md-6">
        <Pagination
            :currentPage="profile.currentPage"
            :totalCount="profile.FilteredPeerCount"
            :pageSize="profile.pageSize"
            :hasNextPage="profile.hasNextPage"
            :hasPrevPage="profile.hasPrevPage"
            :onGotoPage="profile.gotoPage"
            :onNextPage="profile.nextPage"
            :onPrevPage="profile.previousPage"
        />
      </div>
      <div class="col-12 col-md-6">
        <div class="form-group row">
          <label class="col-sm-6 col-form-label text-md-end" for="paginationSelector">
            {{ $t('general.pagination.size')}}:
          </label>
          <div class="col-sm-6">
            <select id="paginationSelector" v-model.number="profile.pageSize" class="form-select" @change="profile.afterPageSizeChange()">
              <option value="10">10</option>
              <option value="25">25</option>
              <option value="50">50</option>
              <option value="100">100</option>
              <option value="999999999">{{ $t('general.pagination.all') }}</option>
            </select>
          </div>
        </div>
      </div>
    </div>
</div>
  <!-- users who may create peers themselves do not need requests -->
  <PeerRequests v-if="!settings.Setting('SelfProvisioning')"></PeerRequests>
</template>
