import { defineStore } from 'pinia'
import { apiWrapper } from '@/helpers/fetch-wrapper'

// peer requests: those of all users for admins, see docs/design/realms.md
export const requestStore = defineStore('requests', {
  state: () => ({
    all: [],
  }),
  getters: {
    Pending: (state) => state.all.filter((r) => r.Status === 'pending'),
    Decided: (state) => state.all.filter((r) => r.Status !== 'pending'),
  },
  actions: {
    async LoadAll() {
      this.all = await apiWrapper.get('/requests/all') || []
    },
  },
})

// realmLabel names a realm of /requests/realms; the interface only matters if there are several
export function realmLabel(realms, interfaceId, realmId) {
  const realm = realms.find((r) => r.InterfaceIdentifier === interfaceId && r.Id === realmId)
  const name = realmId === '' ? 'main' : realm?.Name || '(deleted realm)'
  return new Set(realms.map((r) => r.InterfaceIdentifier)).size > 1 ? `${interfaceId}: ${name}` : name
}
