import { generateMasterKey } from '../crypto/secrets.ts'
import { MemoryStore } from './memory.ts'
import { registerStoreParitySuite } from './parity-suite.ts'

registerStoreParitySuite('MemoryStore', {
  async createStore() {
    return {
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
      async cleanup() {},
    }
  },
})
