import { describe, it, expect, vi, beforeEach } from 'vitest'
import request from 'supertest'
import express from 'express'

const hive = vi.hoisted(() => ({
  broadcastOps: vi.fn(),
  signMessage: vi.fn(),
  getAccount: vi.fn(),
  hiveErr: vi.fn(e => String(e)),
  isRcError: vi.fn(() => false),
}))
const users = vi.hoisted(() => ({ getUserById: vi.fn() }))

vi.mock('../../src/services/hive.js', () => hive)
vi.mock('../../src/services/users.js', () => users)
vi.mock('../../src/services/auth.js', () => ({
  authMiddleware: (req, _res, next) => { req.user = { userId: '65a000000000000000000001' }; next() }
}))
vi.mock('../../src/services/csrf.js', () => ({ csrfMiddleware: (_req, _res, next) => next() }))
vi.mock('../../src/services/db.js', () => ({ broadcastLog: () => ({ insertOne: vi.fn().mockResolvedValue({}) }) }))
vi.mock('../../src/services/key-crypto.js', () => ({ deriveServerKey: vi.fn(), decryptKey: vi.fn(() => 'user-posting-wif') }))
vi.mock('../../src/services/account-value.js', () => ({ getAccountValue: vi.fn(), isEmancipationRequired: vi.fn() }))

const { default: hiveRoutes } = await import('../../src/routes/hive.js')

function app() {
  const a = express()
  a.use(express.json())
  a.use('/api/hive', hiveRoutes)
  return a
}

const alice = (custodyMode = 'custodial') => ({
  _id: '65a000000000000000000001', hiveUsername: 'alice', custodyMode, encryptedKeys: { posting: 'x' }
})

beforeEach(() => {
  vi.clearAllMocks()
  hive.broadcastOps.mockResolvedValue({ id: 'tx1' })
  hive.signMessage.mockReturnValue('SIG')
})

describe('POST /api/hive/broadcast', () => {
  it('broadcasts an op acting as the logged-in user', async () => {
    users.getUserById.mockResolvedValue(alice())
    const res = await request(app()).post('/api/hive/broadcast')
      .send({ op: ['vote', { voter: 'alice', author: 'bob', permlink: 'p', weight: 10000 }] })
    expect(res.status).toBe(200)
    expect(hive.broadcastOps).toHaveBeenCalledOnce()
  })

  it.each([
    ['a vote as someone else', ['vote', { voter: 'bob', author: 'carol', permlink: 'p', weight: 10000 }]],
    ['a comment as @snapie', ['comment', { author: 'snapie', permlink: 'p', parent_author: '', parent_permlink: 't', title: 't', body: 'b', json_metadata: '{}' }]],
    ['a custom_json for another account', ['custom_json', { required_auths: [], required_posting_auths: ['bob'], id: 'follow', json: '[]' }]],
    ['a profile update for another account', ['account_update2', { account: 'bob', posting_json_metadata: '{}' }]],
  ])('refuses %s without signing', async (_label, op) => {
    users.getUserById.mockResolvedValue(alice())
    const res = await request(app()).post('/api/hive/broadcast').send({ op })
    expect(res.status).toBe(403)
    expect(hive.broadcastOps).not.toHaveBeenCalled()
  })
})

describe('POST /api/hive/sign-message', () => {
  it('signs a message bound to an emancipated user with @snapie', async () => {
    users.getUserById.mockResolvedValue(alice('emancipated'))
    const res = await request(app()).post('/api/hive/sign-message').send({ message: 'snapie-chat:alice:abc' })
    expect(res.status).toBe(200)
    expect(res.body).toEqual({ signature: 'SIG', account: 'alice' })
  })

  it('refuses to sign an unbound or foreign message for an emancipated user', async () => {
    users.getUserById.mockResolvedValue(alice('emancipated'))
    for (const message of ['abc-uuid', 'snapie-chat:bob:abc']) {
      const res = await request(app()).post('/api/hive/sign-message').send({ message })
      expect(res.status).toBe(403)
    }
    expect(hive.signMessage).not.toHaveBeenCalled()
  })

  it('still signs any message for a custodial user, with their own key', async () => {
    users.getUserById.mockResolvedValue(alice('custodial'))
    const res = await request(app()).post('/api/hive/sign-message').send({ message: 'abc-uuid' })
    expect(res.status).toBe(200)
    expect(hive.signMessage).toHaveBeenCalledWith('abc-uuid', 'user-posting-wif')
  })
})
