import { describe, it, expect, vi, beforeEach } from 'vitest'
import request from 'supertest'
import express from 'express'

const hive = vi.hoisted(() => ({
  broadcastOps: vi.fn(),
  getAccount: vi.fn(),
  isValidHivePubKey: vi.fn(),
  hiveErr: vi.fn(e => e.message),
  isRcError: vi.fn(() => false),
}))
const db = vi.hoisted(() => {
  const insertOne = vi.fn().mockResolvedValue({})
  const findOne = vi.fn()
  return { insertOne, findOne, users: () => ({ findOne }), accountJobs: () => ({}), broadcastLog: () => ({ insertOne }) }
})

vi.mock('../../src/services/hive.js', () => hive)
vi.mock('../../src/services/db.js', () => db)
vi.mock('../../src/services/account-jobs.js', () => ({
  createJob: vi.fn(), getJobForUser: vi.fn(), checkUsernameAvailability: vi.fn(),
  isValidHiveUsername: u => typeof u === 'string' && /^[a-z0-9][a-z0-9.-]{1,14}[a-z0-9]$/.test(u),
}))
vi.mock('../../src/services/sponsor-tokens.js', () => ({ issueToken: vi.fn() }))
vi.mock('../../src/services/users.js', () => ({ hashEmail: vi.fn(), upsertUser: vi.fn() }))
vi.mock('../../src/services/key-crypto.js', () => ({ deriveServerKey: vi.fn(), decryptKey: vi.fn() }))

process.env.INTERNAL_API_KEY = 'secret'
process.env.SNAPIE_ACCOUNT = 'snapie'
process.env.SNAPIE_POSTING_KEY = 'snapie-posting-wif'
const { default: internalRoutes } = await import('../../src/routes/internal.js')

function app() {
  const a = express()
  a.use(express.json())
  a.use('/api/internal', internalRoutes)
  return a
}

const comment = (author = 'alice') => ['comment', {
  parent_author: '', parent_permlink: 'hive-123', author, permlink: 'my-post',
  title: 'Title', body: 'Body', json_metadata: '{}',
}]
const options = (author = 'alice', permlink = 'my-post') => ['comment_options', {
  author, permlink, max_accepted_payout: '1000000.000 HBD', percent_hbd: 10000,
  allow_votes: true, allow_curation_rewards: true, extensions: [],
}]
const send = body => request(app()).post('/api/internal/scheduled-broadcast')
  .set('Authorization', 'Bearer secret').send(body)

beforeEach(() => {
  vi.clearAllMocks()
  db.findOne.mockResolvedValue(null)
  hive.getAccount.mockResolvedValue({ posting: { weight_threshold: 1, account_auths: [['snapie', 1]], key_auths: [] } })
  hive.broadcastOps.mockResolvedValue({ id: 'tx1' })
})

describe('POST /api/internal/scheduled-broadcast', () => {
  it('requires the internal key', async () => {
    const res = await request(app()).post('/api/internal/scheduled-broadcast').send({ username: 'alice', operations: [comment()] })
    expect(res.status).toBe(401)
    expect(hive.broadcastOps).not.toHaveBeenCalled()
  })

  it('broadcasts a comment and its options in one transaction with @snapie', async () => {
    const res = await send({ username: 'alice', operations: [comment(), options()] })
    expect(res.status).toBe(200)
    expect(res.body).toEqual({ txId: 'tx1' })
    expect(hive.broadcastOps).toHaveBeenCalledWith([comment(), options()], 'snapie-posting-wif')
    expect(db.insertOne).toHaveBeenCalledWith(expect.objectContaining({ source: 'internal-scheduled', success: true }))
  })

  it.each([
    ['a comment by someone else', [comment('bob')], 'actor_mismatch'],
    ['options for someone else', [comment(), options('bob')], 'actor_mismatch'],
    ['options for another post', [comment(), options('alice', 'other')], 'options_mismatch'],
    ['a vote', [['vote', { voter: 'alice', author: 'bob', permlink: 'p', weight: 10000 }]], 'first_op_must_be_comment'],
    ['a second op that is not comment_options', [comment(), ['vote', { voter: 'alice' }]], 'second_op_must_be_comment_options'],
    ['no operations', [], 'invalid_operations'],
  ])('refuses %s', async (_label, operations, error) => {
    const res = await send({ username: 'alice', operations })
    expect(res.status).toBe(400)
    expect(res.body.error).toBe(error)
    expect(hive.broadcastOps).not.toHaveBeenCalled()
  })

  it('refuses a user who has not granted @snapie posting authority', async () => {
    hive.getAccount.mockResolvedValue({ posting: { weight_threshold: 1, account_auths: [], key_auths: [] } })
    const res = await send({ username: 'alice', operations: [comment()] })
    expect(res.status).toBe(403)
    expect(res.body.error).toBe('not_authorized')
  })

  it('refuses an admin-disabled Snapie Auth user', async () => {
    db.findOne.mockResolvedValue({ _id: 'u1', hiveUsername: 'alice', disabled: true })
    const res = await send({ username: 'alice', operations: [comment()] })
    expect(res.status).toBe(403)
    expect(res.body.error).toBe('account_disabled')
  })

  it('reports a Hive failure as 502 with the chain error', async () => {
    hive.broadcastOps.mockRejectedValue(new Error('HIVE_MIN_ROOT_COMMENT_INTERVAL'))
    const res = await send({ username: 'alice', operations: [comment()] })
    expect(res.status).toBe(502)
    expect(res.body.error).toBe('HIVE_MIN_ROOT_COMMENT_INTERVAL')
  })
})
