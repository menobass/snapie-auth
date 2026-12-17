import { describe, it, expect } from 'vitest'
import { opActors, opActsOnlyAs, messageBoundToUser } from '../../src/services/op-actor.js'

describe('opActors', () => {
  it.each([
    [['vote', { voter: 'alice', author: 'bob', permlink: 'p', weight: 10000 }], ['alice']],
    [['comment', { author: 'alice', parent_author: 'bob' }], ['alice']],
    [['comment_options', { author: 'alice' }], ['alice']],
    [['delete_comment', { author: 'alice' }], ['alice']],
    [['claim_reward_balance', { account: 'alice' }], ['alice']],
    [['account_update2', { account: 'alice' }], ['alice']],
    [['custom_json', { required_auths: [], required_posting_auths: ['alice'], id: 'follow', json: '[]' }], ['alice']],
  ])('maps %j', (op, actors) => {
    expect(opActors(op)).toEqual(actors)
  })

  it.each([
    ['an unknown op type', ['transfer', { from: 'alice' }]],
    ['a missing actor field', ['vote', { author: 'bob' }]],
    ['custom_json with active auths', ['custom_json', { required_auths: ['alice'], required_posting_auths: ['alice'] }]],
    ['custom_json with no posting auths', ['custom_json', { required_auths: [], required_posting_auths: [] }]],
    ['a malformed op', ['vote']],
  ])('returns null for %s', (_label, op) => {
    expect(opActors(op)).toBeNull()
  })
})

describe('opActsOnlyAs', () => {
  it('refuses an op acting as another account', () => {
    expect(opActsOnlyAs(['vote', { voter: 'bob' }], 'alice')).toBe(false)
    expect(opActsOnlyAs(['custom_json', { required_auths: [], required_posting_auths: ['alice', 'bob'] }], 'alice')).toBe(false)
    expect(opActsOnlyAs(['comment', { author: 'snapie' }], 'alice')).toBe(false)
  })

  it('accepts an op acting only as the user', () => {
    expect(opActsOnlyAs(['vote', { voter: 'alice' }], 'alice')).toBe(true)
  })
})

describe('messageBoundToUser', () => {
  it('accepts "<context>:<user>:<rest>"', () => {
    expect(messageBoundToUser('snapie-chat:alice:2f1c', 'alice')).toBe(true)
  })

  it.each([
    'snapie-chat:bob:2f1c',
    'snapie-chat:bob:2f1c alice',
    'alice',
    '2f1c-uuid-only',
    'snapie-chat:alice:',
  ])('refuses %j for alice', message => {
    expect(messageBoundToUser(message, 'alice')).toBe(false)
  })
})
