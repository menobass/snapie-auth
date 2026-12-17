import { Router } from 'express'
import crypto from 'crypto'
import { asyncMw } from '../services/async-middleware.js'
import { createJob, getJobForUser, isValidHiveUsername, checkUsernameAvailability } from '../services/account-jobs.js'
import { isValidHivePubKey, getAccount, broadcastOps, hiveErr, isRcError } from '../services/hive.js'
import { opActsOnlyAs } from '../services/op-actor.js'
import { issueToken } from '../services/sponsor-tokens.js'
import { users, accountJobs, broadcastLog } from '../services/db.js'
import { hashEmail, upsertUser } from '../services/users.js'
import { deriveServerKey, decryptKey } from '../services/key-crypto.js'
import { ObjectId } from 'mongodb'

const router = Router()

// Bearer token auth for internal/service-to-service calls
router.use((req, res, next) => {
  const key = process.env.INTERNAL_API_KEY
  if (!key) return res.status(503).json({ error: 'internal_api_not_configured' })

  const auth = req.headers.authorization || ''
  if (!auth.startsWith('Bearer ')) return res.status(401).json({ error: 'Unauthorized' })

  const provided = auth.slice(7)
  try {
    if (!crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(key))) {
      return res.status(401).json({ error: 'Unauthorized' })
    }
  } catch {
    return res.status(401).json({ error: 'Unauthorized' })
  }
  next()
})

// POST /api/internal/provision-account
// Creates a Hive account directly, no Google session required.
// Useful for: selling accounts, gifting, admin provisioning.
//
// Body:
//   username        string   required
//   custodyMode     'custodial' | 'emancipated'   required
//   ownerPub etc.   string   required only for emancipated
//   linkedEmail     string   optional — links to existing snapie-auth user by email
//   returnKeysOnce  boolean  custodial only — return keys on first poll, then wipe
//   note            string   optional — stored for audit purposes
//
// Returns: { jobId } immediately. Poll GET /api/internal/jobs/:jobId for status + keys.
router.post('/provision-account', asyncMw(async (req, res) => {
  const { username, custodyMode, ownerPub, activePub, postingPub, memoPub,
          linkedEmail, returnKeysOnce = false, note = null } = req.body

  if (!isValidHiveUsername(username)) {
    return res.status(400).json({ error: 'invalid_username' })
  }
  if (!['custodial', 'emancipated'].includes(custodyMode)) {
    return res.status(400).json({ error: 'invalid_custody_mode' })
  }
  if (custodyMode === 'emancipated') {
    for (const [name, key] of Object.entries({ ownerPub, activePub, postingPub, memoPub })) {
      if (!key || !isValidHivePubKey(key)) {
        return res.status(400).json({ error: `invalid_pubkey: ${name}` })
      }
    }
    if (new Set([ownerPub, activePub, postingPub, memoPub]).size !== 4) {
      return res.status(400).json({ error: 'duplicate_pubkeys' })
    }
  }

  const avail = await checkUsernameAvailability(username)
  if (!avail.available) return res.status(409).json({ error: avail.error })

  const snapieAccount = await getAccount(process.env.SNAPIE_ACCOUNT)
  if (!snapieAccount || (snapieAccount.pending_claimed_accounts || 0) === 0) {
    return res.status(503).json({ error: 'no_acts' })
  }

  // Resolve or create a user to own this account
  let userId
  if (linkedEmail) {
    const emailHash = hashEmail(linkedEmail)
    // Try to find existing user by email
    const existing = await users().findOne({ emailHash })
    if (existing) {
      userId = existing._id.toString()
    } else {
      // Create a placeholder user — can be claimed later via Google login
      const placeholder = await upsertUser({
        provider: 'provisioned',
        providerId: crypto.randomUUID(),
        emailHash,
        name: null,
        picture: null
      })
      userId = placeholder._id.toString()
    }
  } else {
    // No email — create anonymous placeholder
    const placeholder = await upsertUser({
      provider: 'provisioned',
      providerId: crypto.randomUUID(),
      emailHash: null,
      name: null,
      picture: null
    })
    userId = placeholder._id.toString()
  }

  const job = await createJob({
    userId,
    username,
    custodyMode,
    ownerPub, activePub, postingPub, memoPub,
    returnKeysOnce: custodyMode === 'custodial' && returnKeysOnce,
    provisionNote: note
  })

  res.status(201).json({ jobId: job._id, userId })
}))

// GET /api/internal/jobs/:jobId
// Poll provisioned job status.
// If returnKeysOnce was set and status is 'confirmed', decrypts and returns keys once,
// then wipes them (sets custodyMode to emancipated).
router.get('/jobs/:jobId', asyncMw(async (req, res) => {
  const job = await accountJobs().findOne({ _id: req.params.jobId })
  if (!job) return res.status(404).json({ error: 'not_found' })

  const base = {
    jobId: job._id,
    username: job.username,
    status: job.status,
    custodyMode: job.custodyMode,
    txId: job.txId || null,
    error: job.lastError || null
  }

  // Return keys once if requested and job is confirmed
  if (job.returnKeysOnce && job.status === 'confirmed') {
    const user = await users().findOne({ _id: job.userId })

    if (!user?.encryptedKeys) {
      // Already wiped — keys were already returned
      return res.json({ ...base, keysAlreadyDelivered: true })
    }

    const serverKey = deriveServerKey(user._id.toString())
    let keys
    let masterPassword = null
    try {
      keys = {
        owner:   decryptKey(user.encryptedKeys.owner,   serverKey),
        active:  decryptKey(user.encryptedKeys.active,  serverKey),
        posting: decryptKey(user.encryptedKeys.posting, serverKey),
        memo:    decryptKey(user.encryptedKeys.memo,    serverKey)
      }
      if (user.encryptedMasterPassword) {
        masterPassword = decryptKey(user.encryptedMasterPassword, serverKey)
      }
    } catch {
      return res.status(500).json({ error: 'key_decryption_failed' })
    }

    // Wipe immediately — one-shot delivery
    await users().updateOne(
      { _id: user._id },
      { $set: { custodyMode: 'emancipated', encryptedKeys: null, encryptedMasterPassword: null, emancipatedAt: new Date(), updatedAt: new Date() } }
    )

    return res.json({ ...base, keys, masterPassword })
  }

  res.json(base)
}))

// POST /api/internal/issue-sponsor-token
// External app calls this when a user has earned a free account.
// The token is tied to their email and redeemed automatically on registration.
//
// Body:
//   email           string   required
//   note            string   optional  e.g. "earned 500 credits on credits-app"
//   expiresInDays   number   optional  default: no expiry
router.post('/issue-sponsor-token', asyncMw(async (req, res) => {
  const { email, note = null, expiresInDays = null } = req.body

  if (!email || typeof email !== 'string' || !email.includes('@')) {
    return res.status(400).json({ error: 'valid email required' })
  }

  const token = await issueToken({
    email,
    note,
    issuedBy: 'internal-api',
    expiresInDays: expiresInDays ? Number(expiresInDays) : null
  })

  res.status(201).json({ tokenId: token._id, email, note: token.note, expiresAt: token.expiresAt })
}))

// POST /api/internal/scheduled-broadcast
// Publishes a post or snap a user scheduled in a Snapie app, at its publish
// time, when the user is not online. Signed with @snapie's posting key, which
// works because the user granted @snapie posting authority (the app checks
// that before accepting the schedule; it is re-checked here).
//
// Narrow on purpose — a caller holding INTERNAL_API_KEY can name any user:
//   - only `comment`, optionally followed by that comment's `comment_options`
//   - every op must act only as `username`
//   - refused for admin-disabled Snapie Auth users
//
// Body:    { username: string, operations: [[name, body], ...] }
// Returns: { txId } | 400 invalid_* | 403 account_disabled / not_authorized
//          | 503 insufficient_rc | 502 { error: <hive error> }
const SCHEDULED_OPS = ['comment', 'comment_options']

export function validateScheduledOps(username, operations) {
  if (!Array.isArray(operations) || operations.length < 1 || operations.length > 2) return 'invalid_operations'
  if (!operations.every(op => Array.isArray(op) && op.length === 2 && op[1] && typeof op[1] === 'object')) return 'invalid_operations'
  if (operations[0][0] !== 'comment') return 'first_op_must_be_comment'
  if (operations.length === 2) {
    if (operations[1][0] !== 'comment_options') return 'second_op_must_be_comment_options'
    if (operations[1][1].permlink !== operations[0][1].permlink) return 'options_mismatch'
  }
  if (!operations.every(op => SCHEDULED_OPS.includes(op[0]) && opActsOnlyAs(op, username))) return 'actor_mismatch'
  return null
}

router.post('/scheduled-broadcast', asyncMw(async (req, res) => {
  const { username, operations } = req.body || {}
  if (!isValidHiveUsername(username)) return res.status(400).json({ error: 'invalid_username' })

  const invalid = validateScheduledOps(username, operations)
  if (invalid) return res.status(400).json({ error: invalid })

  const user = await users().findOne({ hiveUsername: username })
  if (user?.disabled) return res.status(403).json({ error: 'account_disabled' })

  const snapie = process.env.SNAPIE_ACCOUNT
  const account = await getAccount(username)
  const threshold = account?.posting?.weight_threshold ?? 1
  const granted = account?.posting?.account_auths?.some(([name, weight]) => name === snapie && weight >= threshold)
  if (!granted) return res.status(403).json({ error: 'not_authorized' })

  const log = (txId, error) => broadcastLog().insertOne({
    userId: user?._id ?? null,
    hiveUsername: username,
    opType: operations.map(op => op[0]).join('+'),
    opClass: 'posting',
    custodyMode: user?.custodyMode ?? null,
    source: 'internal-scheduled',
    txId: txId || null,
    success: !error,
    error: error || null,
    ip: req.ip,
    createdAt: new Date()
  }).catch(() => {})

  try {
    const result = await broadcastOps(operations, process.env.SNAPIE_POSTING_KEY)
    await log(result.id, null)
    res.json({ txId: result.id })
  } catch (err) {
    if (isRcError(err)) {
      await log(null, 'insufficient_rc')
      return res.status(503).json({ error: 'insufficient_rc' })
    }
    const errMsg = hiveErr(err)
    await log(null, errMsg)
    res.status(502).json({ error: errMsg })
  }
}))

export default router
