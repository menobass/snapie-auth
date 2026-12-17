// Which Hive accounts a posting-level operation acts as.
//
// /api/hive/broadcast signs with @snapie's posting key, and that key satisfies
// the posting authority of EVERY account that lists @snapie in
// posting.account_auths (all Snapie-created accounts, anyone who granted it to
// a Snapie app, and @snapie itself). The chain therefore cannot stop one user
// from broadcasting as another; this check has to. Each op is mapped to the
// account(s) it acts for, and the broadcast is refused unless every one of
// them is the logged-in user.

const ACTOR_FIELD = {
  vote: 'voter',
  comment: 'author',
  comment_options: 'author',
  delete_comment: 'author',
  claim_reward_balance: 'account',
  account_update2: 'account'
}

/**
 * @returns {string[] | null} the accounts `op` acts as, or null when that
 * cannot be determined (unknown op type or malformed body). Callers must
 * treat null as "refuse".
 */
export function opActors(op) {
  if (!Array.isArray(op) || op.length !== 2) return null
  const [type, body] = op
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null

  if (type === 'custom_json') {
    const posting = body.required_posting_auths
    const active = body.required_auths
    // Posting-level only: an active authority here is never ours to sign.
    if (Array.isArray(active) && active.length > 0) return null
    if (!Array.isArray(posting) || posting.length === 0) return null
    if (!posting.every(a => typeof a === 'string')) return null
    return posting
  }

  const field = ACTOR_FIELD[type]
  if (!field) return null
  const actor = body[field]
  return typeof actor === 'string' && actor ? [actor] : null
}

/** True only when every account `op` acts as is `username`. */
export function opActsOnlyAs(op, username) {
  if (!username) return false
  const actors = opActors(op)
  return actors !== null && actors.every(a => a.toLowerCase() === username.toLowerCase())
}

// "<context>:<account>:<anything>", e.g. "snapie-chat:alice:2f1c…".
const BOUND_MESSAGE = /^[a-z0-9][a-z0-9.-]*:([a-z0-9.-]{3,16}):./

/**
 * @snapie's posting key signs messages for emancipated users, and that
 * signature is accepted as "posting authority of X" for every X that granted
 * @snapie. A signature is only safe to hand out if the message itself says
 * which single account it is for, so the message must start with
 * "<context>:<username>:" naming the logged-in user. Merely containing the
 * name is not enough: "…:bob:… alice" would name both.
 */
export function messageBoundToUser(message, username) {
  if (typeof message !== 'string' || !username) return false
  const m = BOUND_MESSAGE.exec(message)
  return m !== null && m[1] === username.toLowerCase()
}
