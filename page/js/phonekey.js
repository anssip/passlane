// The phone-held key (passlane#53, SPEC §7): this page holds a vault's
// challenge-response secret and answers unlock, save and enrollment
// requests with the 20-byte HMAC-SHA1 of the challenge they carry.
//
// The secret is generated here and never leaves except onto the recovery
// sheet. It lives as a non-extractable WebCrypto HMAC key (SHA-1, sign
// only): script on this page — or any script injected into it — can ask
// it to sign, but cannot read it out, export it, or copy it to another
// vault. The raw bytes exist exactly once, while the sheet is shown;
// after the read-back they are wiped.
//
// The sheet is the only other copy. Enrollment answers nothing until the
// owner has typed the secret back from a copy of the sheet — which is
// why the sheet hides itself first: reading it off the same screen would
// prove nothing.

import { randomBytes, timingSafeEqualStr, toHex } from "./lib.js";

/// The secret's length in bytes: KeePass challenge-response slots hold
/// 20-byte HMAC-SHA1 keys.
export const SECRET_BYTES = 20;

/// The challenge of an unlock/save/enrollment request: the vault's KDF
/// seed, 32 bytes.
export const CHALLENGE_BYTES = 32;

/// The answer's length: the HMAC-SHA1 digest.
export const ANSWER_BYTES = 20;

/**
 * Generate the vault's secret: 20 random bytes, returned raw exactly
 * once — for the recovery sheet. Import it with {@link importSecret}
 * before storing anything.
 */
export function generateSecret() {
  return randomBytes(SECRET_BYTES);
}

/**
 * The sheet secret as a non-extractable HMAC-SHA1 key, sign only. From
 * here on the page works through the key; `crypto.subtle.exportKey` on
 * it fails by construction.
 */
export async function importSecret(secretBytes) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== SECRET_BYTES) {
    throw new Error(`the secret is ${SECRET_BYTES} bytes`);
  }
  return crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-1" },
    false, // extractable: never
    ["sign"], // sign only
  );
}

/**
 * The 20-byte answer to a challenge: HMAC-SHA1(secret, challenge), as
 * the CLI's composite key needs it. Computed only on approval.
 */
export async function computeResponse(hmacKey, challenge) {
  if (!(challenge instanceof Uint8Array) || challenge.length !== CHALLENGE_BYTES) {
    throw new Error(`the challenge is ${CHALLENGE_BYTES} bytes (the vault's KDF seed)`);
  }
  const digest = await crypto.subtle.sign("HMAC", hmacKey, challenge);
  return new Uint8Array(digest);
}

/**
 * The text of the recovery sheet: everything a person needs, decades
 * from now, to recognize what the sheet opens and to re-import the key.
 * `secretHex` is the only copy that will ever exist in text form.
 */
export function sheetText(vaultName, secretHex, created) {
  const when = new Date(created).toISOString().slice(0, 10);
  return [
    "passlane recovery sheet",
    "",
    `Vault: ${vaultName}`,
    `Created: ${when}`,
    "",
    "The key this sheet recovers is held by one device. If that device",
    "is lost, this sheet is the only way in: with it,",
    "  passlane hwkey remove --secret",
    "removes the factor and the vault opens on the master password.",
    "",
    "Secret:",
    formatSecret(secretHex),
    "",
    "Keep this sheet offline. Anyone who reads it can help open the vault.",
  ].join("\n");
}

/** The secret in readable groups: `abcd 1234 …`, ten groups of four. */
export function formatSecret(secretHex) {
  return (secretHex.match(/.{4}/g) ?? []).join(" ");
}

/**
 * What {@link formatSecret} (and freer typing) prints, back to raw hex:
 * whitespace, colons and dashes are dropped, upper case is folded. The
 * result is exactly 40 hex characters or this throws.
 */
export function parseSheetSecret(text) {
  const cleaned = text.replace(/[\s:-]/g, "").toLowerCase();
  if (!/^[0-9a-f]+$/.test(cleaned)) {
    throw new Error("the secret is hex characters only");
  }
  if (cleaned.length !== SECRET_BYTES * 2) {
    throw new Error(`the secret is ${SECRET_BYTES * 2} hex characters, got ${cleaned.length}`);
  }
  return cleaned;
}

/**
 * Verify the owner really has a copy of the sheet: they typed its secret
 * back. Both the typed value and the held key sign the same fresh probe
 * and the digests must match — so the held secret is never compared as
 * text (it cannot be: it is not extractable) and a wrong copy fails.
 */
export async function verifySheetReadBack(heldKey, typedText) {
  const typedHex = parseSheetSecret(typedText);
  const typedKey = await importSecret(
    new Uint8Array(typedHex.match(/.{2}/g).map((b) => parseInt(b, 16))),
  );
  const probe = randomBytes(32);
  const [held, typed] = await Promise.all([
    crypto.subtle.sign("HMAC", heldKey, probe),
    crypto.subtle.sign("HMAC", typedKey, probe),
  ]);
  return timingSafeEqualStr(toHex(new Uint8Array(held)), toHex(new Uint8Array(typed)));
}

/**
 * Whether an approval-request body is one this module answers: the
 * operations that carry a challenge. A reveal is the ask flow's, not
 * ours.
 */
export function isPhoneKeyOperation(operation) {
  return ["unlock", "save", "enroll_key"].includes(operation?.kind);
}

/**
 * The human description of what answering a request does, for the
 * approval card. Shared with approve.js's describe() for these kinds.
 */
export function describeOperation(operation, vaultName) {
  switch (operation?.kind) {
    case "unlock":
      return `Supply the challenge-response that opens vault '${vaultName}'`;
    case "save":
      return `Supply the challenge-response for saving vault '${vaultName}'`;
    case "enroll_key":
      return `Create this device's key for vault '${vaultName}'`;
    default:
      throw new Error(`not a phone-held-key operation: ${operation?.kind}`);
  }
}

/** A vault's key record as it lives in the approver record. `id`
 *  identifies the generation: transitions bind to it, so a key created
 *  in another tab is never promoted or dropped by a decision made about
 *  this one. */
export function newKeyRecord(vaultId, vaultName, hmacKey, now = Date.now()) {
  return {
    vault: vaultId,
    vaultName,
    key: hmacKey,
    id: toHex(randomBytes(8)),
    createdAt: now,
    /// Set once the sheet was read back; until then the key answers
    /// nothing and the next enrollment may replace it.
    sheetConfirmedAt: null,
  };
}

// -- the outstanding-enrollment lifecycle -------------------------------------
//
// An enrollment creates a key and must be able to answer with it from the
// moment its sheet is confirmed — but the vault keeps opening with the old
// key until the enrollment completes. So each enrollment's key is kept as
// an *outstanding generation* beside the held one, and the rules that
// move them are:
//
//  - the first enrollment's answer promotes its key (passlane#89: that
//    answer re-keys the vault — the request's challenge is the seed the
//    write uses — and no key was held before it, so the write is the
//    only one that can have landed);
//  - an enrollment answered while a key is already held stays
//    outstanding: the write it authorizes can still be lost (a
//    concurrent enrollment's write won, or the CLI refused to save over
//    a replaced file), so the proof is the first unlock — one whose
//    challenge is the enrollment's own promotes the generation (that
//    seed is only on the file the enrollment's write left); any other
//    request answers with the held key.
//
// Nothing else ever removes an outstanding generation — and promotion
// itself is guarded and non-destructive. Guarded: a request carrying an
// older seed was necessarily minted before any request carrying the
// newer seed, so only a request minted *after* whatever promoted the
// held key may depose it — a delayed approval of an old request
// answers with its own generation (scoped to the seed it names, refused
// by a CLI whose file has moved on) but cannot poison the held slot
// with an obsolete key. Non-destructive: the deposed working key is
// demoted to outstanding, where its own enrollment challenge re-promotes
// it when a file carries that seed again. A request the held key
// answers proves nothing about them — its own write may land moments
// later, and a stale unlock minted before a removal and a re-enrollment
// can still be approved after them — so the old "held-key unlock drops
// the staged key" cleanup would destroy working replacements. A
// generation whose write never landed is inert instead: its challenge
// is a seed no file carries, so no request ever matches it, and it
// costs only the bytes of its record. Staging appends for the same
// reason: two tabs' enrollments answered out of order must both survive
// to their own proofs, and displacing one would void the response it
// already computed. Every enrollment challenge is write-bound (the app
// has never been released, so no pre-#89 CLI's standing-seed
// enrollments exist), so an aborted ceremony — a declined replacement,
// a failed read-back, a cancelled passkey — never destroys a working
// factor, and neither does a losing, a displaced, or a deposed one:
// the held key answers until an unlock's challenge proves another
// write landed.

/** The outstanding enrollment generations for one vault, oldest first.
 *  A record written before the list shape carried at most one —
 *  normalized here. */
export function stagedKeys(record, vaultId) {
  const raw = record?.staged?.[vaultId];
  if (Array.isArray(raw)) return raw;
  return raw ? [raw] : [];
}

/** The vault's held key, if any (`keys`, not `staged`). */
export function heldKeyOf(record, vaultId) {
  return record?.keys?.[vaultId] ?? null;
}

/** The record's `staged` map with one vault's generation list replaced
 *  (an emptied list removes the entry). */
function withStagedList(record, vaultId, list) {
  const staged = { ...(record.staged ?? {}) };
  if (list.length) staged[vaultId] = list;
  else delete staged[vaultId];
  return staged;
}

/** Stage a freshly created, sheet-confirmed key as an outstanding
 *  generation for the vault. Appending — never displacing — is the
 *  point: another tab's enrollment answered between this one's staging
 *  and its seal must not erase this key (its response is already
 *  computed and about to be released), and this one's staging must not
 *  erase that other's either; each generation is settled only by its
 *  own proof. Pure: returns the next record. */
export function stageKey(record, vaultId, keyRecord) {
  return {
    ...record,
    staged: { ...(record.staged ?? {}), [vaultId]: [...stagedKeys(record, vaultId), keyRecord] },
  };
}

/** Promote one outstanding generation to the vault's held key: the
 *  request that answered with it proved its write — an unlock whose
 *  challenge is the key's own enrollment challenge, or the first
 *  enrollment's answer when no key was held. `requestTs` is that
 *  request's mint timestamp in unix seconds (the envelope header's
 *  `ts`), stamped as the key's `provenBy`: a promotion may depose a
 *  held key only when this request is newer than whatever promoted the
 *  held key — a request carrying an older seed was necessarily minted
 *  before any request carrying the newer seed, so a stale approval
 *  never poisons the held slot with an obsolete generation (the deposed
 *  key is kept either way, demoted into the outstanding list: its own
 *  seed re-promotes it when a file carries it again). Bound to
 *  `expectedId` — the generation the answer was computed with. Pure:
 *  returns the next record. */
export function promoteStagedKey(record, vaultId, expectedId, requestTs) {
  const list = stagedKeys(record, vaultId);
  const found = list.find((k) => k.id === expectedId);
  if (!found) return record;
  const displaced = heldKeyOf(record, vaultId);
  const rest = list.filter((k) => k.id !== expectedId);
  const promoted = { ...found, provenBy: requestTs };
  return {
    ...record,
    keys: { ...(record.keys ?? {}), [vaultId]: promoted },
    staged: withStagedList(record, vaultId, displaced ? [...rest, displaced] : rest),
  };
}

/** The first enrollment's answer promotes its outstanding key — but
 *  only while the vault holds no key: a held key means another
 *  enrollment completed first (or an older one is still working), and
 *  this answer's write may still lose to it. The key then waits for the
 *  unlock whose challenge is its own. `requestTs` is the enrollment
 *  request's mint timestamp, the promotion's `provenBy`. Bound to
 *  `expectedId` like [`promoteStagedKey`]. Pure. */
export function promoteFirstStagedKey(record, vaultId, expectedId, requestTs) {
  if (heldKeyOf(record, vaultId)) return record;
  return promoteStagedKey(record, vaultId, expectedId, requestTs);
}

/** The promotion a challenge-matching request implies, guarded against
 *  the record **as it is when the transition is applied** — inside the
 *  storage transaction, not against the page's snapshot: the passkey
 *  prompt between the decision and the persistence is human-paced, and
 *  another tab may promote a newer key in that window. The request may
 *  depose the held key only when it is newer than whatever promoted
 *  that key (`requestTs` vs the held key's `provenBy`); a guard that
 *  fails leaves everything where it is — the answer still went out
 *  (scoped to the seed it names, refused by a CLI whose file has moved
 *  on), and the generation stays outstanding for its own proof. Bound
 *  to `expectedId` like [`promoteStagedKey`]. Pure. */
export function promoteNewerStagedKey(record, vaultId, expectedId, requestTs) {
  const held = heldKeyOf(record, vaultId);
  if (held && requestTs <= (held.provenBy ?? 0)) return record;
  return promoteStagedKey(record, vaultId, expectedId, requestTs);
}

/**
 * Which key answers an unlock or save request, and whether the answer
 * promotes an outstanding generation — the lifecycle rules above, pure
 * so the node tests pin them. Enrollment requests are not answered from
 * here at all: their ceremony builds a key and stages it.
 *
 * `requestTs` is the request's mint timestamp (the envelope header's
 * `ts`). An unlock whose challenge is an outstanding generation's own
 * enrollment challenge is answered with that generation — under the
 * one-approval enrollment (passlane#89) that challenge is the KDF seed
 * the re-key write generated, so a file carrying it is the file that
 * write left. The `promote` flag this returns is decided against the
 * record as passed (the page's snapshot) and is advisory — a gate note,
 * and the hint to attempt a promotion: the authoritative mint-order
 * check happens when the transition is applied, inside the storage
 * transaction (see [`promoteNewerStagedKey`]), where another tab's
 * newer promotion during the passkey wait is visible. Anything else is
 * the held key's to answer, and it proves nothing about the outstanding
 * generations, which stay exactly where they are. Returns
 * `{ key, promote }`, or `null` when this record holds nothing that
 * could answer.
 */
export function keyDecision(record, body, requestTs) {
  if (typeof requestTs !== "number") {
    throw new Error("keyDecision needs the request's mint timestamp (the envelope header's ts)");
  }
  const held = heldKeyOf(record, body.vault_id);
  if (body.operation?.kind === "unlock" && body.challenge) {
    // The generation whose write is on the file the request was minted
    // against, proven: the unlock's seed is the seed the enrollment's
    // re-key used, so the vault needs this key now — and only this
    // evidence ever promotes one.
    const found = stagedKeys(record, body.vault_id).find(
      (k) => k.enrolledChallenge === body.challenge
    );
    if (found) {
      // The snapshot-level check (the gate note and the hint to attempt
      // the promotion); the authoritative mint-order check happens when
      // the transition is applied, inside the storage transaction.
      const promote = !held || requestTs > (held.provenBy ?? 0);
      return { key: found, promote };
    }
  }
  if (!held) return null;
  return { key: held, promote: false };
}

/**
 * The answer an approval envelope may carry: only an Allow carries one.
 * A Deny must never leak an unlock factor that happened to be computed
 * before the decision — the requesting computer can decrypt whatever the
 * body carries, denial or not.
 */
export function answerForDecision(decision, answerHex) {
  return decision === "allow" ? answerHex ?? null : null;
}

/**
 * The note about what the sheet is, shown beside the read-back. Kept
 * here so the node tests can check the wording says the one thing that
 * matters: a copy on the same screen does not count.
 */
export function sheetInstructions() {
  return [
    "Print this sheet, or write the secret down — a copy on this same screen",
    "does not count: the point is that the key survives losing this device.",
    "Then confirm it by typing the secret back from your copy.",
  ].join(" ");
}

/**
 * Wipe raw secret bytes after the sheet has been shown. JavaScript
 * cannot guarantee memory erasure; this is the best a page can do, and
 * it is why the secret exists as bytes only for the sheet, never
 * afterwards.
 */
export function wipe(bytes) {
  bytes.fill(0);
}
