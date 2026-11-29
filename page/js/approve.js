// The approval page: show what the CLI asked, let the human decide, and
// produce the signed, encrypted reply to paste back into the terminal.
//
// Fragment: #<envelope base64url> — the request travels entirely in the
// fragment; the page host never receives it (SPEC §1/§6).
//
// The request is HPKE-sealed to the page's pinned ECDH key (routed by the
// header's rkid); the reply is sealed back to the CLI's key and signed
// with a WebAuthn assertion over the reply envelope's transcript
// (signature kind 2, SPEC §3) — the passkey is the human-present factor,
// the ECDH key the confidentiality, and enrollment bound the two.

import {
  MSG,
  attachAssertion,
  assertionToJson,
  buildApprovalResponse,
  parseEnvelopeB64Url,
} from "./envelope.js";
import { hpkeOpen, hpkeSeal, kid } from "./hpke.js";
import { getApprover, heldKey, mutateApprover } from "./keystore.js";
import { ecdsaDerToRaw, fromUtf8, nowSeconds, toBase64Url, toHex } from "./lib.js";
import {
  answerForDecision,
  computeResponse,
  describeOperation,
  generateSecret,
  importSecret,
  isPhoneKeyOperation,
  keyDecision,
  newKeyRecord,
  promoteFirstStagedKey,
  promoteNewerStagedKey,
  sheetInstructions,
  sheetText,
  stageKey,
  verifySheetReadBack,
  wipe,
} from "./phonekey.js";

const $ = (id) => document.getElementById(id);

/**
 * The maximum device clock skew the CLI's freshness rules tolerate
 * (SPEC §4; the Rust `Policy` default `max_clock_skew_secs`). Observed
 * phone/Mac skew in the field: 20–40 s.
 */
export const MAX_CLOCK_SKEW_SECS = 120;

/**
 * The decision window of a request as this device's clock sees it
 * (SPEC §4, passlane#73): the CLI honors an answer whose authenticated
 * `ts` falls inside the request's skew-extended window — inclusively on
 * both ends, exactly like the Rust `Policy::validate_reply`:
 * `header.ts - skew ≤ decision ≤ header.exp + skew`. The decision time
 * is *this device's* clock at the moment of deciding, so Approve stays
 * usable a skew-window past the displayed expiry (and a skew-window
 * before the request seems to have existed, for a clock running behind).
 * Redemption at the terminal is bounded separately, by the request's
 * total lifetime. Pure, so the node tests cover the wiring.
 */
export function decisionWindow(header, now) {
  const from = header.ts - MAX_CLOCK_SKEW_SECS;
  const to = header.exp + MAX_CLOCK_SKEW_SECS;
  const decidable = from <= now && now <= to;
  const secondsLeft = decidable ? Math.max(0, to - now) : 0;
  const label = decidable
    ? now < header.exp
      ? `expires in ${Math.max(0, header.exp - now)}s (link transport — no proximity signal)`
      : `past expiry — an answer made now still counts within clock skew (${secondsLeft}s left); the terminal accepts it late`
    : "EXPIRED — re-run the command to emit a fresh request";
  return { decidable, secondsLeft, label };
}

/**
 * When a response to this request can no longer be redeemed: the request's
 * total-lifetime bound — creation plus two of its TTLs (SPEC §4,
 * passlane#73), the mirror of the Rust `Policy::redemption_deadline`.
 * A decision made in time stays redeemable until then, however long the
 * relay round trip took.
 */
export function redemptionDeadline(header) {
  return header.ts + 2 * (header.exp - header.ts);
}

/**
 * Verify the request envelope's sender signature (SPEC §3: ECDSA P-256
 * over the transcript). HPKE base mode encrypts but does not authenticate
 * the sender, so the page must check this before showing anything
 * actionable: only the CLI whose verifying key was pinned at enrollment
 * can have produced the request. A forged envelope (sealed to the page's
 * public key with a doctored body) fails here.
 */
export async function verifySenderSignature(envelope, cliSigPubSec1) {
  if (envelope.sigKind !== 1) {
    throw new Error(`unexpected signature kind ${envelope.sigKind}; CLI requests are ECDSA-signed`);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    cliSigPubSec1,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    ecdsaDerToRaw(envelope.sig),
    envelope.transcript,
  );
  if (!ok) {
    throw new Error("the request is not signed by the CLI key enrolled on this device");
  }
}

/** Describe the operation for the approval card. */
export function describeBody(body) {
  if (body.type !== "approval_request") throw new Error(`not an approval request: ${body.type}`);
  const op =
    body.operation.kind === "reveal"
      ? `Reveal the ${body.operation.field} of '${body.operation.entry}'`
      : describeOperation(body.operation, body.vault_name);
  const scope =
    body.scope.kind === "once" ? "single approval" : `reusable for ${body.scope.seconds}s`;
  return { op, scope, requester: body.requester, vault: body.vault_name };
}

/** The first eight hex of a request id — enough to tell two apart. */
export function shortRid(rid) {
  return `${String(rid ?? "").slice(0, 8)}…`;
}

/**
 * The label that ties a produced response to the request it answers
 * (passlane#72): purpose + short request id. When two approvals follow
 * each other (an enrollment's create-then-save), "the latest thing on
 * my phone screen" stops being a trap: each response says which
 * request it belongs to, matching the id the terminal's prompt and
 * rejection messages name.
 */
export function responseLabel(body, rid) {
  const kind = body?.operation?.kind;
  const purpose =
    kind === "unlock"
      ? `OPEN vault '${body.vault_name}'`
      : kind === "save"
        ? `SAVE vault '${body.vault_name}'`
        : kind === "enroll_key"
          ? `CREATE the key for vault '${body.vault_name}'`
          : kind === "reveal"
            ? `REVEAL ${body.operation.field} of '${body.operation.entry}'`
            : String(kind);
  return `answers: ${purpose} · ${shortRid(rid)}`;
}

/**
 * What the label becomes once the request's redemption window lapses:
 * the blob is dead — the CLI refuses to redeem it — and the person
 * holding the phone should know before walking it to a terminal that
 * can no longer accept it.
 */
export function expiredResponseLabel(label) {
  return `EXPIRED — ${label} (no longer redeemable; the computer must emit a fresh request)`;
}

/**
 * Run `expire` when the request's clock runs out. Pure scheduling: the
 * timer is injected so the node tests can fire it deterministically.
 * `nowSeconds` may be fractional — flooring it to whole seconds would
 * let the visual expiry lag the true deadline by up to a second, past
 * the point where the CLI already refuses the blob — so the remaining
 * milliseconds are computed from the (possibly fractional) timestamps
 * and rounded up: never early, at most a millisecond late.
 */
export function scheduleResponseExpiry(expSeconds, nowSeconds, expire, timer = setTimeout) {
  const ms = Math.ceil(expSeconds * 1000 - nowSeconds * 1000);
  if (ms <= 0) {
    expire();
    return null;
  }
  return timer(expire, ms);
}

/**
 * The response label element for `#response-wrap`, created when absent.
 * The page deploys versionlessly, file by file (page/deploy.md): this
 * script can briefly run against cached HTML that predates the label
 * (passlane#72). Creating it keeps the produced response labeled — and
 * keeps the expiry callback alive — instead of throwing after the
 * response is already shown. `null` only when even `#response-wrap` is
 * missing, in which case nothing was produced to label.
 */
export function ensureResponseLabel(doc = document) {
  let el = doc.getElementById("response-label");
  if (!el) {
    el = doc.createElement("p");
    el.id = "response-label";
    el.className = "note";
    const wrap = doc.getElementById("response-wrap");
    if (!wrap) return null;
    wrap.prepend(el);
  }
  return el;
}


/**
 * The challenge of a phone-held-key request, as bytes — or null when the
 * request carries none (then this device cannot answer it usefully).
 */
export function challengeBytes(body) {
  const hex = body.challenge;
  if (!hex || !/^[0-9a-f]{64}$/.test(hex)) return null;
  return new Uint8Array(hex.match(/.{2}/g).map((b) => parseInt(b, 16)));
}

/**
 * What the approval card should do with a phone-held-key request:
 * whether Approve is possible at all, and the note that says why. Pure,
 * so the node tests cover the wiring decisions (the ceremony itself is
 * phonekey.js's, also tested).
 */
export function phoneKeyGate(record, body, requestTs) {
  const which = keyDecision(record, body, requestTs);
  const challenge = challengeBytes(body);
  if (body.operation.kind === "enroll_key") {
    return {
      canApprove: true,
      replacing: heldKey(record, body.vault_id) !== null,
      note:
        "This creates the key for the vault on this device and answers with it. " +
        "The recovery sheet is shown first; the request is only answered once its " +
        "secret has been typed back from a copy of the sheet.",
    };
  }
  if (!which) {
    return {
      canApprove: false,
      replacing: false,
      note:
        `This device holds no key for vault '${body.vault_name}' — it cannot answer. ` +
        "(Enroll one with 'passlane hwkey add --phone' on the computer; denying " +
        "records the refusal.)",
    };
  }
  if (!challenge) {
    return {
      canApprove: false,
      replacing: false,
      note: "The request carries no challenge to answer; it cannot open anything. Deny it.",
    };
  }
  return {
    canApprove: true,
    replacing: false,
    note: which.promote
      ? `Answered with the key this device just created for vault '${body.vault_name}' — ` +
          "this approval completes its enrollment."
      : `Answered with the key this device holds for vault '${body.vault_name}'.`,
  };
}

/**
 * Build the page's decision envelope and assert it with the passkey.
 * For unlock, save and enrollment requests, `answerHex` (the HMAC-SHA1 of
 * the challenge) rides encrypted inside the body — but only for an
 * Allow: a Deny never carries one, so an answer computed before the
 * decision cannot leak through a denial (the requesting computer can
 * decrypt the body whatever the decision says). The body is sealed
 * before the assertion is made, and it leaves this page only together
 * with a valid passkey assertion over it.
 */
export async function respond({ envelope, record, decision, reason, assert, answerHex }) {
  const myKid = record.rkid;
  const cliKid = await kid("enc", record.cliPublicSec1);
  const built = await buildApprovalResponse({
    rid: envelope.header.rid,
    senderKid: myKid,
    recipientKid: cliKid,
    decision:
      decision === "allow"
        ? "Allow"
        : { Deny: reason ? { reason } : {} },
    scope: { kind: "once" },
    response: answerForDecision(decision, answerHex),
    recipientPublicSec1: record.cliPublicSec1,
    seal: hpkeSeal,
    now: nowSeconds(),
  });

  // The passkey signs the transcript challenge: user presence is the
  // approval itself.
  const assertionResponse = await assert(record.credentialId, built.challenge);
  const assertionJson = assertionToJson({
    authenticator_data: toBase64Url(new Uint8Array(assertionResponse.authenticatorData)),
    client_data_json: toBase64Url(new Uint8Array(assertionResponse.clientDataJSON)),
    signature: toBase64Url(new Uint8Array(assertionResponse.signature)),
  });
  const finalBytes = attachAssertion(built.transcript, assertionJson);
  return toBase64Url(finalBytes);
}

// -- page wiring --------------------------------------------------------------

async function assertWithPasskey(credentialId, challenge) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: fromChallenge(challenge),
      allowCredentials: [{ type: "public-key", id: credentialId }],
      userVerification: "preferred",
    },
  });
  if (!assertion) throw new Error("no assertion was produced (the approval needs the passkey)");
  return assertion.response;
}

/** The transcript challenge string is base64url; WebAuthn wants raw bytes. */
function fromChallenge(challengeB64Url) {
  // Local decode avoids importing a base64url decoder for one call.
  const binary = atob(challengeB64Url.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function askConfirm(question) {
  return confirm(question);
}

/** Show the recovery sheet (its text is the only place the secret lives). */
function showSheet(text, instructions) {
  const sheet = $("sheet");
  sheet.querySelector("pre").textContent = text;
  sheet.querySelector(".instructions").textContent = instructions;
  sheet.hidden = false;
}

function hideSheet() {
  const sheet = $("sheet");
  sheet.querySelector("pre").textContent = "";
  sheet.hidden = true;
}

/**
 * The sheet's own step: it stays visible — and printable — until its
 * owner says a copy exists away from this screen. A native confirm()
 * would block the very printing it asks about.
 */
function waitSheetSaved() {
  return new Promise((resolve) => {
    const sheet = $("sheet");
    const done = document.createElement("button");
    done.textContent = "I saved the sheet — continue";
    const cancel = document.createElement("button");
    cancel.textContent = "Cancel";
    const finish = (saved) => {
      done.remove();
      cancel.remove();
      resolve(saved);
    };
    done.onclick = () => finish(true);
    cancel.onclick = () => finish(false);
    sheet.append(done, cancel);
    done.focus();
  });
}

/**
 * The read-back: the secret typed from a copy of the sheet. The sheet is
 * hidden by then, so what is typed can only come from the copy.
 */
function readSheetSecret() {
  const wrap = $("sheet-readback");
  wrap.hidden = false;
  return new Promise((resolve) => {
    const input = wrap.querySelector("input");
    const done = () => {
      wrap.hidden = true;
      const value = input.value;
      input.value = "";
      resolve(value);
    };
    wrap.querySelector("button").onclick = done;
    input.onkeydown = (e) => {
      if (e.key === "Enter") done();
    };
    input.focus();
  });
}

async function main() {
  const fragment = decodeURIComponent(location.hash.replace(/^#/, ""));
  if (!fragment) {
    $("status").textContent =
      "Nothing to approve: open this page through the link passlane printed (the request rides the link's #fragment).";
    return;
  }
  let envelope;
  try {
    envelope = parseEnvelopeB64Url(fragment);
  } catch (e) {
    $("status").textContent = `The link does not carry a valid request envelope: ${e.message}`;
    return;
  }

  const record = await getApprover(envelope.header.rkid);
  if (!record) {
    $("status").textContent =
      `This device holds no key for request recipient '${envelope.header.rkid}'. ` +
      "Approving needs the device and browser profile that enrolled (passlane approvals enroll).";
    return;
  }

  let plaintext;
  try {
    plaintext = await hpkeOpen(
      envelope.enc,
      record.encPrivate,
      record.encPub,
      MSG.APPROVAL_REQUEST,
      envelope.aad,
      envelope.ct,
    );
  } catch {
    $("status").textContent =
      "Could not decrypt the request with the enrolled key — it was not sealed to this device's key.";
    return;
  }

  // Authenticate the sender before treating the (decrypted) body as
  // actionable: the signature binds the displayed operation to the CLI
  // that signed the exact envelope bytes.
  try {
    await verifySenderSignature(envelope, record.cliSigPubSec1);
  } catch (e) {
    $("status").textContent =
      `Refused: ${e.message}. Do not approve a request that fails this check.`;
    return;
  }
  // Display identity: the sender key id must match the enrolled CLI.
  const expectedSkid = await kid("enc", record.cliPublicSec1);
  if (envelope.header.skid !== expectedSkid) {
    $("status").textContent =
      `Refused: the request claims sender '${envelope.header.skid}' but the enrolled ` +
      `CLI is '${expectedSkid}'.`;
    return;
  }

  const body = JSON.parse(fromUtf8(plaintext));
  const view = describeBody(body);
  const phoneKeyRequest = isPhoneKeyOperation(body.operation);

  // The countdown follows the decision window (SPEC §4): the request's
  // expiry bounds the *decision*, with a clock-skew grace on top —
  // redemption at the terminal is allowed to run later still. It is
  // refreshed while the page stays open, so the grace message and the
  // closed window appear when they actually happen.
  const refreshWindow = () => {
    const w = decisionWindow(envelope.header, nowSeconds());
    $("expires").textContent = w.label;
    if (!w.decidable) {
      $("approve").disabled = true;
      $("deny").disabled = true;
      clearInterval(ticker);
    }
  };
  const ticker = setInterval(refreshWindow, 1000);

  $("request").hidden = false;
  $("op").textContent = view.op;
  $("vault").textContent = view.vault;
  $("requester").textContent = view.requester;
  $("scope").textContent = view.scope;
  refreshWindow();

  // A phone-held-key request is answered with the HMAC of its challenge
  // under the key this device holds for that vault. Everything the answer
  // needs is prepared before any button works: without a held key (or
  // without a challenge) there is nothing to approve.
  if (phoneKeyRequest) {
    const gate = phoneKeyGate(record, body, envelope.header.ts);
    const note = document.createElement("p");
    note.className = "note";
    note.textContent = gate.note;
    $("request").appendChild(note);
    if (!gate.canApprove) $("approve").disabled = true;
  }

  /**
   * Enrollment's gate: create the key, show the recovery sheet, and only
   * prepare the answer once the sheet's secret has been typed back from
   * a copy. The key is *staged* beside any held one — an aborted
   * ceremony must not destroy a working factor — and the caller
   * promotes it when this decision is sealed (passlane#89: the
   * enrollment's own answer re-keys the vault, so it is the enrollment's
   * last step). Returns the answer hex with the key record it staged,
   * or null when the ceremony stopped itself (the caller stops with it:
   * nothing was answered).
   */
  const runEnrollment = async () => {
    if (heldKey(record, body.vault_id)) {
      const replace = await askConfirm(
        `This device already holds a key for vault '${body.vault_name}'. Replace it? ` +
          "The old key stops working when the enrollment completes; its recovery sheet is the only copy left.",
      );
      if (!replace) {
        $("status").textContent = "Enrollment cancelled; nothing changed.";
        $("approve").disabled = false;
        $("deny").disabled = false;
        return null;
      }
    }
    const secret = generateSecret();
    const secretHex = toHex(secret);
    const hmacKey = await importSecret(secret);
    showSheet(sheetText(body.vault_name, secretHex, Date.now()), sheetInstructions());
    // The sheet's own step: it stays on screen — printable — until its
    // owner says a copy exists away from it, and only then hides. The
    // read-back input never shares a screen with the secret it asks for.
    const saved = await waitSheetSaved();
    hideSheet();
    if (!saved) {
      $("status").textContent =
        "Enrollment cancelled before the sheet was saved; nothing was created. " +
        "Approve to start again, or deny the request.";
      $("approve").disabled = false;
      $("deny").disabled = false;
      return null;
    }
    const readBack = await readSheetSecret();
    // The raw bytes have served their one purpose: the sheet. They do
    // not exist from here on.
    wipe(secret);
    if (!(await verifySheetReadBack(hmacKey, readBack))) {
      $("status").textContent =
        "That does not match the sheet's secret. Nothing was created; try again " +
        "(Approve) or deny the request.";
      $("approve").disabled = false;
      $("deny").disabled = false;
      return null;
    }
    const keyRecord = newKeyRecord(body.vault_id, body.vault_name, hmacKey);
    keyRecord.sheetConfirmedAt = Date.now();
    // The challenge this answer was computed for — the seed the
    // enrollment's re-key write uses (passlane#89). It is what proves a
    // later unlock belongs to that write: a vault whose file carries
    // this seed is the file the enrollment left.
    keyRecord.enrolledChallenge = challengeBytes(body) ? body.challenge : null;
    // Stage it — inside one transaction, against the record as it is on
    // disk now: another tab's enrollment may have completed meanwhile,
    // and its key must survive this one's.
    await mutateApprover(record.rkid, (current) => stageKey(current, body.vault_id, keyRecord));
    return {
      answerHex: toHex(await computeResponse(hmacKey, challengeBytes(body))),
      keyRecord,
    };
  };

  const decide = async (decision, reason) => {
    // Recheck the clock at decision time: the decision must fall inside
    // the request's skew-extended window (SPEC §4) — the CLI judges the
    // answer by this timestamp, not by when the paste lands at the
    // terminal.
    const window = decisionWindow(envelope.header, nowSeconds());
    if (!window.decidable) {
      $("approve").disabled = true;
      $("deny").disabled = true;
      $("status").textContent =
        "The request expired while this page was open (beyond what clock skew can cover); " +
          "nothing was answered. Re-run the command to emit a fresh request.";
      return;
    }
    // An answer exists only for an Allow, and only from here on in this
    // function — a Deny cannot carry one (see respond()).
    let answerHex = null;
    let pendingTransition = null;
    try {
      $("approve").disabled = true;
      $("deny").disabled = true;
      if (decision === "allow" && body.operation.kind === "enroll_key") {
        $("status").textContent = "Waiting for the recovery sheet to be confirmed…";
        const enrolled = await runEnrollment();
        if (enrolled == null) {
          // The ceremony stopped itself and re-enabled the buttons;
          // nothing was answered, so nothing leaves this page.
          return;
        }
        answerHex = enrolled.answerHex;
        // This answer re-keyed the vault (passlane#89: the request's
        // challenge is the seed that write uses, and no save approval
        // follows), so it is the enrollment's last step — but it
        // promotes the key only while the vault holds no key. A held key
        // means another enrollment is in play: this answer's write can
        // still lose to it (the CLI refuses to save over a changed
        // file), and then the held key must keep answering. The proof
        // either way is the first unlock: one whose challenge is this
        // enrollment's own promotes the key; any other leaves it
        // outstanding, inert until its challenge appears on a file.
        pendingTransition = {
          key: enrolled.keyRecord,
          promote: true,
          onlyWhenVacant: true,
        };
      } else if (decision === "allow" && phoneKeyRequest) {
        const which = keyDecision(record, body, envelope.header.ts);
        if (which) {
          answerHex = toHex(await computeResponse(which.key.key, challengeBytes(body)));
          // The promotion this answer implies is persisted only after
          // the assertion succeeds (below), and bound to the exact key
          // generation the answer was computed with — a cancelled
          // passkey prompt changes nothing, and a generation another
          // tab staged in between is never moved by this decision.
          pendingTransition = which;
        }
      }
      $("status").textContent = "Confirm with the passkey…";
      const blob = await respond({
        envelope,
        record,
        decision,
        reason,
        assert: assertWithPasskey,
        answerHex,
      });
      // The envelope's ts was stamped when this decision started; the
      // human-present authorization has only just completed, and a
      // passkey prompt left open can outlast the window. An
      // authorization that closed the decision window is not an
      // in-time decision: discard the response before it leaves this
      // page or any key transition is committed.
      if (!decisionWindow(envelope.header, nowSeconds()).decidable) {
        $("approve").disabled = true;
        $("deny").disabled = true;
        $("status").textContent =
          "The request's decision window closed while the passkey prompt was open; " +
            "nothing was answered. Re-run the command to emit a fresh request.";
        return;
      }
      if (pendingTransition) {
        await mutateApprover(record.rkid, (current) => {
          if (!pendingTransition.promote) return current;
          // The guards run here, against the record as it is on disk
          // now: the passkey prompt above was human-paced, and another
          // tab may have promoted a newer key during it. The vacancy
          // check (a first enrollment promotes only a keyless vault)
          // and the mint-order check (a challenge-matching request
          // deposes only what an older request promoted) both see the
          // other tab's promotion — the page's snapshot never does.
          return pendingTransition.onlyWhenVacant
            ? promoteFirstStagedKey(
                current,
                body.vault_id,
                pendingTransition.key.id,
                envelope.header.ts
              )
            : promoteNewerStagedKey(
                current,
                body.vault_id,
                pendingTransition.key.id,
                envelope.header.ts
              );
        });
      }
      $("response").value = blob;
      $("response-wrap").hidden = false;
      // Auto-selected the moment it appears: the long-press → Copy
      // fallback (the path that reliably reaches Universal Clipboard)
      // is one gesture shorter (passlane#76).
      $("response")?.select?.();
      // An answer exists: the countdown has nothing left to track.
      clearInterval(ticker);
      // Label the response with the request it answers, and let it age
      // with that request: an in-time decision is redeemed until the
      // request's total-lifetime bound — creation + 2 × its TTL (SPEC
      // §4, passlane#73) — so that, not the request's expiry, is when
      // the blob is dead and must stop looking current (passlane#72).
      // The label element is created when cached HTML predates it, so
      // labeling and expiry never depend on the markup landing first.
      const labelEl = ensureResponseLabel();
      const label = responseLabel(body, envelope.header.rid);
      if (labelEl) labelEl.textContent = label;
      // Date.now()/1000, not the flooring nowSeconds(): a fractional
      // "now" keeps the deadline honest to the millisecond. Approver
      // clock skew makes this cosmetic by at most the skew window.
      scheduleResponseExpiry(redemptionDeadline(envelope.header), Date.now() / 1000, () => {
        const wrap = $("response-wrap");
        if (wrap) wrap.classList.add("expired");
        if (labelEl) labelEl.textContent = expiredResponseLabel(label);
        for (const id of ["copy", "share"]) {
          const button = $(id);
          if (button) button.disabled = true;
        }
        // The copy feedback ("paste it on the Mac…") must not outlive
        // the blob it promised.
        const note = $("copy-note");
        if (note) note.textContent = "";
      });
      $("status").textContent =
        decision === "allow"
          ? body.operation.kind === "enroll_key"
            ? "Key created and the request approved. Paste the response into the terminal — the computer re-keys the vault with it."
            : "Approved. Paste the response into the terminal (Universal Clipboard or copy) and re-run the command."
          : "Denied. Paste the response into the terminal to record the refusal.";
    } catch (e) {
      $("status").textContent = `Could not answer: ${e.message}`;
      $("approve").disabled = false;
      $("deny").disabled = false;
    }
  };

  $("approve").addEventListener("click", () => decide("allow"));
  $("deny").addEventListener("click", () => decide("deny", $("reason").value || undefined));
}

// Node (the test harness) has no DOM: run only in a browser context.
if (typeof document !== "undefined") main();
