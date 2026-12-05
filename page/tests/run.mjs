#!/usr/bin/env node
// The page's test runner: executes js/tests.js (the wasm-free protocol
// layer — codecs, CBOR, DHKEM/HPKE composition, envelope framing) against
// the crate's committed vectors, node's WebCrypto standing in for the
// browser's. With --write-fixture it also seals a WebAuthn-signed approval
// response (a WebCrypto ECDSA key standing in for the passkey) and writes
// tests/fixtures/page-response-v1.json, which the CLI's Rust integration
// test opens and verifies with passlane-approval — the JS↔Rust leg of the
// end-to-end proof.
//
// Usage:
//   node tests/run.mjs                 # run the suite
//   node tests/run.mjs --write-fixture # also regenerate the Rust fixture

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const page = dirname(here);
const root = dirname(page);

const vectors = JSON.parse(
  readFileSync(join(root, "crates", "passlane-approval", "vectors", "v1.json"), "utf8"),
);

const { runTests, setVectors, mockedApprovalResponse } = await import(
  join(page, "js", "tests.js")
);
setVectors(vectors);
const { passed, failed, results } = await runTests();

// DOM-level wiring tests (node-only; see tests/dom.mjs).
const dom = await import(join(here, "dom.mjs"));
const domOut = await dom.runDomTests();
for (const r of domOut.results) {
  if (r.ok) console.log(`ok   ${r.name}`);
  else console.log(`FAIL ${r.name}\n     ${r.error}`);
}

for (const r of results) {
  if (r.ok) console.log(`ok   ${r.name}`);
  else console.log(`FAIL ${r.name}\n     ${r.error}`);
}
console.log(`\n${passed + domOut.passed} passed, ${failed + domOut.failed} failed`);

if (process.argv.includes("--write-fixture")) {
  const request = vectors.cases.find((c) => c.name === "approval_request_unlock");
  const response = vectors.cases.find((c) => c.name === "approval_response_with_secret");
  const cliKeys = request.sender; // the CLI ("macbook-pro") keys
  const pageKeys = response.sender; // the approver ("anssi-iphone") keys
  const cliPublic = request.sender_pin.enc_pub;
  const pagePublic = response.sender_pin.enc_pub;
  const rid = "d13451de7160efa2b23076fd782de967"; // the unlock request's rid (case 1)
  const now = 1_760_000_050;

  const out = await mockedApprovalResponse({
    pagePrivateScalarHex: pageKeys.enc_secret,
    pagePublicSec1: hexToBytes(pagePublic),
    cliPublicSec1: hexToBytes(cliPublic),
    rid,
    decision: "Allow",
    origin: "https://approve.passlane.test",
    rpId: "approve.passlane.test",
    now,
    nonceHex: "ea9f11f8dfb0ca08a8810f9ea39c3a6a",
  });

  const fixture = {
    note: "Produced by page/tests/run.mjs --write-fixture (page/js logic, node WebCrypto). The Rust test opens this envelope with passlane-approval: the JS page side and the Rust CLI side speak the same protocol.",
    version: 1,
    now,
    rid,
    envelope_base64url: out.envelopeBase64Url,
    recipient: cliKeys,
    sender_pin: {
      label: "approval-page",
      enc_pub: pagePublic,
      sig_pub: out.passkeyPublicSec1Hex,
      paired_at: now,
      webauthn: { rp_id: "approve.passlane.test", origin: "https://approve.passlane.test" },
    },
    expected_body: out.body,
  };
  const fixtureDir = join(here, "fixtures");
  mkdirSync(fixtureDir, { recursive: true });
  const fixturePath = join(fixtureDir, "page-response-v1.json");
  writeFileSync(fixturePath, JSON.stringify(fixture, null, 2) + "\n");
  console.log(`fixture written: ${fixturePath}`);

  // The enrollment fixture: run the page's real ceremony (runEnrollment,
  // deterministic seams) against the vector CLI keys, so the Rust
  // verifier proves the page's binding challenge byte-for-byte.
  const { runEnrollment } = await import(join(page, "js", "enroll.js"));
  const { sha256, toBase64Url, utf8, ecdsaRawToDer, toHex } = await import(
    join(page, "js", "lib.js")
  );
  const enrollmentNonce = hexToBytes("0a0b0c0d0e0f00112223334445556667");
  const rpId = "approve.passlane.test";
  const pagePair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
  const pageEcdhPub = new Uint8Array(await crypto.subtle.exportKey("raw", pagePair.publicKey));
  const passkey = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const passkeyPub = new Uint8Array(await crypto.subtle.exportKey("raw", passkey.publicKey));
  const credentialId = new Uint8Array(8).fill(0xc0);
  const coseKey = concatU8(
    new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    passkeyPub.subarray(1, 33),
    new Uint8Array([0x22, 0x58, 0x20]),
    passkeyPub.subarray(33, 65),
  );
  const authData = concatU8(
    await sha256(utf8(rpId)),
    new Uint8Array([0x41, 0, 0, 0, 0]),
    new Uint8Array(16),
    new Uint8Array([0, credentialId.length]),
    credentialId,
    coseKey,
  );
  const text = (s) => {
    const b = utf8(s);
    return concatU8(new Uint8Array([0x60 | b.length]), b);
  };
  const attestationObject = concatU8(
    new Uint8Array([0xa3]),
    text("fmt"), text("none"),
    text("attStmt"), new Uint8Array([0xa0]),
    text("authData"),
    new Uint8Array([0x58, authData.length]),
    authData,
  );
  const { blob } = await runEnrollment(
    {
      nonce: enrollmentNonce,
      cliPublicSec1: hexToBytes(cliPublic),
      cliSigPubSec1: hexToBytes(request.sender_pin.sig_pub),
    },
    {
      noStore: true,
      generateKey: () => ({ privateNonExportable: pagePair.privateKey, publicSec1: pageEcdhPub }),
      createCredential: async () => ({
        response: { attestationObject: attestationObject.buffer.slice(0) },
      }),
      assert: async (_id, challengeBytes) => {
        const challenge = toBase64Url(new Uint8Array(challengeBytes));
        const clientDataJson = JSON.stringify({
          type: "webauthn.get",
          challenge,
          origin: `https://${rpId}`,
        });
        const raw = new Uint8Array(
          await crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            passkey.privateKey,
            concatU8(authData, await sha256(utf8(clientDataJson))),
          ),
        );
        return {
          authenticatorData: authData.buffer.slice(0),
          clientDataJSON: utf8(clientDataJson).buffer.slice(0),
          signature: ecdsaRawToDer(raw).buffer.slice(0),
        };
      },
    },
  );
  const enrollFixture = {
    note: "A page-produced enrollment blob (run.mjs --write-fixture driving page/js/enroll.js with node WebCrypto). The Rust test verifies it with the CLI's real ceremony verifier — the JS page side and the Rust CLI side derive the identical binding challenge.",
    version: 1,
    nonce_hex: "0a0b0c0d0e0f00112223334445556667",
    cli: cliKeys,
    origin: { rp_id: rpId, origin: `https://${rpId}` },
    blob,
    expected: { enc_pub: blob.enc_pub },
  };
  // The phone-held-key fixture: the page's real phonekey.js answers a
  // challenge with HMAC-SHA1 under a fixed secret, and the Rust test
  // verifies the envelope AND recomputes the answer itself — the JS↔Rust
  // leg of the phone-key proof.
  {
    const hpkeMod = await import(join(page, "js", "hpke.js"));
    const { importSecret, computeResponse } = await import(join(page, "js", "phonekey.js"));
    const { buildApprovalResponse, attachAssertion, assertionToJson } = await import(
      join(page, "js", "envelope.js")
    );
    const secretHex = "3c".repeat(20);
    const challengeHex = "2a".repeat(32);
    const bytesOf = (hex) => new Uint8Array(hex.match(/.{2}/g).map((b) => parseInt(b, 16)));
    const key = await importSecret(bytesOf(secretHex));
    const answer = await computeResponse(key, bytesOf(challengeHex));

    const rid = "d13451de7160efa2b23076fd782de967";
    const now2 = 1_760_000_050;
    const built = await buildApprovalResponse({
      rid,
      senderKid: await hpkeMod.kid("enc", bytesOf(pagePublic)),
      recipientKid: await hpkeMod.kid("enc", bytesOf(cliPublic)),
      decision: "Allow",
      scope: { kind: "once" },
      response: toHex(answer),
      recipientPublicSec1: bytesOf(cliPublic),
      seal: hpkeMod.hpkeSeal,
      now: now2,
      ttl: 300,
      nonceHex: "ea9f11f8dfb0ca08a8810f9ea39c3a6a",
    });

    // The passkey (an ECDSA WebCrypto key stands in for the authenticator,
    // exactly like the other fixtures) signs the transcript challenge.
    const rpHash = await sha256(utf8(rpId));
    const authData = concatU8(rpHash, new Uint8Array([0x01, 0, 0, 0, 0]));
    const clientDataJson = JSON.stringify({
      type: "webauthn.get",
      challenge: built.challenge,
      origin: `https://${rpId}`,
    });
    const raw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        passkey.privateKey,
        concatU8(authData, await sha256(utf8(clientDataJson))),
      ),
    );
    const finalBytes = attachAssertion(
      built.transcript,
      assertionToJson({
        authenticator_data: toBase64Url(authData),
        client_data_json: toBase64Url(utf8(clientDataJson)),
        signature: toBase64Url(ecdsaRawToDer(raw)),
      }),
    );

    const phoneFixture = {
      note: "Produced by page/tests/run.mjs --write-fixture driving page/js/phonekey.js and envelope.js with node WebCrypto. The Rust test opens the envelope with passlane-approval and recomputes HMAC-SHA1(secret, challenge) itself.",
      version: 1,
      now: now2,
      rid,
      secret_hex: secretHex,
      challenge_hex: challengeHex,
      envelope_base64url: toBase64Url(finalBytes),
      recipient: cliKeys,
      sender_pin: {
        label: "approval-page",
        enc_pub: pagePublic,
        sig_pub: toHex(passkeyPub),
        paired_at: now2,
        webauthn: { rp_id: rpId, origin: `https://${rpId}` },
      },
    };
    const phonePath = join(fixtureDir, "page-phone-key-v1.json");
    writeFileSync(phonePath, JSON.stringify(phoneFixture, null, 2) + "\n");
    console.log(`fixture written: ${phonePath}`);
  }

  const enrollPath = join(fixtureDir, "page-enrollment-v1.json");
  writeFileSync(enrollPath, JSON.stringify(enrollFixture, null, 2) + "\n");
  console.log(`fixture written: ${enrollPath}`);
}

// Pure phone-key lifecycle tests (the staged-key rules and the
// deny-carries-no-answer rule): the wiring-level flows they drive are
// exercised by the CLI's Rust integration tests against this page's
// protocol output.
{
  const pk = await import(join(page, "js", "phonekey.js"));
  const pure = [];
  const pureTest = (name, fn) => {
    try {
      fn();
      pure.push({ ok: true, name });
    } catch (e) {
      pure.push({ ok: false, name, error: String(e && e.message ? e.message : e) });
    }
  };
  const assertNotEq = (a, b, msg) => {
    if (a === b) throw new Error(`${msg ?? "values must differ"}: ${JSON.stringify(a)}`);
  };
  const assertEq = (a, b, msg) => {
    if (a !== b) throw new Error(`${msg ?? "values differ"}: ${JSON.stringify(a)} !== ${JSON.stringify(b)}`);
  };
  const assert = (cond, msg) => {
    if (!cond) throw new Error(msg ?? "assertion failed");
  };

  const VAULT = "3f7a2c9180e64b25a1d0f3c87592e641";
  const held = pk.newKeyRecord(VAULT, "work", "held-key");
  const staged = pk.newKeyRecord(VAULT, "work", "staged-key");  // must run after held for distinct ids
  if (held.id === staged.id) throw new Error("key records carry distinct generation ids");
  const save = { vault_id: VAULT, operation: { kind: "save" } };
  const unlock = { vault_id: VAULT, operation: { kind: "unlock" } };
  const NOW = 1_000_000;
  // keyDecision takes the request's mint timestamp (the envelope
  // header's ts) separately from the decrypted body.
  const decide = (record, body, ts = NOW) => pk.keyDecision(record, body, ts);

  pureTest("staging appends: outstanding generations never displace one another", () => {
    // Two tabs can each have an enrollment mid-ceremony; displacing one
    // would void the response the other is about to release. Staging
    // appends, and the generations are settled only by their own proofs.
    const record = { rkid: "k1", keys: { [VAULT]: held } };
    const withOne = pk.stageKey(record, VAULT, staged);
    assertEq(pk.heldKeyOf(withOne, VAULT), held, "the held key is unchanged");
    assertEq(pk.stagedKeys(withOne, VAULT).length, 1, "one outstanding generation");
    const other = pk.newKeyRecord(VAULT, "work", "other-tab-key");
    const withTwo = pk.stageKey(withOne, VAULT, other);
    assertEq(pk.stagedKeys(withTwo, VAULT).length, 2, "the second tab's generation is appended");
    assertEq(pk.stagedKeys(withTwo, VAULT)[0], staged, "the first survives beside it");
    assertEq(pk.heldKeyOf(withTwo, VAULT), held, "the held key still answers");
    assertEq(pk.heldKeyOf(record, VAULT), held, "pure: the input record is untouched");
    // A record from before the list shape carried at most one generation:
    // it is normalized on read.
    const legacy = { rkid: "k1", staged: { [VAULT]: staged } };
    assertEq(pk.stagedKeys(legacy, VAULT).length, 1, "a single-object record reads as a list");
    assertEq(pk.stagedKeys(legacy, VAULT)[0], staged, "carrying the same generation");
  });

  pureTest("a save is the held key's to answer, and moves nothing (passlane#89)", () => {
    // Under the one-approval enrollment there is no save approval: a
    // save's challenge is a fresh seed that proves no write, so the
    // held key answers it — and proves nothing about an outstanding
    // generation, which stays exactly where it is.
    const record = pk.stageKey({ rkid: "k1", keys: { [VAULT]: held } }, VAULT, staged);
    const which = decide(record, save);
    assertEq(which.key, held, "the held key answers the save");
    assertEq(which.promote, false, "a save promotes nothing");
    assertEq(pk.stagedKeys(record, VAULT).length, 1, "the challenger stays outstanding");
  });

  pureTest("a vault with only an outstanding key has nothing to answer a save with", () => {
    // No key was ever held and the first enrollment's answer is what
    // promotes; an outstanding key alone answers no save (the pre-#89
    // second approval is gone, and the app was never released with it).
    const record = pk.stageKey({ rkid: "k1" }, VAULT, staged);
    assertEq(decide(record, save), null, "a save is not an outstanding key's to answer");
  });

  pureTest("the first enrollment's answer promotes its key, and the next unlock is answerable (passlane#89)", () => {
    // One approval, no key held before it: the enroll_key answer re-keyed
    // the vault (its challenge is the seed the write uses), so it
    // promotes the key — no save follows to do it — and the vault's
    // first unlock then finds a held key.
    const record = pk.stageKey({ rkid: "k1" }, VAULT, staged);
    assertEq(
      decide(record, unlock),
      null,
      "before the answer is sealed, an unlock has nothing to answer with"
    );
    const promoted = pk.promoteFirstStagedKey(record, VAULT, staged.id, 100);
    assertEq(pk.heldKeyOf(promoted, VAULT).id, staged.id, "the enrollment answer made it the held key");
    assertEq(pk.stagedKeys(promoted, VAULT).length, 0, "nothing stays outstanding");
    const which = decide(promoted, unlock);
    assertNotEq(which, null, "the first unlock is answerable");
    assertEq(which.key.id, staged.id, "by the promoted key");
    assertEq(which.promote, false, "a plain unlock after promotion moves nothing");
  });

  pureTest("a losing enrollment's answer never takes the working key (passlane#89 overlap)", () => {
    // Two enrollments overlap; only one write can land. The second
    // enrollment's answer must not promote over the first's key — the
    // CLI refuses to save over a file that changed, so the vault can
    // still need the key the page already holds. The first unlock
    // settles it: its challenge is the winning write's seed.
    const first = pk.newKeyRecord(VAULT, "work", "first-key");
    const second = pk.newKeyRecord(VAULT, "work", "second-key");
    const c1 = "11".repeat(32);
    const c2 = "22".repeat(32);
    first.enrolledChallenge = c1;
    second.enrolledChallenge = c2;
    // The first enrollment (minted at 100) answered a vault that held
    // no key: promoted, proven by that request.
    const afterFirst = pk.promoteFirstStagedKey(
      pk.stageKey({ rkid: "k1" }, VAULT, first),
      VAULT,
      first.id,
      100
    );
    // The second enrollment (minted at 150) answered while a key was
    // held: outstanding.
    const afterSecond = pk.promoteFirstStagedKey(
      pk.stageKey(afterFirst, VAULT, second),
      VAULT,
      second.id,
      150
    );
    assertEq(pk.heldKeyOf(afterSecond, VAULT).id, first.id, "the working key is still held");
    assertEq(pk.stagedKeys(afterSecond, VAULT).length, 1, "the challenger waits, outstanding");

    // The first write won: the unlock carries the first enrollment's
    // seed — not the challenger's — so the working key answers and the
    // challenger stays where it is, inert: its seed is on no file.
    const atFirst = decide(
      afterSecond,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: c1 },
      200
    );
    assertEq(atFirst.key.id, first.id, "the held key answers its own vault");
    assertEq(pk.stagedKeys(afterSecond, VAULT).length, 1, "the loser is left in place");

    // The second write won: the unlock (minted at 250, after the held
    // key's proof at 100) carries the second enrollment's seed, so the
    // challenger answers and is promoted by it.
    const atSecond = decide(
      afterSecond,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: c2 },
      250
    );
    assertEq(atSecond.key, second, "the outstanding key answers its own write's vault");
    assertEq(atSecond.promote, true, "and the newer unlock promotes it");

    // A rotated seed — any unlock after a save — matches neither: the
    // held key answers, as it always did, and nothing moves.
    const rotated = decide(
      afterSecond,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: "ff".repeat(32) },
      300
    );
    assertEq(rotated.key.id, first.id, "a save's fresh seed is not any enrollment's");
    assertEq(pk.stagedKeys(afterSecond, VAULT).length, 1, "nothing was removed by it");
  });

  pureTest("two tabs' enrollments survive their stage-before-seal interleave", () => {
    // Tab B stages while tab A waits for its passkey: A's key must still
    // be there when A's answer is sealed — displacing it would release a
    // response computed with a key this page no longer stores.
    const a = pk.newKeyRecord(VAULT, "work", "tab-a-key");
    const b = pk.newKeyRecord(VAULT, "work", "tab-b-key");
    b.enrolledChallenge = "33".repeat(32);
    // Both tabs staged (B last); the vault held no key.
    const both = pk.stageKey(pk.stageKey({ rkid: "k1" }, VAULT, a), VAULT, b);
    assertEq(pk.stagedKeys(both, VAULT).length, 2, "both generations are outstanding");
    // Tab A seals first: its answer promotes A — it is still there to
    // promote — and B survives outstanding, waiting for its own proof.
    const afterA = pk.promoteFirstStagedKey(both, VAULT, a.id, 100);
    assertEq(pk.heldKeyOf(afterA, VAULT).id, a.id, "the sealing tab's key is held");
    assertEq(pk.stagedKeys(afterA, VAULT).length, 1, "the other tab's generation survives");
    assertEq(pk.stagedKeys(afterA, VAULT)[0], b, "exactly the other tab's");
    // Tab B's write can still win: a later unlock carrying B's seed
    // promotes it over A.
    const atB = decide(
      afterA,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: b.enrolledChallenge },
      200
    );
    assertEq(atB.key, b, "the surviving generation answers its own write");
    assertEq(atB.promote, true, "and is promoted by the newer request");
  });

  pureTest("a stale unlock approved after a removal and re-enrollment keeps the replacement (delayed unlock)", () => {
    // An unlock request minted while the old key still protected the
    // vault, approved only after 'hwkey remove --secret' and a fresh
    // enrollment wrote the replacement: the stale challenge selects the
    // held key (whose answer is simply wrong, and refused by the CLI),
    // and the replacement must survive it — the next unlock carries the
    // replacement's own seed and promotes it.
    const old = pk.newKeyRecord(VAULT, "work", "old-key");
    const fresh = pk.newKeyRecord(VAULT, "work", "replacement-key");
    const staleChallenge = "aa".repeat(32); // the seed the vault carried before the removal
    fresh.enrolledChallenge = "bb".repeat(32); // the replacement's own write
    const afterRemoval = pk.promoteFirstStagedKey(
      pk.stageKey({ rkid: "k1", keys: { [VAULT]: old } }, VAULT, fresh),
      VAULT,
      fresh.id,
      100
    );
    // The stale unlock is approved: the old key answers it — wrongly,
    // but that is the CLI's refusal to make — and nothing is removed.
    const stale = decide(
      afterRemoval,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: staleChallenge },
      150
    );
    assertEq(stale.key, old, "the held key answers the stale unlock");
    assertEq(pk.stagedKeys(afterRemoval, VAULT).length, 1, "the replacement is untouched");
    // The next unlock — the replacement's own write on the file — finds
    // and promotes it.
    const freshOpen = decide(
      afterRemoval,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: fresh.enrolledChallenge },
      200
    );
    assertEq(freshOpen.key, fresh, "the replacement answers the vault that needs it");
    assertEq(freshOpen.promote, true, "and becomes the held key");
  });

  pureTest("a promotion binds to the generation it was decided about, and deposes nothing", () => {
    const record = pk.stageKey({ rkid: "k1", keys: { [VAULT]: held } }, VAULT, staged);
    // Another tab staged a second generation before the decision
    // persisted: a decision about the first moves neither the second
    // nor itself by mistake.
    const newer = pk.newKeyRecord(VAULT, "work", "newer-key");
    const both = pk.stageKey(record, VAULT, newer);
    const promoted = pk.promoteStagedKey(both, VAULT, staged.id, 200);
    assertEq(pk.heldKeyOf(promoted, VAULT).id, staged.id, "the decision's own generation is promoted");
    // The promoted generation left the list; the other tab's stayed; the
    // displaced working key was deposed into the list, not deleted.
    assertEq(
      pk.stagedKeys(promoted, VAULT).length,
      2,
      "the other tab's generation and the deposed working key"
    );
    assert(
      pk.stagedKeys(promoted, VAULT).includes(newer),
      "the other tab's generation is untouched"
    );
    assert(
      pk.stagedKeys(promoted, VAULT).includes(held),
      "the displaced working key survives, deposed"
    );
    // A decision about a generation that is no longer there promotes
    // nothing (an older tab's decision arriving late).
    const late = pk.promoteStagedKey(both, VAULT, "an-id-no-longer-outstanding", 200);
    assertEq(late, both, "an unknown generation changes nothing");
  });

  pureTest("a delayed promoting unlock minted before the working key's proof deposes nothing (the rotated-seed poison)", () => {
    // B enrolled and its write landed, but a removal by B's recovery
    // sheet and a fresh enrollment of C happened before B's unlock was
    // approved — and C's own open (minted at 250) promoted it. The
    // delayed unlock for B was minted at 100, before C's proof: it is
    // answered with B — scoped to the seed it names, and refused by a
    // CLI whose file has moved on — but it must not depose C. Before
    // this guard it did, and a later save rotated the seed past C's
    // enrollment challenge, so C could never be re-promoted and every
    // future unlock was answered by the obsolete held key.
    const b = pk.newKeyRecord(VAULT, "work", "b-key");
    const c = pk.newKeyRecord(VAULT, "work", "c-key");
    const sb = "44".repeat(32);
    const sc = "55".repeat(32);
    b.enrolledChallenge = sb;
    c.enrolledChallenge = sc;
    // C enrolled while B was held, and C's write landed: C's open
    // (minted at 250) promoted it over B.
    const cPromoted = pk.promoteStagedKey(
      pk.stageKey({ rkid: "k1", keys: { [VAULT]: b } }, VAULT, c),
      VAULT,
      c.id,
      250
    );
    assertEq(pk.heldKeyOf(cPromoted, VAULT).id, c.id, "C is the working key");
    // The delayed unlock for B (minted at 100, still inside its
    // decision window) is approved: it matches B and answers with it —
    // but promotes nothing, because C's proof is newer.
    const forB = decide(
      cPromoted,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: sb },
      100
    );
    assertEq(forB.key, b, "the delayed unlock is answered with B");
    assertEq(forB.promote, false, "a request minted before the working key's proof deposes nothing");
    assertEq(pk.heldKeyOf(cPromoted, VAULT).id, c.id, "C is still the working key");
    // A save rotates the seed; the vault's next real open matches
    // nothing and is answered by C, the working key.
    const afterSave = decide(
      cPromoted,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: "ff".repeat(32) },
      300
    );
    assertEq(afterSave.key.id, c.id, "the working key still answers the vault");
    // A genuinely newer request carrying B's seed (a file rolled back
    // to B's write, minted after C's proof) may promote B — and C
    // survives the deposition, demoted, for its own seed to re-promote.
    const rollback = decide(
      cPromoted,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: sb },
      350
    );
    assertEq(rollback.key, b, "a file carrying B's seed is answered with B");
    assertEq(rollback.promote, true, "a newer request may depose the held key");
    const bPromoted = pk.promoteNewerStagedKey(cPromoted, VAULT, b.id, 350);
    assertEq(pk.heldKeyOf(bPromoted, VAULT).id, b.id, "B is held again");
    assert(
      pk.stagedKeys(bPromoted, VAULT).some((k) => k.id === c.id),
      "C survives the deposition — its only stored copy is intact"
    );
    // The vault's next real open carries C's seed: C answers and is
    // promoted back.
    const forC = decide(
      bPromoted,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: sc },
      400
    );
    assertEq(forC.key.id, c.id, "the working key answers the vault that needs it");
    assertEq(forC.promote, true, "and is promoted back");
  });

  pureTest("a promotion decided on a stale snapshot cannot depose one made during the passkey wait", () => {
    // keyDecision ran against the page's snapshot; the passkey prompt
    // took minutes; another tab promoted a newer key in that window.
    // The transition applies against the record as it is on disk then,
    // and its mint-order guard must see the newer promotion the
    // snapshot never did.
    const old = pk.newKeyRecord(VAULT, "work", "snapshot-held-key");
    const pending = pk.newKeyRecord(VAULT, "work", "pending-key");
    const newer = pk.newKeyRecord(VAULT, "work", "other-tab-key");
    pending.enrolledChallenge = "66".repeat(32);
    // The snapshot: old held (promoted at 100), pending outstanding.
    const snapshot = pk.promoteStagedKey(
      pk.stageKey(pk.stageKey({ rkid: "k1" }, VAULT, old), VAULT, pending),
      VAULT,
      old.id,
      100
    );
    // The decision (minted at 150): the snapshot's held key is older,
    // so the hint says promote.
    const which = decide(
      snapshot,
      { vault_id: VAULT, operation: { kind: "unlock" }, challenge: pending.enrolledChallenge },
      150
    );
    assertEq(which.promote, true, "the snapshot-level hint says promote");
    // During the passkey wait, another tab promotes a newer key
    // (minted at 200, still outstanding in the snapshot's terms).
    const current = pk.promoteNewerStagedKey(
      pk.stageKey(snapshot, VAULT, newer),
      VAULT,
      newer.id,
      200
    );
    assertEq(pk.heldKeyOf(current, VAULT).id, newer.id, "the other tab's newer key is held");
    // The pending transition applies against current: the guard sees
    // the newer promotion and refuses to depose it.
    const next = pk.promoteNewerStagedKey(current, VAULT, pending.id, 150);
    assertEq(pk.heldKeyOf(next, VAULT).id, newer.id, "the newer key stays held");
    assert(
      pk.stagedKeys(next, VAULT).some((k) => k.id === pending.id),
      "the pending generation stays outstanding for its own proof"
    );
    assert(
      pk.stagedKeys(next, VAULT).some((k) => k.id === old.id),
      "the deposed snapshot key survives too"
    );
  });

  pureTest("an unlock answered by the held key removes nothing", () => {
    // The held key answering proves nothing about the outstanding
    // generations: its own write may have landed moments later, so they
    // stay for the unlock that carries their seeds.
    const record = pk.stageKey({ rkid: "k1", keys: { [VAULT]: held } }, VAULT, staged);
    const which = decide(record, unlock);
    assertEq(which.key, held, "the held key answers the unlock");
    assertEq(which.promote, false, "an unlock without a challenge match promotes nothing");
    assertEq(pk.stagedKeys(record, VAULT).length, 1, "the outstanding generation is untouched");
  });

  pureTest("a save without an outstanding key is the held key's, unpromoted", () => {
    const record = { rkid: "k1", keys: { [VAULT]: held } };
    const which = decide(record, save);
    assertEq(which.key, held, "the held key answers");
    assertEq(which.promote, false, "nothing to promote");
  });

  pureTest("a deny never carries an answer, however it was computed", () => {
    assertEq(pk.answerForDecision("deny", "abcd1234"), null, "a deny strips the answer");
    assertEq(pk.answerForDecision("allow", "abcd1234"), "abcd1234", "an allow carries it");
    assertEq(pk.answerForDecision("allow", null), null, "an allow without an answer carries none");
  });

  // The universal-link association file (passlane#103). It is static
  // JSON nothing else parses before Apple's CDN does, and a mistake in
  // it fails silently on the phone: links simply open Safari. So its
  // shape is pinned here against what the iOS app declares and parses
  // (passlane-ios project.yml and App/ApprovalLink.swift).
  pureTest("the association file names the real app and exactly the paths the app parses (passlane#103)", () => {
    const text = readFileSync(join(page, ".well-known", "apple-app-site-association"), "utf8");
    const aasa = JSON.parse(text);
    // <team id>.<bundle id> of the app target: DEVELOPMENT_TEAM and
    // PRODUCT_BUNDLE_IDENTIFIER in passlane-ios project.yml.
    const APP_ID = "V5838KQK7K.com.anssip.passlane";
    assertEq(text.includes("TEAMID"), false, "no placeholder team id");
    assertEq(Object.keys(aasa).join(","), "applinks", "applinks only: the app has no webcredentials entitlement");
    assertEq(aasa.applinks.details.length, 1, "one app");
    const [detail] = aasa.applinks.details;
    // The AutoFill extension (….autofill) is deliberately absent:
    // universal links go to the containing app.
    assertEq(detail.appIDs.join(","), APP_ID, "the app's ID, and no other");
    // ApprovalLink.parse answers approve.html and pair.html on this
    // host and refuses everything else — enroll.html above all, which
    // must keep opening in the browser: the page enrolls there.
    const paths = detail.components.map((c) => {
      assertEq(Object.keys(c).join(","), "/", "path-only components");
      return c["/"];
    });
    assertEq(paths.sort().join(","), "/approve.html,/pair.html", "the app's two entry points");
  });

  let purePassed = 0;
  let pureFailed = 0;
  for (const r of pure) {
    if (r.ok) {
      purePassed++;
      console.log(`ok   ${r.name}`);
    } else {
      pureFailed++;
      console.log(`FAIL ${r.name}\n     ${r.error}`);
    }
  }
  domOut.passed += purePassed;
  domOut.failed += pureFailed;
}

function concatU8(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

// Both suites contribute to the exit code: a failing DOM test must fail
// the run even when the protocol suite is green.
process.exit(failed + domOut.failed > 0 ? 1 : 0);

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}
