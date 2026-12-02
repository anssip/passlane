# The phone-held key

The vault's challenge-response secret lives on another device — the
iPhone, paired over the pairing QR (or the [approval
page](../../page/README.md), pinned with `approvals enroll`) — and this
computer only ever sees 20-byte answers. It is the **default second
factor at vault setup**: `passlane init` and `passlane vault add` offer
it first (passlane#85), enrolling inline during setup. It is the same
HMAC-SHA1 challenge-response KeePass uses for YubiKeys, so the vault
stays readable by a physical key programmed with the same secret, and
the recovery sheet works everywhere KeePass works.

```
$ passlane hwkey add --phone
No approver is pinned yet, so pair first: the iOS app you pair now will
hold the key for this vault. (No app? Cancel here, run 'passlane
approvals enroll' to pin the approval page, then re-run this command.)
Pair with the passlane app — open this link there (scan or paste it):
https://approve.northernpeaks.dev/pair.html#s=…&e=…   ← link (stdout)
█████▀▀█▀ …                                          ← QR (stderr)
Confirmation code: 123456-789012 — the app must show the same code …
> Paste the pairing response the app produced (leave empty to cancel) [input is not shown]:
Received 1068 characters.
Mutual confirmation code: 987654-321098 — does the app show the same
code? y
Asking 'anssi-iphone' to create the key for vault 'work'. On that device:
print or save the recovery sheet it shows, then scan or type the secret
back from that copy — the key is not enrolled until you do.
This enrollment needs one approval from that device: create the key on it
(print or save the recovery sheet, then scan it back) — answering that
request also re-keys the vault with the key. Paste only the response the
terminal is waiting for; a response from an earlier request is refused.
Approval needed to creating a phone-held key for vault 'work' (request 4f2a…):
https://approve.northernpeaks.dev/approve.html#UExBUA…  ← link (stdout)
█████▀▀█▀ …                                           ← QR (stderr)
```

On the phone (or the approval page in its browser): the request appears,
the key is created, and the recovery sheet is shown. **The sheet is
printed or written down**, and its secret typed back from that copy —
the page hides the sheet before asking, because a copy on the same
screen proves nothing. Only then is the request answered. Back at the
computer, that one answer re-keys the vault in the same breath — the
request's challenge is the very seed the re-key write uses, so there is
no second approval — and the command that asked completes:

```
$ passlane hwkey add --phone
… (one approval, then)
Phone-held key enrolled for vault 'work'.
```

Approved from anywhere else, the answer reaches the waiting command
through the session agent (`passlane approve --response` deposits it)
and the enrollment completes on that same single approval.

From then on, every **open** and every **save** needs the phone's
approval: the challenge is the vault's KDF seed, which sits in the kdbx
outer header in cleartext, so a request can be minted while the vault is
locked — and it rotates on every save, which is why saving asks too.

```
$ passlane show github
Approval needed to opening vault 'work' …  ← scan/approve, then
$ passlane approve --response @blob
$ passlane show github                     ← re-run: the vault opens
```

## Where the answer lives

The 20-byte answer is a vault unlock factor. It is verified, used, and
dropped; it is **never written to disk** (this is test-asserted end to
end). The unlock chain asks for a held answer **before** the keychain —
a command with no terminal and no keychain opens through one, which is
the point (#61 finding 4). Two paths deliver it to the command that
needs it:
- **Interactive terminal**: the response is pasted into the waiting
  command and consumed on the spot. One paste, one verdict: a rejected
  paste ends the command — the message names which request the blob
  answered (the rid travels in the response envelope header, decodable
  even on a rejection) versus which one the prompt waited for, with the
  re-run guidance. There is no re-prompt; the recovery for a dead blob
  is a fresh request, and that comes from re-running the command.
  The exceptions that stay live — pastes that are not dead blobs but
  the wrong *kind* of string, refused with guidance while the prompt
  keeps waiting for the response the phone app copies after approving:
  - the recovery sheet's **secret** — 40 hex characters, bare or as the
    versioned `passlane-vkey:v=1;k=…` payload a scan of the sheet's QR
    gives — refused with guidance naming the phone as the secret's
    destination: the enrollment's type-the-secret-back step, or a
    recovery re-import (#88);
  - a **request link** — this command's own link pasted back at the
    prompt, in scheme form (`https://…/approve.html#…`) or the domain
    form a stripped-scheme hand-off leaves — refused with guidance
    naming the app as the link's destination and the bare base64url
    blob this prompt wants instead (#92).

  **The paste is never shown** (#100). A response is several hundred
  characters — more than one terminal row at any width — and a line
  editor that redraws its prompt per keystroke left a partial copy of
  the paste behind for every pasted character, some of them over lines
  printed earlier. Every long-paste prompt (the approval response, the
  pairing response of `approvals pair`, the enrollment blob of
  `approvals enroll`, and `passlane approve` run without `--response`)
  therefore reads its line the way a password is read: the prompt says
  `[input is not shown]`, nothing of the paste is written to the
  terminal, and one line confirms it — `Received 630 characters.` —
  the count being what tells a truncated paste from a
  whole one. The blob also stays out of the terminal's scrollback.
  Enter ends the line, an empty line or Ctrl+C cancels, Backspace and
  Ctrl+U still correct a mistyped line; the terminal leaves canonical
  mode for the read, so a paste longer than the kernel's line buffer
  (1024 bytes on macOS — a pairing response is longer) arrives whole.
  This is the behavior on Unix builds (macOS, Linux), where the read
  is done through termios. A non-Unix build (Windows) has no such
  path and keeps the line-editor prompt: there the paste is echoed,
  redrawn as before, and lands in scrollback.
  Ceremonies announce their approval count up front (an enrollment is
  "one approval: create the key — answering it re-keys the vault"), and
  the approval page labels each response with the request it answers and
  expires it visually once that request lapses, so the current response
  is always identifiable on both ends.
- **Anywhere else** (`passlane approve --response` from another shell,
  an agent relaying over chat): the answer is held **in memory by the
  session agent**, keyed by the exact challenge it answers — the seed
  changes on every save, so a stale answer can never open a re-saved
  vault. A single-use answer serves one command; `passlane unlock
  --session <secs>` holds one approval (with the master password) for
  repeated use until it expires. `passlane lock` drops it with
  everything else.

The link the command prints goes to the **clipboard** at the same
moment (#93) — request links and pairing links alike: one line says so,
and the desk ceremony needs no terminal selection (wrapped lines,
adjacent QR rows and two-line selections were the recurring failure
class). Paste into the phone app, approve, paste the response back. The
copy happens only where the paste-prompt does, at a real terminal; a
headless run's link is stdout, for an agent to relay, and its clipboard
is untouched. The clipboard handle lives as long as the command, so the
copy outlives the paste on X11 (where clipboard content needs an owning
process — the interactive ceremonies are exactly that). No clearing
timer, unlike password copies: an approval link is HPKE ciphertext
sealed to the paired phone, nonce-guarded and expiring in minutes —
not a secret. A pairing link is the exception: its fragment carries
the raw pairing secret, so the pairing ceremony clears the clipboard
when it ends, if the link is still there.

## The timed scope (one approval, one hour)

Every *unlock* request offers the timed scope (#94): the approval
screen shows the choice — approve once, or approve for the window —
and an answer granted with it is held as a session by the session
agent, in memory, for exactly what the approver granted. Until it
expires (or a save rotates the seed), every command opens the vault
without asking the phone again; a command that writes — `add`, `edit`,
`passwd` — still asks for its save, because every save needs the new
seed's own answer. That is the bridge over `add`'s double ask: with a
session live, `add` is one approval, the save's.

The window is the approval protocol's cap, **one hour** — the first
15-minute tier was shorter than a desk sitting, and timed sessions are
the normal mode for unattended work ([passlane-ios PLAN
§3.2](https://github.com/Northern-Peaks-Development/passlane-ios/blob/main/PLAN.md)). The
trade-off, recorded where the cap lives: for the window's duration, a
held answer opens the vault without re-asking.

The CLI teaches this where it hurts, and only there (#94):

- when an approval completes and **no session is held**, one line
  suggests the bridge — once per run, never while a session covers
  what comes next (a timed window was granted, a hold landed, or
  `unlock --session` is on its way). The wording follows the
  approver's screen: the app's users are told to use its once/timed
  choice; the Phase 0 approval page, which answers once only, is told
  about `unlock --session` instead — never an option their screen
  does not offer.
- when a run's **second approval arrives** — the save after the unlock
  — a note says what would have bridged the unlock, and how far the
  bridge reaches: until it expires or a save rotates the vault's seed.

The approver's chosen window is the bound on every hold of their
answer, measured as the verifier's own deadline: a hold landing later
keeps only what remains of the window (the work between the paste and
the deposit cannot stretch it), a grant whose window has passed is not
held at all, and an answer a live session already holds is not
re-deposited. `passlane unlock --session` reports the phone answer's
own expiry when it is shorter than the password session's. One edge
remains by design: the remaining window is measured when the deposit
starts, and the agent's session clock begins when the agent accepts
the session — so the end can sit past the deadline by the deposit's
own duration: milliseconds from an agent that is already running, and
more when the hold has to start one — the spawn, its accept wait, and
the session request each add theirs (passlane#96). The "Held until"
the run prints is the agent's own expiry, which is the truth of when
the answer stops being served.

With no agent running, the hold starts one — the approver chose the
window, which is exactly what an empty, memory-only daemon is for
([session-agent.md](session-agent.md): the fourth auto-start path,
passlane#96). A socket named by `PASSLANE_AGENT_SOCK` that nothing
serves, a missing `passlane-agent` binary, or an opted-out environment
keeps the hold's warning instead: the vault is already open, but the
answer dies with this command.

The deposit-offer (see [session-agent.md](session-agent.md)) remains
the once-scoped approval's way in: the CLI's own question, asked after
a verified paste. Saves and enrollments never offer the timed scope —
their answers belong to the writes that asked for them.

**One approval per `add` is out of scope, deliberately** (passlane#94,
so the idea is not re-chased): `add` asks twice — the unlock, then the
save — because every save rotates the KDF seed and the write always
needs its own fresh answer; #89's mint-inside-the-write escape applies
only to enrollment, where no prior unlock exists to piggyback on.
Making `add` one approval would need the CLI to choose the next seed
before the write — keepass-ng generates the KDF seed inside the save
with no public API that accepts a caller-chosen one (the #89 finding),
so it is an upstream keepass-ng change, not a passlane one. The timed
session is the bridge.

Without a session agent there is nowhere to keep an answer: the
approval is refused *before* anything is recorded, so the same response
still works once an agent is running.

## Enrollment, in order

1. The holder is the pinned approver — the app, paired with
   `passlane approvals pair` (or this command, when nothing is pinned
   yet). The approval page is the other path: `passlane approvals
   enroll` pins it first, and this command then uses that pin. With
   several pins, `--approver <label>` picks one (choosing needs a
   terminal). Pairing itself is the SPEC §5 ceremony: the QR-borne
   pairing secret, the CLI-side confirmation code, then the mutual code
   the app shows from the response — the pin is stored only when both
   match.
2. The holder creates the secret and shows the **recovery sheet**. The
   enrollment request is not answered until the sheet's secret has been
   typed back from a copy — the page hides the sheet first. The secret
   exists as raw bytes exactly once, for the sheet; afterwards only as
   a non-extractable HMAC key.
3. The CLI re-keys the vault **inside that same approval** (passlane#89):
   the request's challenge is the seed the re-key write itself generates
   and encrypts the vault with, so the holder's one answer is also the
   write's challenge response — then the CLI opens the saved file with
   that one answer to prove the enrollment before recording the factor.
4. The registry records only *which holder* to ask —
   `phone_key: { holder_kid, vault_uid, enrolled_at }` — never anything
   secret. `vault_uid` is the vault's holder-side identity: derived
   from the holder and the vault's path — the directory resolved to
   its canonical form, the spoken file name kept (the atomic save
   replaces a file's name-entry rather than following it, so an
   enrollment spoken through an alias makes the spoken path the vault)
   — one derivation, used by enrollment and registration alike, so
   `./`-segments and symlinked directories spelling the same location
   derive the same id. An enrollment asked again after a refusal or
   expiry asks under the same id the first run did, and
   `passlane vault rename` (which changes the name) does not orphan
   the holder's key — requests carry the uid, and the name only ever
   for display.

If anything fails along the way (a refusal, an abandoned sheet, a
registry that cannot be written), the re-key is rolled back and the
vault is exactly as it was. One failure is exempt from the rollback: a
vault file that a sync client replaced mid-enrollment is left exactly
as the sync client wrote it — the rollback's save would clobber it with
our older in-memory copy — and the enrollment simply did not happen.
The same protection runs at the write itself: a file that a sync client
replaced while the key-creation approval was being waited for is never
saved over (the write is refused while the answer is still only in
memory, before any byte lands), so what landed at the path survives.

## Why one approval (passlane#89)

Enrollment once needed **two approvals** — create the key, then save the
vault with it — because saves rotate the vault's KDF seed, answers are
seed-bound, and the CLI never holds the secret: the write that protects
the vault needed its own fresh answer for the new seed. The live desk
verification of the whole ceremony showed the UX cost was real: the
second approval is where the flow most often stalls (paste
contamination, empty-prompt cancellations), and it asks the user to
approve what is perceptibly one action, twice. The recorded decision:

- **Can the CLI choose the seed a challenge-response write uses?** No.
  keepass-ng generates the KDF seed *inside* the save (`dump_kdbx4` →
  `KdfConfig::get_kdf_and_seed()`, both crate-private, filled from the
  OS RNG) and derives the whole file's crypto from it; there is no
  public API that accepts a caller-chosen seed, so
  `new_with_challenge_factor` / `update_challenge_factor` cannot take
  one, and a passlane-core extension cannot reach the seed without
  re-implementing the entire KDBX4 dump. A pre-picked seed would need
  an upstream keepass-ng change and release.
- **The design that reached the goal anyway**: mint the `enroll_key`
  request *inside the re-key write*. The save generates its fresh seed
  and challenges the CLI's responder with it — that challenge is issued
  as the single create-key approval, so the request carries the
  challenge the vault is *written with*, literally, and the holder's
  answer is that write's challenge response. One approval, no upstream
  change, no new core API.
- **App-side changes: none for the iOS app, one for this repo's approval
  page.** The request shape is unchanged (`EnrollKey`, a 32-byte
  challenge, the vault's holder-side id), and both the iOS app
  (`approvalAnswerChallenge`) and the approval page answer whatever
  challenge the request carries — neither inspects what the challenge
  *is*. The iOS app's phone-key service also needed nothing else: it
  persists the key when it answers the `enroll_key` request, and that
  answer is now also the re-key, which is exactly when the key becomes
  real. The Phase 0 **approval page** (in this repo, deployed with the
  CLI) had one lifecycle rule to move: it staged the new key at the
  enrollment and promoted it only when a *save* request arrived — the
  old second approval, which no longer exists. The page now keeps each
  enrollment's key as an *outstanding generation*: the enrollment answer
  promotes it while the vault holds no key (that write is the only one
  that can have landed); with a key already held, the generation waits
  for the first unlock whose challenge is its own enrollment challenge —
  that seed only exists on the file its write left — and nothing is ever
  deleted: a promotion deposes the working key to outstanding (the
  deposed key's own seed re-promotes it when a file carries it again),
  and nothing else removes a generation at all. A promotion is also
  **mint-ordered**: it may depose the working key only when its request
  was minted after whatever promoted that key — a request carrying an
  older seed was necessarily minted earlier, so a delayed approval of an
  old request is answered with its own generation (scoped to the seed it
  names, refused by a CLI whose file has moved on) but can never poison
  the held slot with an obsolete key. And the guards run inside the
  storage transaction, against the record as it is on disk when the
  response is sealed — the passkey prompt is human-paced, and another
  tab may promote a newer key during it, which the page's snapshot
  never saw. A losing enrollment, a displaced one, a stale unlock
  after a removal and re-enrollment, and a delayed promoting unlock
  all leave every key standing; a generation whose write never landed
  is inert (its seed is on no file, so no request matches it) —
  `page/js/approve.js`, `page/js/phonekey.js`.
- **The security note, accepted**: the single answer's lifetime is
  "valid until the next save" — identical to a normal open approval's
  answer, which the session agent holds and `unlock --session` extends
  for minutes. The two-approval design's extra property (the
  enrollment answer, to the pre-rekey seed, never opened the re-keyed
  vault) is lost; nothing is worse than the steady state of any
  approval — the answer is one more live unlock factor for a vault
  whose every open already requires an approval, it dies at the first
  save, and it transited the same channels (paste, agent memory) the
  old save approval's answer did. No mitigation warranted.
- **The trade-off**: the enrollment request is no longer mintable
  before the save with a stable challenge, so an enrollment without a
  terminal cannot exit and be re-run to consume an approval given
  elsewhere. It now waits in-process for the session agent — exactly
  like a non-interactive save, which has always worked this way — and
  without an agent it refuses up front with guidance. The old resume
  needed an agent to hold the answer anyway, so the practical outcomes
  match: with an agent, one run and one approval; without one, an
  interactive terminal.

## Recovery

- **The sheet**: `passlane hwkey remove --secret` prompts for the
  secret printed on it (or a backed-up YubiKey slot secret — same
  thing), opens the vault, and strips the factor. The prompt accepts
  the secret bare or as the `passlane-vkey:…` payload a scan of the
  sheet's QR gives. A YubiKey programmed from the sheet secret opens
  the vault too, without removing anything.
- **The holder is gone** (device lost, pin dropped): `hwkey remove
  --secret` from the sheet is the way in. Re-pairing does not restore
  the pin: the app generates a fresh identity on every pairing, so the
  new pin holds no key for the vault while the registry still
  references the old holder. Recover from the sheet first, then pair
  (`passlane approvals pair`; the approval page's path is `passlane
  approvals enroll`) and enroll the key again
  (`passlane hwkey add --phone`).

## At vault setup (passlane#85)

`passlane init` and `passlane vault add` offer the phone-held key as the
**default** second factor when creating a vault — phone first, the
hardware key as the alternative, none still available:

```
? Protect the vault with a second factor?
> Phone (approve on your phone)      ← the lead choice
  Hardware key (e.g. a YubiKey)
  No second factor
```

Choosing the phone pairs it inline (the SPEC §5 ceremony, when no
approver is pinned yet) and runs the enrollment ceremony — the recovery
sheet and its scan-back, then the one approval whose answer re-keys the
vault — **before the vault is
registered**: the file is written password-only, the re-key rides that
single create-key approval (this machine never sees the secret), and the
registry entry is recorded together with the factor only once the vault
opens with the holder's answer. A ceremony that is refused or expires
registers nothing; the file it had created — an empty, password-only
vault — is left in place, never deleted (whether the path still holds
that untouched creation cannot be proven race-free, and deleting
anything but our own empty vault is the worse failure). A registry
write that fails rolls the re-key back — the same failure semantics a
hardware key gets at creation. The setup ends by saying what the factor
means: every open and save of the vault asks the phone, and the
recovery sheet is the only way in without it.

Registering an **existing** phone-protected vault (created on another
machine) asks which second factor it requires, and `Phone-held key`
records the factor: the pinned holder is asked for the approval the
vault's own challenge needs, and only a vault that opens with the
password and that approval is registered — so unlocks route through
the approval flow instead of failing with a misleading wrong-password
error. The holder-side vault id is derived from the holder and the
vault's path — the directory resolved, the spoken file name kept — so
equivalent spellings (`./vault.kdbx`, a symlinked directory) derive the
same id; the same phone, a different path, is an honest refusal. With
nothing
pinned here, the error explains that the phone answers only the CLI it
was paired with: register the vault on the machine where it was
enrolled, bring that machine's approval state over (`approval_peers.json`
**and** `approval_identity.json` — the latter is this CLI's private
keys, so move it securely and never over an existing identity), or
strip the factor there with the recovery sheet and enroll a key here
afresh. Pairing fresh would be a new identity that holds no key for
this vault.

## Limits, honestly

- Every open needs a human approval. That is the point; approve with
  the timed scope (or `unlock --session`) when a task needs many
  commands.
- Saving — or enrolling a phone-held key — without a terminal blocks
  waiting for the approval (the seed each needs only exists during its
  write) — with the session agent it completes as soon as the owner
  approves; without it, the command refuses up front with guidance.
  An enrollment, unlike an open, cannot exit and be re-run to consume
  an approval: its request is minted inside the write (passlane#89).
- A command that writes always pays two approvals (the unlock, then the
  save): the save's seed is fresh, and only the timed session bridges
  the unlock half — one approval per write is out of scope (see the
  timed-scope section above for the recorded reason).
- Enrollment while a hardware key is enrolled (or the reverse) is
  refused: one challenge-response factor per vault, like the kdbx
  format.
- The link transport carries no proximity signal; the page says so on
  every approval screen.

See `crates/passlane-approval/SPEC.md` §7 for the protocol view, and
`docs/features/session-agent.md` for the agent that holds answers.
