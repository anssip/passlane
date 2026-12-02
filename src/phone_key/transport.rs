//! The link transport for phone-held keys.
//!
//! A request is sealed to the holder (the pinned approver that keeps the
//! vault's secret) and shown as a terminal QR plus a link; the answer comes
//! back as a signed response. How it returns depends on the context:
//!
//! - **Interactive terminal** — the response is pasted into this process,
//!   verified, and used at once.
//! - **Opening a vault without a terminal** — the link is printed (stdout,
//!   for an agent to relay) and the command exits with guidance. The owner
//!   approves; `passlane approve --response` hands the answer to the session
//!   agent; re-running the command finds it there.
//! - **Saving, or enrolling a phone-held key, without a terminal** — the
//!   seed each needs only exists inside its write (the enrollment's one
//!   approval is minted there, passlane#89), so the command cannot exit
//!   and resume. It prints the link and waits for `passlane approve
//!   --response` to deposit the answer with the session agent, until the
//!   request expires.
//!
//! In every case the answer exists only in memory: here, or in the agent.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use passlane_approval::keys::PeerPin;
use passlane_approval::message::Operation;
use passlane_core::vault::entities::Error;
use zeroize::Zeroizing;

use super::sheet::looks_like_sheet_secret;
use super::{Answer, AnswerGrant, AnswerOrigin, PhoneRequest, ResponseError, ResponseSource};
use crate::approvals::pending::{PendingStore, RequestKind, RequestState};
use crate::approvals::{self, ApproveOutcome, Disposition, EmittedRequest, RequestTarget};

/// How often a waiting command looks for its answer.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Answers already held in memory elsewhere in this login session — the
/// session agent in production, a map in tests.
pub(crate) trait AnswerStore: Send + Sync {
    /// The answer held for exactly this vault and challenge (lower-case
    /// hex), if any, with the holding session's expiry when it is a
    /// timed one that keeps holding the answer after this take. A
    /// single-use answer is consumed by this call and has no expiry.
    fn take(
        &self,
        vault: &str,
        challenge_hex: &str,
    ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)>;

    /// Whether anything is running that could hold an answer at all.
    fn is_running(&self) -> bool;

    /// Hold an answer for later commands (the deposit-offer,
    /// passlane#77; a timed-scoped approval, passlane#94): starts an
    /// agent when none is running and that is allowed, and holds for
    /// `secs`. Returns the held session's expiry (unix seconds); `Err`
    /// explains why nothing was held and never affects the command that
    /// already has its answer.
    fn deposit(
        &self,
        vault: &str,
        challenge_hex: &str,
        answer_hex: &str,
        secs: u32,
    ) -> Result<u64, String>;
}

/// The session agent's held answers, minus the read. For verification
/// flows whose proof must come from the holder they are about to
/// record — registering an existing phone-protected vault (passlane#85):
/// a cached answer was produced by whichever holder answered an earlier
/// command, so serving one would open the vault without proving the
/// selected holder can answer, and the registration would record a
/// factor later unlocks cannot ask. Deposits still work: an answer this
/// flow's own approval produced may serve the next command.
pub(crate) struct FreshAnswerStore {
    inner: Arc<dyn AnswerStore>,
}

impl FreshAnswerStore {
    pub(crate) fn new(inner: Arc<dyn AnswerStore>) -> Self {
        Self { inner }
    }
}

impl AnswerStore for FreshAnswerStore {
    fn take(
        &self,
        _vault: &str,
        _challenge_hex: &str,
    ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
        None
    }

    fn is_running(&self) -> bool {
        self.inner.is_running()
    }

    fn deposit(
        &self,
        vault: &str,
        challenge_hex: &str,
        answer_hex: &str,
        secs: u32,
    ) -> Result<u64, String> {
        self.inner.deposit(vault, challenge_hex, answer_hex, secs)
    }
}

/// What the human at the terminal is shown for one request.
pub(crate) struct Shown<'a> {
    /// What is being asked, and for which vault.
    pub request: &'a PhoneRequest,
    /// The `https://…/approve.html#…` link.
    pub link: &'a str,
    /// Request id (the response must answer it).
    pub rid: &'a str,
    /// Unix seconds after which the request can no longer be approved.
    pub exp: u64,
    /// Unix seconds until a response to this request can still be
    /// redeemed (SPEC §4's total-lifetime bound): the approver decides
    /// inside the window, the relay round trip may take longer.
    pub redeem_until: u64,
    /// The link belongs on stdout (an agent relays it) rather than stderr.
    pub link_on_stdout: bool,
}

/// The terminal, as the transport uses it. Injected so the flow is
/// testable without one.
pub(crate) trait Terminal: Send + Sync {
    /// Show the request: the link, a QR to scan, and what to do.
    fn show(&self, shown: &Shown<'_>);
    /// The response pasted at the prompt. `None` cancels.
    fn read_response(&self, prompt: &str) -> Option<String>;
    /// Guidance for the person at the terminal that is not a prompt:
    /// shown between pastes, while the prompt stays live (a paste that
    /// is a recovery-sheet secret, passlane#88; one that is a request
    /// link, passlane#92).
    fn note(&self, message: &str);
    /// One yes/no question (the deposit-offer). A terminal that cannot
    /// ask answers no.
    fn confirm(&self, question: &str) -> bool;
    /// Put the exact link just shown where the person can paste it from
    /// — the clipboard (passlane#93). Called only where a person is
    /// being prompted; a terminal that cannot copy does nothing (the
    /// printed link remains the source of truth).
    fn copy_link(&self, link: &str);
}

/// The real terminal: the link on stdout or stderr, the QR and the
/// instructions on stderr (stdout stays parseable for agents), the
/// response through a prompt.
struct RealTerminal;

impl Terminal for RealTerminal {
    fn show(&self, shown: &Shown<'_>) {
        let request = shown.request;
        let link_line = format!(
            "Approval needed to {} (request {}…): {}",
            request.describe(),
            short(shown.rid),
            shown.link
        );
        if shown.link_on_stdout {
            println!("{link_line}");
        } else {
            eprintln!("{link_line}");
        }
        match approvals::render_qr(shown.link) {
            Ok(qr) => eprintln!("{qr}"),
            Err(e) => eprintln!("(no QR: {e})"),
        }
        eprintln!(
            "Scan the QR code with the device that holds the key for vault '{}' (or open the \
             link there), approve the request, and paste the response below.",
            request.vault_name
        );
        // How long the person has, in the terms they think in: the
        // approver must decide by the expiry, the pasted answer is
        // accepted until the redemption bound.
        let left = shown.exp.saturating_sub(crate::approvals::now_secs());
        if let Some(at) = chrono::DateTime::from_timestamp(shown.exp as i64, 0) {
            eprintln!(
                "The request expires at {} (in about {} minute(s)).",
                at.with_timezone(&chrono::Local).format("%H:%M:%S"),
                left.div_ceil(60)
            );
        }
        if let Some(at) = chrono::DateTime::from_timestamp(shown.redeem_until as i64, 0) {
            eprintln!(
                "An answer approved in time is accepted until {} even if it arrives later.",
                at.with_timezone(&chrono::Local).format("%H:%M:%S")
            );
        }
    }

    fn read_response(&self, prompt: &str) -> Option<String> {
        // Read without echo (passlane#100): a response wraps over
        // several terminal rows, and a redrawing line editor left a
        // partial copy of it behind per pasted character.
        crate::ui::paste::read_pasted_line(prompt)
    }

    fn note(&self, message: &str) {
        // stderr, like every other guidance for the person at the
        // terminal: stdout stays parseable for agents.
        eprintln!("{message}");
    }

    fn confirm(&self, question: &str) -> bool {
        // Default no: extending an approval's reach past the command that
        // asked for it is an affirmative act (passlane#77). A prompt that
        // fails — no terminal after all — declines rather than blocks.
        inquire::Confirm::new(question)
            .with_default(false)
            .prompt()
            .unwrap_or(false)
    }

    fn copy_link(&self, link: &str) {
        // The transport only asks in interactive runs; the helper's own
        // terminal check keeps the actions' call sites honest the same
        // way (passlane#93).
        crate::actions::copy_approval_link(link);
    }
}

fn short(rid: &str) -> &str {
    &rid[..rid.len().min(8)]
}

/// What to tell the person who pasted a recovery-sheet secret at a
/// response prompt (passlane#88): the paste is not malformed, it is the
/// wrong string for this prompt — the secret's destination is the phone,
/// never here. Shown as a note while the prompt stays live; the next
/// paste can be the response the prompt waits for. Never echoes the
/// pasted secret: it is key material.
fn sheet_secret_guidance() -> &'static str {
    "That looks like a recovery-sheet secret (40 hex characters), not an approval response. It \
     belongs on the phone: the enrollment's type-the-secret-back step, or a recovery re-import. \
     This prompt wants the response the phone app copies after you approve."
}

/// What to tell the person who pasted a request link at a response
/// prompt (passlane#92): the natural mixup when both ends of the
/// ceremony paste long opaque values — this prompt's own command
/// printed that link a moment ago, and it goes the other way, into the
/// phone app. Shown as a note while the prompt stays live; the next
/// paste can be the response the prompt waits for.
fn request_link_guidance() -> &'static str {
    "That looks like a request link — it goes in the phone app, not here. This prompt wants the \
     response the app copies after you approve (a bare base64url blob, no URL)."
}

/// The session tip (passlane#94): what the person who just approved
/// once — no session held, so the next command will re-ask — is told
/// once per run. The wording follows the holder's approval screen: the
/// iOS app has the once/timed choice, so its users are told to use it;
/// the Phase 0 approval page answers once only — no picker — so its
/// users are pointed at the bridge that needs no approver-side UI
/// instead (suggesting the picker would point at an option their
/// screen does not offer).
fn timed_session_tip(holder: &PeerPin) -> &'static str {
    match holder.webauthn {
        Some(_) => {
            "Tip: 'passlane unlock --session' holds one approval in the session agent, so \
             commands until it expires do not ask again."
        }
        None => "Approve with a timed session to skip re-asking while it lasts.",
    }
}

/// The note under a run's second approval (passlane#94): the save after
/// the unlock, the moment the double-ask is felt. The save itself is
/// irreducible (every save rotates the KDF seed), so the note names
/// what would have bridged the unlock — with the same holder-dependent
/// wording as [`timed_session_tip`] — and is honest about how far the
/// bridge reaches: until it expires or a save rotates the seed,
/// whichever comes first.
fn second_approval_note(holder: &PeerPin) -> &'static str {
    match holder.webauthn {
        Some(_) => {
            "This is the second approval in one command (the save after the unlock). \
             'passlane unlock --session' would have held the unlock's approval — and holds the \
             commands that follow, until it expires or a save rotates the vault's seed."
        }
        None => {
            "This is the second approval in one command (the save after the unlock). A timed \
             approval would have bridged the unlock — and bridges the commands that follow, \
             until it expires or a save rotates the vault's seed."
        }
    }
}

/// The reuse window an unlock request offers (passlane#94): the
/// approval protocol's session cap — the one-hour tier — so the
/// approval screen's timed choice, the request's `requested_timed`
/// ceiling, and everything that honors a granted window agree on one
/// number. Only unlock requests offer it: a save's or an enrollment's
/// answer belongs to the write that asked for it (the deposit-offer's
/// boundary, passlane#77). A test pins this to
/// `Policy::default().max_session_secs`.
fn requested_session_secs() -> u32 {
    passlane_approval::policy::Policy::default().max_session_secs as u32
}

/// The message that ends the command after one rejected paste
/// (passlane#72): the verifier's precise reason, and — when the blob is
/// an envelope at all — that it does answer this command's request even
/// though the response itself did not verify. (A blob answering a
/// *different* request never reaches verification: it is refused
/// beforehand, without spending anything, by the caller's rid
/// pre-check.) Nothing here re-prompts.
fn rejected_paste_message(
    reason: &str,
    blob: &str,
    request: &PhoneRequest,
    expected_rid: &str,
) -> String {
    let mut message = format!("The pasted response was not accepted: {reason}");
    match answered_request(blob) {
        Some(answered) => {
            message.push_str(&format!(
                " It does answer this command's request {}… ({}), but the response itself did \
                 not verify.",
                short(&answered),
                request.describe()
            ));
        }
        None => message.push_str(&format!(
            " This prompt waits for request {}… ({}).",
            short(expected_rid),
            request.describe()
        )),
    }
    message.push_str(" Re-run the command to ask again.");
    message
}

/// The request id a pasted response blob says it answers: the `rid`
/// echoed in the response envelope's cleartext header, decodable even
/// when the blob is rejected (already used, expired, sealed by another
/// sender). `None` when the blob is not an approval-response envelope
/// or its header does not carry a well-formed id — an unverified
/// header is attacker-controlled, so anything that does not look like
/// a request id is refused a place in an error message.
fn answered_request(blob: &str) -> Option<String> {
    let cleaned: String = blob.chars().filter(|c| !c.is_whitespace()).collect();
    let envelope = passlane_approval::envelope::Envelope::from_base64url(&cleaned).ok()?;
    let header = envelope.header();
    let looks_like_rid = header.rid.len() == 32
        && header
            .rid
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'));
    (header.t == passlane_approval::message::MessageType::ApprovalResponse as u8 && looks_like_rid)
        .then(|| header.rid.clone())
}

/// Whether a pasted value is a request link (passlane#92): the
/// `https://…/approve.html#…` (or `pair.html#…`) link this prompt's own
/// command printed — in scheme form (`https://host/…`) or domain form
/// (`host/approve.html#…`, what a chat or terminal hand-off leaves when
/// the scheme is stripped). Whitespace is ignored: a terminal selection
/// wraps links across lines. Never true of an approval response: a
/// response envelope is base64url, whose alphabet has no `:`, `/` or
/// `.`, so neither `://` nor `.html#` can appear in one — and never of
/// a recovery-sheet secret (`passlane-vkey:v=1;k=…` carries a `:` but
/// no `://`). Recognition only: the link is not secret, but nothing
/// here needs to copy it.
pub(crate) fn looks_like_request_link(paste: &str) -> bool {
    let cleaned: String = paste.chars().filter(|c| !c.is_whitespace()).collect();
    cleaned.contains("://") || cleaned.contains(".html#")
}

/// The link transport.
pub(crate) struct LinkTransport {
    /// The approvals state directory (identity, pins, pending requests).
    dir: PathBuf,
    /// The pinned approver that holds the vault's secret.
    holder: PeerPin,
    /// Who is asking, shown on the approval screen.
    requester: String,
    /// Whether a person can be prompted.
    interactive: bool,
    store: Arc<dyn AnswerStore>,
    terminal: Arc<dyn Terminal>,
    /// Whether an agent could be auto-started (passlane#77) — asked
    /// before offering to hold a pasted answer: an offer that could not
    /// be accepted even by saying yes is noise.
    could_autostart: bool,
    /// How long to wait for an answer deposited from elsewhere. `None`
    /// waits until the request expires.
    max_wait: Option<Duration>,
    poll_interval: Duration,
    /// The approval log, for the audit trail.
    log: crate::agent::ApprovalLog,
    /// How many approvals this run has asked for (passlane#94): one
    /// command keeps one transport for its whole life — the unlock and
    /// then the save challenge the same responder — so a second
    /// `respond` is a second approval within one run.
    approvals_asked: std::sync::atomic::AtomicUsize,
    /// Whether this run landed a session of its own (an accepted
    /// deposit-offer, a timed grant's hold) — the tip and the
    /// second-approval note stay quiet then. Deliberately run-local:
    /// a session from another path could not have covered the
    /// challenge this approval just answered (the take before it
    /// would have served it), and one that predates this run's save
    /// is stale for every challenge after it — neither should silence
    /// anything (passlane#94, review round 2).
    session_held: std::sync::atomic::AtomicBool,
    /// Whether the approver granted a timed window in this run: they
    /// know the scope exists, so neither the note nor the tip teaches
    /// it again this run.
    timed_seen: std::sync::atomic::AtomicBool,
    /// Whether the timed-session tip has already been shown in this run
    /// (passlane#94): once per run, so a two-approval command is told
    /// once, not twice.
    tip_shown: std::sync::atomic::AtomicBool,
}

impl LinkTransport {
    /// The transport for a vault's holder. Whether a person can be prompted
    /// follows stdin.
    pub(crate) fn new(
        dir: &Path,
        holder: PeerPin,
        requester: impl Into<String>,
        store: Arc<dyn AnswerStore>,
    ) -> Self {
        Self {
            dir: dir.to_path_buf(),
            holder,
            requester: requester.into(),
            interactive: std::io::stdin().is_terminal(),
            store,
            terminal: Arc::new(RealTerminal),
            could_autostart: crate::session_agent::autostart_ready(),
            max_wait: None,
            poll_interval: POLL_INTERVAL,
            log: crate::agent::ApprovalLog::default_path(),
            approvals_asked: std::sync::atomic::AtomicUsize::new(0),
            session_held: std::sync::atomic::AtomicBool::new(false),
            timed_seen: std::sync::atomic::AtomicBool::new(false),
            tip_shown: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl ResponseSource for LinkTransport {
    fn respond(&self, request: &PhoneRequest) -> Result<Answer, ResponseError> {
        let challenge_hex = request.challenge_hex();

        // An answer granted earlier — `unlock --session`, or an approval
        // deposited from another terminal — is used without asking again.
        // A timed session's deadline travels with the answer: it is
        // already held until then, and nothing may extend past it.
        if let Some((response, held_until)) =
            self.store.take(&request.vault_name, &challenge_hex)
        {
            return Ok(Answer {
                response,
                origin: AnswerOrigin::SessionAgent,
                grant: held_until.map_or(AnswerGrant::Once, AnswerGrant::HeldUntil),
            });
        }

        // What the request offers for reuse (passlane#94): an unlock's
        // answer can serve every command until the next save, so its
        // request carries the timed scope the approval screen shows —
        // the approver may answer "once" as always, or grant the
        // window. A save's or an enrollment's answer belongs to the
        // write that asked for it (the deposit-offer's boundary,
        // passlane#77), so those requests stay single-use.
        let (scope, requested_timed) = match request.operation {
            Operation::Unlock => {
                let secs = requested_session_secs();
                (
                    passlane_approval::message::Scope::Timed { seconds: secs },
                    Some(secs),
                )
            }
            _ => (passlane_approval::message::Scope::Once, None),
        };
        let kind = RequestKind::from_operation(&request.operation);
        let body = approvals::challenge_request_body(
            &request.vault_id,
            &request.vault_name,
            request.operation.clone(),
            &request.challenge,
            &self.requester,
            scope,
        )
        .map_err(ResponseError::Unavailable)?;
        let emitted = approvals::emit_to(
            &self.dir,
            &self.holder,
            RequestTarget::challenge(&request.vault_name, kind, &challenge_hex),
            body.clone(),
            requested_timed,
        )
        .map_err(|e| {
            ResponseError::Unavailable(format!(
                "could not ask the holder of vault '{}': {e}",
                request.vault_name
            ))
        })?;
        self.log
            .log_challenge_request(&emitted.rid, &request.vault_name, kind.label(), &body);

        self.terminal.show(&Shown {
            request,
            link: &emitted.link,
            rid: &emitted.rid,
            exp: emitted.exp,
            redeem_until: emitted.redeem_until,
            link_on_stdout: !self.interactive,
        });
        // The exact link, on the clipboard the moment it is printed
        // (passlane#93): a person never needs a terminal selection to
        // get it into the phone app. Interactive runs only — a
        // headless command's link is relayed, not pasted, and its
        // clipboard is not ours to touch.
        if self.interactive {
            self.terminal.copy_link(&emitted.link);
        }

        // A second approval within one run (the save after the unlock,
        // passlane#94): the moment the double-ask is felt. The note is
        // quiet when the approver already granted a timed window this
        // run — they know the scope exists — and when this run landed
        // a session of its own (an accepted offer); a run whose unlock
        // rode a session never reaches a second approval here at all
        // (no request was emitted for it).
        let approvals_before = self
            .approvals_asked
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let second_in_run = approvals_before >= 1;

        let outcome = if self.interactive {
            if second_in_run
                && !self.timed_seen.load(std::sync::atomic::Ordering::SeqCst)
                && !self.session_held.load(std::sync::atomic::Ordering::SeqCst)
            {
                self.terminal.note(second_approval_note(&self.holder));
            }
            match self.answered_at_the_terminal(request, &emitted) {
                Ok(answer) => {
                    // The paste verified. A timed grant means the
                    // approver chose the hold themselves (passlane#94):
                    // the answer is deposited for exactly the window
                    // they granted, and no further question is asked. A
                    // once grant keeps the deposit-offer (passlane#77) —
                    // the CLI's own suggestion, one question, never two.
                    // Both stand down under `unlock --session`, which
                    // holds the answer itself with the requested
                    // duration and the approver's grant both applied.
                    match answer.grant {
                        AnswerGrant::Timed { until } => {
                            self.timed_seen.store(true, std::sync::atomic::Ordering::SeqCst);
                            if !crate::session_agent::explicit_hold_pending() {
                                self.hold_answer(request, &answer, until);
                            }
                        }
                        AnswerGrant::HeldUntil(_) => {}
                        AnswerGrant::Once => {
                            if !crate::session_agent::explicit_hold_pending() {
                                self.offer_to_hold(request, &answer);
                            }
                        }
                    }
                    // No session covers what comes next — nothing this
                    // run landed, no timed window granted, no explicit
                    // hold on its way — so the next command will re-ask,
                    // and the person is told, once per run, that the
                    // approval screen has a way out (passlane#94). The
                    // gating is run-local on purpose: a session from
                    // another path could not have covered the challenge
                    // just answered (the take before it would have
                    // served it), and one that predates a save is stale
                    // for every challenge after it.
                    if answer.grant == AnswerGrant::Once
                        && !self.timed_seen.load(std::sync::atomic::Ordering::SeqCst)
                        && !self.session_held.load(std::sync::atomic::Ordering::SeqCst)
                        && !crate::session_agent::explicit_hold_pending()
                        && !self.tip_shown.swap(true, std::sync::atomic::Ordering::SeqCst)
                    {
                        self.terminal.note(timed_session_tip(&self.holder));
                    }
                    Ok(answer)
                }
                Err(e) => Err(e),
            }
        } else {
            match request.operation {
                // A save cannot exit and resume: the seed it needs only
                // exists inside the save — and the enrollment's re-key
                // write is the same kind of step (its one approval is
                // minted there, passlane#89).
                Operation::Save | Operation::EnrollKey => {
                    self.answered_from_elsewhere(request, &emitted)
                }
                _ => Err(ResponseError::Unavailable(
                    self.relay_guidance(request, &emitted),
                )),
            }
        };

        let approved = outcome.is_ok();
        self.log
            .log_challenge_decision(&emitted.rid, &request.vault_name, kind.label(), approved);
        outcome
    }
}

impl LinkTransport {
    /// The deposit-offer (passlane#77): after an interactive approval is
    /// pasted and verified, offer to hold the answer in the session agent
    /// so it outlives this process — the "one approval per command"
    /// degradation of a missing agent becomes "one approval per sitting"
    /// without anyone running a daemon by hand. Returns whether a
    /// session ended up held (the caller's tip gating, passlane#94).
    ///
    /// Boundaries:
    ///
    /// - **Interactive approvals only** — we are in the interactive arm
    ///   of `respond`, and the terminal's own confirm declines (never
    ///   blocks) when there is nobody to ask.
    /// - **Unlock approvals only**: the answer that opened the vault
    ///   serves the next command too (the seed stands until a save). A
    ///   save's answer belongs to the save that asked for it, and an
    ///   enrollment's approval completes the enrollment — the vault it
    ///   re-keyed asks for itself on the next command, and nothing
    ///   about the ceremony outlives the ceremony.
    /// - **Only when holding could work**: an agent is running, or one
    ///   would be auto-started on acceptance. Nothing is asked when
    ///   neither holds.
    /// - **Declining — or a refused deposit — changes nothing**: the
    ///   command proceeds with the answer it already has; the agent's
    ///   cap rules are obeyed, never bent.
    fn offer_to_hold(&self, request: &PhoneRequest, answer: &Answer) {
        if request.operation != Operation::Unlock {
            return;
        }
        if !self.store.is_running() && !self.could_autostart {
            return;
        }
        let question = format!(
            "Hold this approval in the session agent for {} minutes, so commands until then \
             do not ask the phone again?",
            crate::session_agent::DEPOSIT_SESSION_SECS / 60,
        );
        if !self.terminal.confirm(&question) {
            return;
        }
        // Zeroized: this is the phone's unlock factor in the clear — the
        // agent copies it into its own zeroizing buffers, and this copy
        // must not linger in freed heap memory after the deposit.
        let answer_hex = Zeroizing::new(passlane_approval::encoding::hex_encode(&answer.response));
        self.deposit_answer(request, &answer_hex, crate::session_agent::DEPOSIT_SESSION_SECS);
    }

    /// A timed-scoped approval's hold (passlane#94): the approver chose
    /// the window on the approval screen, so the answer is deposited for
    /// exactly what remains of it — the verifier's deadline, not a
    /// fresh window from deposit time — and no question is asked, the
    /// choice was theirs. A grant whose window has already passed is
    /// not deposited at all. The boundaries the deposit-offer checks do
    /// not apply: an approver who granted a timed scope from a request
    /// whose CLI could not hold it still gets their answer used (this
    /// command proceeds either way) and a warning naming what is
    /// missing — the vault is already open, the hold was the
    /// approver's wish, not this command's requirement.
    fn hold_answer(&self, request: &PhoneRequest, answer: &Answer, until: u64) {
        let remaining = until.saturating_sub(crate::approvals::now_secs());
        if remaining == 0 {
            self.terminal
                .note("Warning: the approval was not held: its reuse window has passed.");
            return;
        }
        // Zeroized: same as the deposit-offer's copy — the phone's
        // unlock factor in the clear, on its way to the agent's own
        // zeroizing buffers.
        let answer_hex = Zeroizing::new(passlane_approval::encoding::hex_encode(&answer.response));
        let secs = remaining.min(u32::MAX as u64) as u32;
        self.deposit_answer(request, &answer_hex, secs);
    }

    /// Deposit the answer and report the outcome as a note: held until
    /// when, or a warning naming what is missing. Never a failure — the
    /// command already has its answer. A landed hold is this run's own
    /// session, which the tip and the second-approval note respect.
    fn deposit_answer(
        &self,
        request: &PhoneRequest,
        answer_hex: &Zeroizing<String>,
        secs: u32,
    ) {
        match self
            .store
            .deposit(&request.vault_name, &request.challenge_hex(), answer_hex, secs)
        {
            Ok(until) => {
                let when = chrono::DateTime::from_timestamp(i64::try_from(until).unwrap_or(0), 0)
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_else(|| format!("+{secs}s"));
                self.terminal.note(&format!(
                    "Held until {when} (memory only): until then, commands on vault '{}' do not \
                     ask the phone again. 'passlane lock' or 'passlane sessions revoke' drops it \
                     early.",
                    request.vault_name
                ));
                self.session_held.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Err(why) => {
                self.terminal
                    .note(&format!("Warning: the approval was not held: {why}"));
            }
        }
    }

    /// The response is pasted here and used at once. One paste, one
    /// verdict (passlane#72): a rejected paste ends the command with the
    /// reason and the re-run guidance instead of re-prompting — a second
    /// prompt for the same request invites pasting the same dead blob
    /// again, which is exactly what the retry loop used to produce.
    ///
    /// Two exceptions, both guided refusals that keep the prompt live
    /// because nothing was spent and the paste is not a dead blob, it
    /// is the wrong *kind* of string — the natural mixups when both
    /// ends of the ceremony paste long opaque values:
    ///
    /// - a recovery-sheet secret (passlane#88), refused with guidance
    ///   naming the phone as the secret's destination;
    /// - a request link (passlane#92) — this command's own link, on its
    ///   way to the phone app — refused with guidance naming the
    ///   response the prompt waits for.
    ///
    /// The returned [`Answer`] carries the scope the approver granted:
    /// a timed window is their chosen bound, and every later hold
    /// respects it (passlane#94).
    fn answered_at_the_terminal(
        &self,
        request: &PhoneRequest,
        emitted: &EmittedRequest,
    ) -> Result<Answer, ResponseError> {
        let prompt = format!(
            "Paste the approval response for {} (leave empty to cancel)",
            request.describe()
        );
        let blob = loop {
            // No prompt — the first, or any after a guided refusal —
            // once the request's answers can no longer be redeemed:
            // there is nothing a paste could still land in, and a
            // person who keeps pasting the sheet secret must be told
            // the request is dead instead of being re-prompted forever.
            // That is the total-lifetime bound, not the request's
            // expiry — an in-time decision stays redeemable past it
            // (SPEC §4, passlane#73).
            if crate::approvals::now_secs() >= emitted.redeem_until {
                return Err(ResponseError::Unavailable(format!(
                    "request {}… ({}) expired before a response was pasted; re-run the command \
                     to ask again",
                    short(&emitted.rid),
                    request.describe()
                )));
            }
            // A paste is secret material until recognized otherwise — a
            // recovery-sheet secret is the vault's key — so it is
            // zeroized: a refused paste is scrubbed on retry, a
            // verified one at scope exit, and neither lingers in freed
            // memory (the recovery prompt's own protection).
            let Some(blob) = self.terminal.read_response(&prompt).map(Zeroizing::new) else {
                return Err(ResponseError::Unavailable(
                    "cancelled at the terminal: no response was given".into(),
                ));
            };
            if looks_like_sheet_secret(&blob) {
                self.terminal.note(sheet_secret_guidance());
                continue;
            }
            if looks_like_request_link(&blob) {
                self.terminal.note(request_link_guidance());
                continue;
            }
            break blob;
        };
        // The response must answer the request this command emitted, not
        // any other pending one — and that is checked from the
        // envelope's cleartext header BEFORE verification, because a
        // verified response spends the request it answers (replay
        // nonce, consumed/denied state): a blob belonging to another
        // command must not burn that command's approval.
        if let Some(answered) = answered_request(&blob)
            && answered != emitted.rid
        {
            return Err(ResponseError::Unavailable(
                self.wrong_request_message(&answered, request, emitted),
            ));
        }
        // The verifier hands the answer over before recording anything;
        // here it is used immediately, so the request ends as consumed.
        // The scope rides along: it is the approver's choice of how far
        // the answer may reach (passlane#94).
        let handed = std::cell::RefCell::new(None);
        let verified =
            approvals::verify_response(&self.dir, &blob, Disposition::ConsumeNow, &|handoff| {
                *handed.borrow_mut() = Some((
                    Zeroizing::new(handoff.response.to_vec()),
                    handoff.scope,
                ));
                Ok(())
            });
        match verified {
            Ok(verified) => match verified.outcome {
                ApproveOutcome::Allowed { until, .. } => {
                    // verify_response refuses a challenge request
                    // approved without an answer, so this is Some.
                    let Some((response, scope)) = handed.into_inner() else {
                        return Err(ResponseError::Unavailable(
                            "the approved response carried no answer".into(),
                        ));
                    };
                    Ok(Answer {
                        response,
                        origin: AnswerOrigin::LinkTransport,
                        // The approver's chosen reuse window travels with
                        // the answer, as the verifier's own deadline for
                        // the grant — nothing downstream may hold the
                        // answer past it (passlane#94).
                        grant: match scope {
                            passlane_approval::message::Scope::Once => AnswerGrant::Once,
                            passlane_approval::message::Scope::Timed { .. } => {
                                AnswerGrant::Timed { until }
                            }
                        },
                    })
                }
                ApproveOutcome::Denied { reason, .. } => Err(ResponseError::Denied(
                    reason.unwrap_or_else(|| "no reason given".into()),
                )),
            },
            Err(e) => Err(ResponseError::Unavailable(rejected_paste_message(
                &e,
                &blob,
                request,
                &emitted.rid,
            ))),
        }
    }

    /// Why a pasted blob answering request `answered` does not satisfy
    /// this command's prompt: what that request's state is (already
    /// used, denied, still waiting on its own command — read from the
    /// pending store, without touching anything), next to the request
    /// this prompt waits for. Nothing was spent in producing it.
    fn wrong_request_message(
        &self,
        answered: &str,
        request: &PhoneRequest,
        emitted: &EmittedRequest,
    ) -> String {
        let state = PendingStore::load(&self.dir)
            .ok()
            .and_then(|pending| pending.find(answered).cloned());
        let why = match state {
            Some(record) => match record.state {
                RequestState::Consumed => " (already approved and used)".to_string(),
                RequestState::Granted { .. } => " (already approved)".to_string(),
                RequestState::Denied => " (already denied)".to_string(),
                RequestState::Pending => {
                    // Pending past its expiry is not necessarily dead: an
                    // in-time decision may still be redeemed until the
                    // total-lifetime bound (SPEC §4, passlane#73), and the
                    // other command may be waiting on exactly that.
                    let policy = passlane_approval::policy::Policy::default();
                    let decision_deadline = (record.exp + 2 * policy.max_clock_skew_secs)
                        .min(policy.redemption_deadline(record.created, record.exp));
                    if crate::approvals::now_secs() >= decision_deadline {
                        " (expired)".to_string()
                    } else {
                        " (another command's live request)".to_string()
                    }
                }
            },
            None => " (no pending request with that id — it may have expired and been pruned)"
                .to_string(),
        };
        format!(
            "That response answers request {}{}{}; this prompt waits for request {}… ({}). It \
             was not used, and nothing was spent. Re-run the command to ask again.",
            short(answered),
            "…",
            why,
            short(&emitted.rid),
            request.describe()
        )
    }

    /// Someone elsewhere approves and runs `passlane approve --response`;
    /// the answer is deposited with the session agent. Wait for it.
    fn answered_from_elsewhere(
        &self,
        request: &PhoneRequest,
        emitted: &EmittedRequest,
    ) -> Result<Answer, ResponseError> {
        if !self.store.is_running() {
            // What cannot exit and be re-run, and why: the seed the
            // request answers only exists during this command's own
            // write, so an approval given to it dies with it.
            let (what, when) = match request.operation {
                Operation::Save => ("Saving", "during the save"),
                // EnrollKey is the only other operation that gets here.
                _ => ("Enrolling", "during the re-key write"),
            };
            return Err(ResponseError::Unavailable(format!(
                "{} {} needs a response to a seed that only exists {}, so this command \
                 cannot exit and be re-run: start 'passlane-agent' (see \
                 docs/features/session-agent.md) so 'passlane approve --response' can hand the \
                 answer over, then run the command again — or run it in an interactive \
                 terminal.",
                self.relay_guidance(request, emitted),
                what,
                when
            )));
        }
        // Wait as long as an answer can still be redeemed: the approver
        // decides inside the request window, but the relay round trip —
        // and `passlane approve --response` — may land after it, until
        // the request's total-lifetime bound (SPEC §4, passlane#73).
        let left = emitted
            .redeem_until
            .saturating_sub(crate::approvals::now_secs())
            .max(1);
        let deadline = Instant::now() + self.max_wait.unwrap_or(Duration::from_secs(left));
        loop {
            if let Some((response, held_until)) = self
                .store
                .take(&request.vault_name, &request.challenge_hex())
            {
                return Ok(Answer {
                    response,
                    origin: AnswerOrigin::SessionAgent,
                    grant: held_until.map_or(AnswerGrant::Once, AnswerGrant::HeldUntil),
                });
            }
            // A refusal recorded by `passlane approve --response` ends the
            // wait; without this the command would sit until expiry.
            if let Ok(pending) = PendingStore::load(&self.dir)
                && let Some(record) = pending.find(&emitted.rid)
                && record.state == RequestState::Denied
            {
                return Err(ResponseError::Denied(
                    "the approver denied the request".into(),
                ));
            }
            if Instant::now() >= deadline {
                return Err(ResponseError::Unavailable(format!(
                    "no response arrived for request {}… in time; re-run the command to ask \
                     again",
                    short(&emitted.rid)
                )));
            }
            std::thread::sleep(self.poll_interval);
        }
    }

    /// What to do when the link is out and this command cannot take the
    /// answer itself.
    fn relay_guidance(&self, request: &PhoneRequest, emitted: &EmittedRequest) -> String {
        let verb = match request.operation {
            Operation::Unlock => "open",
            Operation::Save => "save",
            Operation::EnrollKey => "enroll the phone-held key for",
            Operation::Reveal { .. } => "proceed with",
        };
        // A request minted inside this command's own write cannot be
        // answered by a re-run — the next run mints a fresh challenge —
        // so only an open (or reveal) tells the owner to re-run; the
        // write-shaped ones point at the agent instead (the caller
        // prefixes the same message with why).
        let resume = match request.operation {
            Operation::Save | Operation::EnrollKey => "",
            _ => " and re-run this command",
        };
        let mut text = format!(
            "Vault '{}' needs its phone-held key to {verb} it (request {}…). The approval \
             request has been emitted: scan the QR code or relay the link to the holder, \
             approve it there, then run 'passlane approve --response <blob-from-the-holder>'{resume}.",
            request.vault_name,
            short(&emitted.rid)
        );
        if !self.store.is_running() {
            text.push_str(
                " The session agent is not running, so there is nowhere to keep that answer: \
                 start 'passlane-agent', or run this command in an interactive terminal and \
                 paste the response at its prompt.",
            );
        }
        text
    }
}

/// The pinned approver that holds a vault's key, by the encryption key id
/// the registry records.
pub(crate) fn holder_pin(dir: &Path, holder_kid: &str) -> Result<PeerPin, Error> {
    let peers = approvals::load_peers_pinned(dir).map_err(|e| Error::new(&e))?;
    peers
        .iter()
        .find(|peer| peer.enc_kid().ok().as_deref() == Some(holder_kid))
        .cloned()
        .ok_or_else(|| {
            let mut message = format!(
                "The device that holds the key for this vault (approver {holder_kid}) is no \
                 longer pinned, so it cannot be asked for the challenge response."
            );
            if peers.is_empty() {
                message.push_str(
                    " Recovering needs the recovery sheet: 'passlane hwkey remove --secret' \
                     opens the vault without the holder and removes its key. Pairing again \
                     creates a new device identity that does not hold this vault's key, so \
                     after recovering, pair ('passlane approvals pair') and enroll the \
                     key again ('passlane hwkey add --phone').",
                );
            } else {
                let pinned: Vec<String> = peers
                    .iter()
                    .map(|peer| match peer.enc_kid() {
                        Ok(kid) => format!("'{}' ({kid})", peer.label),
                        Err(_) => format!("'{}'", peer.label),
                    })
                    .collect();
                message.push_str(&format!(
                    " Pinned approvers: {}. Pairing again creates a new device identity \
                     that does not hold this vault's key, so recovering needs the recovery \
                     sheet: 'passlane hwkey remove --secret', then pair ('passlane approvals \
                     pair') and enroll again ('passlane hwkey add --phone').",
                    pinned.join(", ")
                ));
            }
            message.push_str(
                " If that device is lost, recover with the recovery sheet: 'passlane hwkey \
                 remove --secret'.",
            );
            Error::new(&message)
        })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::approvals::{
        load_identity, mock_page, mock_page_answer, mock_page_answer_at, pin_approver,
    };
    use passlane_approval::keys::IdentityKeys;
    use passlane_approval::message::Decision;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An in-memory stand-in for the session agent's held answers:
    /// the answer bytes, and whether a live session keeps holding them
    /// (its expiry) — a single-use answer has none and dies on the
    /// first take, exactly as the agent consumes once-scoped grants.
    type Held = (Vec<u8>, Option<u64>);

    /// An in-memory stand-in for the session agent's held answers.
    #[derive(Default)]
    pub(crate) struct MemoryStore {
        answers: Mutex<HashMap<(String, String), Held>>,
        takes: AtomicUsize,
        deposits: AtomicUsize,
    }

    impl MemoryStore {
        /// Deposit a single-use answer: consumed by the command that
        /// takes it, as `passlane approve --response` deposits.
        pub(crate) fn deposit(&self, vault: &str, challenge_hex: &str, answer: [u8; 20]) {
            self.answers.lock().unwrap().insert(
                (vault.to_string(), challenge_hex.to_string()),
                (answer.to_vec(), None),
            );
        }

        /// Deposit an answer a live timed session keeps holding after it
        /// is taken — what a timed approval or `unlock --session`
        /// leaves behind.
        pub(crate) fn deposit_timed(&self, vault: &str, challenge_hex: &str, answer: [u8; 20]) {
            self.answers.lock().unwrap().insert(
                (vault.to_string(), challenge_hex.to_string()),
                (answer.to_vec(), Some(crate::approvals::now_secs() + 3600)),
            );
        }

        pub(crate) fn takes(&self) -> usize {
            self.takes.load(Ordering::SeqCst)
        }

        /// How many times the deposit-offer's acceptance reached the store.
        pub(crate) fn deposits(&self) -> usize {
            self.deposits.load(Ordering::SeqCst)
        }

        /// Whether an answer is held for exactly this vault and challenge.
        pub(crate) fn holds(&self, vault: &str, challenge_hex: &str) -> bool {
            self.answers
                .lock()
                .unwrap()
                .contains_key(&(vault.to_string(), challenge_hex.to_string()))
        }
    }

    impl AnswerStore for MemoryStore {
        fn take(
            &self,
            vault: &str,
            challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            self.takes.fetch_add(1, Ordering::SeqCst);
            let key = (vault.to_string(), challenge_hex.to_string());
            let mut answers = self.answers.lock().unwrap();
            // The agent's own semantics: a timed session serves every
            // fetch until it expires (nothing is consumed, and its
            // expiry travels with the answer); a single-use answer is
            // consumed by the one command that takes it.
            let expiry = answers.get(&key)?.1;
            match expiry {
                // A live timed session: served, kept for the next fetch.
                Some(later) if later > crate::approvals::now_secs() => {
                    let answer = answers[&key].0.clone();
                    Some((Zeroizing::new(answer), expiry))
                }
                // An expired timed session: gone, and removed so the
                // next ask mints a fresh request.
                Some(_) => {
                    answers.remove(&key);
                    None
                }
                // A single-use answer: consumed by this very fetch.
                None => answers.remove(&key).map(|(answer, _)| (Zeroizing::new(answer), None)),
            }
        }

        fn is_running(&self) -> bool {
            true
        }

        fn deposit(
            &self,
            vault: &str,
            challenge_hex: &str,
            answer_hex: &str,
            secs: u32,
        ) -> Result<u64, String> {
            self.deposits.fetch_add(1, Ordering::SeqCst);
            let answer = passlane_approval::encoding::hex_decode(answer_hex)
                .map_err(|e| format!("malformed answer: {e}"))?;
            self.answers.lock().unwrap().insert(
                (vault.to_string(), challenge_hex.to_string()),
                (answer, Some(crate::approvals::now_secs() + secs as u64)),
            );
            Ok(crate::approvals::now_secs() + secs as u64)
        }
    }

    /// A session agent that is not running.
    pub(crate) struct NoAgent;

    impl AnswerStore for NoAgent {
        fn take(
            &self,
            _vault: &str,
            _challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            None
        }

        fn is_running(&self) -> bool {
            false
        }

        fn deposit(
            &self,
            _vault: &str,
            _challenge_hex: &str,
            _answer_hex: &str,
            _secs: u32,
        ) -> Result<u64, String> {
            Err("the session agent is not running".into())
        }
    }

    /// What a scripted terminal was shown, without borrows.
    #[derive(Debug, Clone)]
    struct ShownRecord {
        describe: String,
        link: String,
        rid: String,
        link_on_stdout: bool,
    }

    /// A scripted terminal. `on_show` runs when the request appears — it
    /// stands in for whoever approves while the command waits — and
    /// `on_read` produces each paste, given what was shown last.
    /// `confirm_answers` supplies the person's yes/no answers to the
    /// deposit-offer (empty = always decline), and `confirmations` counts
    /// how often the offer was made at all. `copied` records the links
    /// the clipboard was handed (passlane#93).
    struct ScriptedTerminal {
        shown: Mutex<Vec<ShownRecord>>,
        prompts: AtomicUsize,
        /// Guidance shown between pastes (passlane#88's and #92's notes,
        /// the held-session notices, the tips).
        notes: Mutex<Vec<String>>,
        confirmations: AtomicUsize,
        confirm_answers: Mutex<std::collections::VecDeque<bool>>,
        /// The links offered to the clipboard (passlane#93).
        copied: Mutex<Vec<String>>,
        on_show: Mutex<Option<OnShow>>,
        on_read: OnRead,
    }

    /// What a scripted terminal does when a request appears.
    type OnShow = Box<dyn FnOnce(&ShownRecord) + Send>;
    /// What it pastes for one, given what was shown last.
    type OnRead = Box<dyn Fn(&ShownRecord) -> Option<String> + Send + Sync>;

    impl ScriptedTerminal {
        fn new(on_show: Option<OnShow>, on_read: OnRead) -> Self {
            Self {
                shown: Mutex::new(Vec::new()),
                prompts: AtomicUsize::new(0),
                notes: Mutex::new(Vec::new()),
                confirmations: AtomicUsize::new(0),
                confirm_answers: Mutex::new(std::collections::VecDeque::new()),
                copied: Mutex::new(Vec::new()),
                on_show: Mutex::new(on_show),
                on_read,
            }
        }

        fn with_confirm_answers(self, answers: Vec<bool>) -> Self {
            *self.confirm_answers.lock().unwrap() = answers.into();
            self
        }

        fn shown(&self) -> Vec<ShownRecord> {
            self.shown.lock().unwrap().clone()
        }

        /// How many times a paste was asked for — the one-paste rule
        /// (passlane#72) is asserted against this.
        fn prompts(&self) -> usize {
            self.prompts.load(Ordering::SeqCst)
        }

        /// The guidance shown between pastes (passlane#88's and #92's
        /// notes, the held-session notices, the tips).
        fn notes(&self) -> Vec<String> {
            self.notes.lock().unwrap().clone()
        }

        /// How many times the deposit-offer was made (passlane#77).
        fn confirmations(&self) -> usize {
            self.confirmations.load(Ordering::SeqCst)
        }

        /// The links offered to the clipboard (passlane#93).
        fn copied_links(&self) -> Vec<String> {
            self.copied.lock().unwrap().clone()
        }
    }

    impl Terminal for ScriptedTerminal {
        fn show(&self, shown: &Shown<'_>) {
            let record = ShownRecord {
                describe: shown.request.describe().to_string(),
                link: shown.link.to_string(),
                rid: shown.rid.to_string(),
                link_on_stdout: shown.link_on_stdout,
            };
            self.shown.lock().unwrap().push(record.clone());
            if let Some(on_show) = self.on_show.lock().unwrap().take() {
                on_show(&record);
            }
        }

        fn read_response(&self, _prompt: &str) -> Option<String> {
            self.prompts.fetch_add(1, Ordering::SeqCst);
            let shown = self.shown.lock().unwrap();
            (self.on_read)(
                shown
                    .last()
                    .expect("a paste is read only after a request is shown"),
            )
        }

        fn note(&self, message: &str) {
            self.notes.lock().unwrap().push(message.to_string());
        }

        fn confirm(&self, _question: &str) -> bool {
            self.confirmations.fetch_add(1, Ordering::SeqCst);
            self.confirm_answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(false)
        }

        fn copy_link(&self, link: &str) {
            self.copied.lock().unwrap().push(link.to_string());
        }
    }

    type PageKeys = (IdentityKeys, IdentityKeys, p256::ecdsa::SigningKey);

    /// The pinned page's signed answer to a shown request.
    fn page_answer(keys: &PageKeys, shown: &ShownRecord, answer: Option<[u8; 20]>) -> String {
        page_answer_scoped(keys, shown, answer, passlane_approval::message::Scope::Once)
    }

    /// The pinned page's signed answer with a granted reuse scope —
    /// the timed choice of the approval screen's picker (passlane#94).
    fn page_answer_scoped(
        keys: &PageKeys,
        shown: &ShownRecord,
        answer: Option<[u8; 20]>,
        scope: passlane_approval::message::Scope,
    ) -> String {
        let (cli, page, passkey) = keys;
        mock_page_answer(cli, page, passkey, &shown.rid, Decision::Allow, answer, scope)
            .to_base64url()
    }

    fn page_denial(keys: &PageKeys, shown: &ShownRecord, reason: &str) -> String {
        let (cli, page, passkey) = keys;
        mock_page_answer(
            cli,
            page,
            passkey,
            &shown.rid,
            Decision::Deny {
                reason: Some(reason.into()),
            },
            None,
            passlane_approval::message::Scope::Once,
        )
        .to_base64url()
    }

    /// What a test's terminal needs to act as the page or as
    /// `passlane approve --response`: the page's keys, the approvals
    /// directory, and the session agent's store (when one is running).
    struct Env {
        keys: Arc<Mutex<PageKeys>>,
        dir: PathBuf,
        agent: Option<Arc<MemoryStore>>,
    }

    type TerminalFactory = Box<dyn FnOnce(Env) -> Arc<ScriptedTerminal>>;

    /// A scratch approvals state with a pinned page and a transport
    /// against it.
    struct Rig {
        /// Keeps the scratch directories alive; the field is never read.
        #[allow(dead_code)]
        state: tempfile::TempDir,
        dir: PathBuf,
        log_path: PathBuf,
        transport: LinkTransport,
        /// The scripted terminal, to inspect what the person was shown.
        terminal: Arc<ScriptedTerminal>,
        /// The session agent's store, when one is running.
        agent: Option<Arc<MemoryStore>>,
        /// The vault's current seed: `[0x5a; 32]` at first, rotated by
        /// every `ask(Operation::Save)` (see `ask`).
        seed: Mutex<[u8; 32]>,
    }

    /// Fresh seeds for the rigs' saves, so two rigs' post-save
    /// challenges never collide.
    static NEXT_RIG_SEED: AtomicUsize = AtomicUsize::new(0);

    impl Rig {
        /// `interactive`: a person can be prompted. `agent_running`: a
        /// session agent can hold answers. `terminal` builds what the
        /// person (or the approving owner) does. The rig never claims an
        /// agent could be auto-started — tests must not spawn daemons.
        fn new(interactive: bool, agent_running: bool, terminal: TerminalFactory) -> Self {
            let state = tempfile::tempdir().unwrap();
            let dir = state.path().join("approvals");
            std::fs::create_dir_all(&dir).unwrap();
            let (pin, page, passkey) = mock_page();
            pin_approver(&dir, pin.clone(), None).unwrap();
            let keys = Arc::new(Mutex::new((load_identity(&dir).unwrap(), page, passkey)));
            let agent = agent_running.then(|| Arc::new(MemoryStore::default()));
            let store: Arc<dyn AnswerStore> = match &agent {
                Some(agent) => agent.clone(),
                None => Arc::new(NoAgent),
            };
            let terminal = terminal(Env {
                keys,
                dir: dir.clone(),
                agent: agent.clone(),
            });
            let shown_terminal = terminal.clone();
            let log_path = state.path().join("approvals.log");
            let transport = LinkTransport {
                dir: dir.clone(),
                holder: pin,
                requester: "tester".into(),
                interactive,
                store,
                terminal,
                could_autostart: false,
                // Generous: no test should ever be able to wait this long,
                // so a wait that ends does so because of what it found.
                max_wait: Some(Duration::from_secs(30)),
                poll_interval: Duration::from_millis(5),
                log: crate::agent::ApprovalLog::at(&log_path),
                approvals_asked: AtomicUsize::new(0),
                session_held: std::sync::atomic::AtomicBool::new(false),
                timed_seen: std::sync::atomic::AtomicBool::new(false),
                tip_shown: std::sync::atomic::AtomicBool::new(false),
            };
            Self {
                state,
                dir,
                log_path,
                transport,
                terminal: shown_terminal,
                agent,
                seed: Mutex::new([0x5a; 32]),
            }
        }

        fn ask(&self, operation: Operation) -> Result<Answer, ResponseError> {
            // The vault's KDF seed as the rig models it: every save
            // generates a fresh one (keepass-ng does so inside the
            // write) and every later challenge — the unlocks that
            // follow — uses it. Repeated unlocks without a save in
            // between reuse the same seed, as the file's does.
            let challenge = match operation {
                Operation::Save => {
                    let mut seed = [0u8; 32];
                    seed[0] = (0x80 + (NEXT_RIG_SEED.fetch_add(1, Ordering::SeqCst) % 0x40)) as u8;
                    *self.seed.lock().unwrap() = seed;
                    seed
                }
                _ => *self.seed.lock().unwrap(),
            };
            self.transport.respond(&PhoneRequest {
                vault_id: "work".into(),
                vault_name: "work".into(),
                operation,
                challenge,
            })
        }

        fn terminal(&self) -> &ScriptedTerminal {
            &self.terminal
        }

        fn agent(&self) -> &MemoryStore {
            self.agent.as_ref().expect("this rig has a running agent")
        }

        fn pending(&self) -> Vec<crate::approvals::pending::PendingRequest> {
            PendingStore::load(&self.dir).unwrap().records().to_vec()
        }

        fn log_lines(&self) -> Vec<serde_json::Value> {
            // No log file means nothing was ever logged.
            let Ok(text) = std::fs::read_to_string(&self.log_path) else {
                return Vec::new();
            };
            text.lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
    }

    const ANSWER: [u8; 20] = [0x77; 20];

    /// The recovery-sheet secret of passlane#88's desk verification: what
    /// a photograph of the sheet's QR yields, pasted bare.
    const SHEET_SECRET: &str = "7241754c592f2bcee9ced8b12e5966d8a967db12";

    /// A terminal that pastes whatever `paste` decides, as the page would.
    fn pasting(
        paste: impl Fn(&PageKeys, &ShownRecord) -> Option<String> + Send + Sync + 'static,
    ) -> TerminalFactory {
        Box::new(move |env: Env| {
            Arc::new(ScriptedTerminal::new(
                None,
                Box::new(move |shown| paste(&env.keys.lock().unwrap(), shown)),
            ))
        })
    }

    /// A terminal whose person does as told while the command waits.
    fn reacting(
        react: impl FnOnce(&PageKeys, &Path, &MemoryStore, &ShownRecord) + Send + 'static,
    ) -> TerminalFactory {
        Box::new(move |env: Env| {
            let on_show = {
                let keys = env.keys.clone();
                let dir = env.dir.clone();
                let agent = env.agent.clone();
                move |shown: &ShownRecord| {
                    let agent = agent.expect("reacting needs a running agent");
                    react(&keys.lock().unwrap(), &dir, &agent, shown)
                }
            };
            Arc::new(ScriptedTerminal::new(
                Some(Box::new(on_show)),
                Box::new(|_| None),
            ))
        })
    }

    #[test]
    fn a_fresh_answer_store_never_serves_a_cached_answer() {
        // Registering an existing phone-protected vault must prove the
        // SELECTED holder can answer: a cached answer came from whichever
        // holder answered an earlier command, so it is never served —
        // while an answer this flow's own approval produced may still be
        // deposited for the next command.
        let inner = Arc::new(MemoryStore::default());
        inner.deposit("work", "cafe01", [1u8; 20]);
        let fresh = FreshAnswerStore::new(inner.clone());
        assert!(
            AnswerStore::take(&fresh, "work", "cafe01").is_none(),
            "the cached answer is not served"
        );
        assert!(fresh.is_running());
        AnswerStore::deposit(&fresh, "work", "beef02", &"11".repeat(20), 900).unwrap();
        assert!(
            inner.holds("work", "beef02"),
            "deposits still work, for the commands that follow"
        );
    }

    #[test]
    fn interactive_answer_is_pasted_verified_and_used_at_once() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(page_answer(keys, shown, Some(ANSWER)))),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The person was told what for, given the link and the QR target.
        let shown = rig.terminal().shown();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].describe, "opening vault 'work'");
        assert!(shown[0].link.contains("/approve.html#"));
        assert!(
            !shown[0].link_on_stdout,
            "interactive: the link stays on stderr"
        );

        // Used the moment it arrived: the request is spent, not left as a
        // grant, so the same response cannot be presented again.
        let pending = rig.pending();
        assert_eq!(pending[0].state, RequestState::Consumed);
        assert_eq!(pending[0].link.as_deref(), Some(shown[0].link.as_str()));
    }

    #[test]
    fn interactive_denial_is_reported_with_its_reason() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(page_denial(keys, shown, "not while I am away"))),
        );
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert_eq!(err, ResponseError::Denied("not while I am away".into()));
        assert_eq!(rig.pending()[0].state, RequestState::Denied);
    }

    #[test]
    fn interactive_a_bad_paste_ends_the_command_after_one_prompt() {
        // passlane#72: one paste, one verdict. A malformed blob is not a
        // reason to re-prompt — re-prompting invites pasting the same
        // dead thing again — so the command ends, saying what was
        // expected and what to do.
        let rig = Rig::new(true, false, pasting(|_, _| Some("not an envelope".into())));
        let err = rig.ask(Operation::Save).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(message.contains("not accepted"), "{message}");
        assert!(
            message.contains("is not a valid envelope"),
            "the verifier's reason is carried through: {message}"
        );
        assert!(
            message.contains("Re-run the command to ask again"),
            "{message}"
        );
        // One prompt, no second chance: a malformed paste is not a reason
        // to re-prompt — re-prompting invites pasting the same dead thing
        // again.
        assert_eq!(rig.terminal().prompts(), 1);
        // Nothing was released: a bad paste is not a decision, so the
        // request is still only pending until it expires.
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    #[test]
    fn interactive_a_sheet_secret_paste_is_guided_and_the_prompt_stays_live() {
        // The desk-verification trap (passlane#88): the recovery sheet's
        // secret, photographed and pasted at the response prompt — bare,
        // then as the versioned payload a scan of a versioned QR yields.
        // Each paste is refused with guidance naming the phone as the
        // secret's destination, the prompt stays live, and the response
        // the prompt actually wants still works: nothing was spent on
        // the refusals.
        let paste = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            false,
            pasting({
                let paste = paste.clone();
                move |keys, shown| match paste.fetch_add(1, Ordering::SeqCst) {
                    0 => Some(SHEET_SECRET.into()),
                    1 => Some(format!("passlane-vkey:v=1;k={SHEET_SECRET}")),
                    _ => Some(page_answer(keys, shown, Some(ANSWER))),
                }
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The prompt stayed live through both refusals.
        assert_eq!(rig.terminal().prompts(), 3);
        // Each refusal was answered with the guidance, naming the phone
        // as the secret's destination — and never echoing the secret
        // itself. The completed approval then draws the session tip
        // (passlane#94: nothing is held, so the next command re-asks).
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 3, "{notes:?}");
        for note in &notes[..2] {
            assert!(note.contains("recovery-sheet secret"), "{note}");
            assert!(note.contains("It belongs on the phone"), "{note}");
            assert!(
                note.contains(
                    "the enrollment's type-the-secret-back step, or a recovery \
                     re-import"
                ),
                "{note}"
            );
            assert!(
                note.contains(
                    "This prompt wants the response the phone app copies after you approve"
                ),
                "{note}"
            );
            assert!(
                !note.contains(SHEET_SECRET),
                "the secret is never echoed: {note}"
            );
        }
        assert!(
            notes[2].contains("unlock --session' holds one approval"),
            "the completion tip: {notes:?}"
        );
        // The refusals spent nothing: one request, consumed by the one
        // real response — the sheet pastes left it untouched.
        let pending = rig.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state, RequestState::Consumed);
    }

    /// The other natural mixup (passlane#92): pasting the request link
    /// — this command's own link, on its way into the phone app — at
    /// the response prompt. Scheme form and the domain form a
    /// stripped-scheme hand-off leaves, each refused with guidance
    /// naming the app as the link's destination, the prompt stays
    /// live, and the response the prompt wants still works.
    #[test]
    fn interactive_a_request_link_paste_is_guided_and_the_prompt_stays_live() {
        let paste = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            false,
            pasting({
                let paste = paste.clone();
                move |keys, shown| match paste.fetch_add(1, Ordering::SeqCst) {
                    // The link exactly as this command printed it.
                    0 => Some(shown.link.clone()),
                    // The domain form: what a chat or terminal hand-off
                    // leaves when the scheme is stripped.
                    1 => Some(
                        shown
                            .link
                            .trim_start_matches("https://")
                            .split_whitespace()
                            .collect::<String>(),
                    ),
                    _ => Some(page_answer(keys, shown, Some(ANSWER))),
                }
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The prompt stayed live through both refusals.
        assert_eq!(rig.terminal().prompts(), 3);
        // Each was answered with the guidance naming where the link
        // goes and what this prompt wants instead.
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 3, "{notes:?}");
        for note in &notes[..2] {
            assert!(note.contains("request link"), "{note}");
            assert!(note.contains("it goes in the phone app, not here"), "{note}");
            assert!(
                note.contains(
                    "the response the app copies after you approve (a bare base64url blob, \
                     no URL)"
                ),
                "{note}"
            );
        }
        // The refusals spent nothing: one request, consumed by the one
        // real response.
        let pending = rig.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state, RequestState::Consumed);
    }

    #[test]
    fn interactive_request_link_guidance_still_cancels() {
        // As with the sheet guidance: the live prompt is cancellable —
        // an empty paste after the guidance ends the command.
        let paste = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            false,
            pasting({
                let paste = paste.clone();
                move |_, shown| match paste.fetch_add(1, Ordering::SeqCst) {
                    0 => Some(shown.link.clone()),
                    _ => None,
                }
            }),
        );
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("cancelled")),
            "{err:?}"
        );
        assert_eq!(rig.terminal().prompts(), 2);
        assert_eq!(rig.terminal().notes().len(), 1);
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    #[test]
    fn interactive_sheet_secret_guidance_still_cancels() {
        // The live prompt is cancellable as ever: an empty paste after
        // the guidance ends the command, and nothing was spent.
        let paste = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            false,
            pasting({
                let paste = paste.clone();
                move |_, _| match paste.fetch_add(1, Ordering::SeqCst) {
                    0 => Some(format!("passlane-vkey:v=1;k={SHEET_SECRET}")),
                    _ => None,
                }
            }),
        );
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("cancelled")),
            "{err:?}"
        );
        assert_eq!(rig.terminal().prompts(), 2);
        assert_eq!(rig.terminal().notes().len(), 1);
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    #[test]
    fn interactive_a_genuinely_malformed_envelope_keeps_the_generic_error() {
        // passlane#88's other half: a paste that decodes as an envelope's
        // transport but has the wrong magic is still a dead blob — the
        // generic verifier reason, one paste one verdict, no re-prompt.
        // (Forty-four hex characters: not the sheet's forty, so the sheet
        // guidance does not claim it, but valid base64url — the shape
        // that produced "bad magic" in the wild.)
        let blob = "ab".repeat(22);
        let rig = Rig::new(true, false, pasting(move |_, _| Some(blob.clone())));
        let err = rig.ask(Operation::Save).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(message.contains("not accepted"), "{message}");
        assert!(message.contains("bad magic"), "{message}");
        assert!(
            message.contains("Re-run the command to ask again"),
            "{message}"
        );
        assert_eq!(
            rig.terminal().prompts(),
            1,
            "one paste, one verdict — no guidance loop"
        );
        assert!(
            rig.terminal().notes().is_empty(),
            "the sheet guidance is not shown: {message}"
        );
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    // -- passlane#92: the request-link recognizer --

    #[test]
    fn request_links_are_recognized_in_both_forms() {
        // Scheme form, request and pairing links alike ...
        assert!(looks_like_request_link(
            "https://approve.northernpeaks.dev/approve.html#UExBUA"
        ));
        assert!(looks_like_request_link(
            "https://approve.northernpeaks.dev/pair.html#s=ab&e=UExBUA"
        ));
        assert!(looks_like_request_link("http://insecure.example/approve.html#x"));
        // ... the domain form a stripped-scheme hand-off leaves ...
        assert!(looks_like_request_link(
            "approve.northernpeaks.dev/approve.html#UExBUA"
        ));
        // ... and the whitespace a wrapped terminal selection carries.
        assert!(looks_like_request_link(
            "https://approve.northernpeaks.dev/approve.html#UEx\nBUA"
        ));
        assert!(looks_like_request_link("  https://example/x.html#a\n"));
    }

    /// The session lesson is worded for the holder's approval screen
    /// (passlane#94, review round 3): the app's screen has the
    /// once/timed choice, the Phase 0 page does not — its users are
    /// pointed at `unlock --session` instead, so neither is told to use
    /// an option their screen does not offer.
    #[test]
    fn the_tip_and_note_follow_the_holders_approval_screen() {
        let (mut app_pin, _page, _passkey) = mock_page();
        app_pin.webauthn = None;
        let page_pin = mock_page().0;
        assert_eq!(
            timed_session_tip(&app_pin),
            "Approve with a timed session to skip re-asking while it lasts."
        );
        assert!(second_approval_note(&app_pin).contains("A timed approval would have bridged"));
        assert!(timed_session_tip(&page_pin).contains("'passlane unlock --session' holds"));
        assert!(second_approval_note(&page_pin).contains("'passlane unlock --session' would"));
    }

    #[test]
    fn nothing_else_is_recognized_as_a_request_link() {        // A response envelope is base64url — no ':', '/' or '.' in the
        // alphabet — so neither marker can appear in one.
        for not_a_link in [
            "UExBUA",
            &"ab".repeat(400),
            SHEET_SECRET,
            "not an envelope",
            // A sheet payload carries a ':' but never '://'.
            "passlane-vkey:v=1;k=7241754c592f2bcee9ced8b12e5966d8a967db12",
            // A bare host with no path is a truncated paste, not the
            // link's shape: the generic error is the honest answer.
            "approve.northernpeaks.dev",
        ] {
            assert!(!looks_like_request_link(not_a_link), "{not_a_link:?}");
        }
    }

    // -- passlane#93: the link on the clipboard at print time --

    #[test]
    fn an_interactive_run_puts_the_exact_link_on_the_clipboard() {
        // The clipboard copy fires where the paste-prompt does: with the
        // link the command just printed, byte-identical — the desk
        // ceremony's paste path, no terminal selection involved.
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(page_answer(keys, shown, Some(ANSWER)))),
        );
        rig.ask(Operation::Unlock).unwrap();
        let shown = rig.terminal().shown();
        let copied = rig.terminal().copied_links();
        assert_eq!(copied.len(), 1, "one copy, at print time");
        assert_eq!(copied[0], shown[0].link, "byte-identical to the print");
        // The print and QR are unchanged: the link and QR the person
        // sees are exactly what they were.
        assert!(shown[0].link.contains("/approve.html#"));
        assert!(!shown[0].link_on_stdout, "interactive: stderr link");
    }

    #[test]
    fn a_headless_run_never_touches_the_clipboard() {
        // No terminal, no person: the link is stdout, for an agent to
        // relay — the clipboard is not the CLI's to write.
        let rig = Rig::new(false, false, pasting(|_, _| None));
        rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            rig.terminal().copied_links().is_empty(),
            "headless: no clipboard"
        );
        assert!(rig.terminal().shown()[0].link_on_stdout);
    }

    // -- passlane#94: the timed scope, the tip, the second-approval note --

    /// The request policy: unlock requests offer the timed scope (the
    /// protocol's cap — the one-hour tier), save and enrollment
    /// requests stay single-use.
    #[test]
    fn unlock_requests_offer_the_timed_scope_and_writes_do_not() {
        assert_eq!(
            requested_session_secs() as u64,
            passlane_approval::policy::Policy::default().max_session_secs,
            "the offered window is the protocol's session cap"
        );

        let rig = Rig::new(true, false, pasting(|keys, shown| {
            Some(page_answer(keys, shown, Some(ANSWER)))
        }));
        rig.ask(Operation::Unlock).unwrap();
        let unlock = &rig.pending()[0];
        assert_eq!(
            unlock.requested_timed,
            Some(requested_session_secs()),
            "an unlock request offers the timed window"
        );

        rig.ask(Operation::Save).unwrap();
        let save = &rig.pending()[1];
        assert_eq!(
            save.requested_timed, None,
            "a save's answer belongs to the write that asked for it"
        );
    }

    /// An approval granted with the timed scope is held as a session —
    /// no question asked, the approver already chose — and the next
    /// command rides it.
    #[test]
    fn a_timed_approval_is_held_as_a_session_without_being_asked() {
        let rig = Rig::new(
            true,
            true,
            pasting(|keys, shown| {
                Some(page_answer_scoped(
                    keys,
                    shown,
                    Some(ANSWER),
                    passlane_approval::message::Scope::Timed { seconds: 900 },
                ))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The approver's choice, not the CLI's question: no offer made.
        assert_eq!(rig.terminal().confirmations(), 0);
        // The answer is held for the granted window ...
        assert!(rig.agent().holds("work", &"5a".repeat(32)));
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("Held until"), "{notes:?}");
        assert!(notes[0].contains("do not ask the phone again"), "{notes:?}");
        // ... and no tip: a session is live, suggesting one would nag.
        assert!(
            !notes.iter().any(|n| n.contains("holds one approval in the session agent")),
            "{notes:?}"
        );

        // The held answer serves the next command: no new request.
        let second = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(second.origin, AnswerOrigin::SessionAgent);
        assert_eq!(rig.terminal().shown().len(), 1);
    }

    /// A timed approval with nowhere to keep the answer is still used
    /// for this command; the warning names what is missing. No tip
    /// either: the approver already chose the timed scope.
    #[test]
    fn a_timed_approval_that_cannot_be_held_still_serves_the_command() {
        let rig = Rig::new(
            true,
            false, // no agent, none startable: nothing could hold it
            pasting(|keys, shown| {
                Some(page_answer_scoped(
                    keys,
                    shown,
                    Some(ANSWER),
                    passlane_approval::message::Scope::Timed { seconds: 900 },
                ))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("Warning: the approval was not held"),
            "the warning names it: {notes:?}"
        );
        assert!(
            !notes.iter().any(|n| n.contains("holds one approval in the session agent")),
            "no tip: the timed scope was tried, not missed: {notes:?}"
        );
    }

    // -- passlane#96: the interactive hold auto-starts the agent --

    /// The transport's hold against an in-process agent (passlane#96):
    /// `deposit` runs the real deposit body
    /// (`session_agent::deposit_answer_session`), with the injected
    /// connect starting a scratch-socket server. The store itself is
    /// injected because the `AnswerStore` trait is this unit's boundary
    /// — the rig has always injected the store — while the production
    /// store's own chain (`AgentAnswerStore` through the real
    /// `connect_or_start`, only the spawn doubled) has its test in
    /// session_agent.
    #[cfg(unix)]
    struct SpawningStore {
        /// The socket the doubled agent serves.
        socket: PathBuf,
        /// The `needed_session_secs` every deposit asked the connect for.
        asked_secs: Mutex<Vec<u64>>,
    }

    #[cfg(unix)]
    impl SpawningStore {
        fn new(root: &Path) -> Self {
            Self {
                socket: root.join("agent.sock"),
                asked_secs: Mutex::new(Vec::new()),
            }
        }

        fn client(&self) -> Option<passlane_agent::client::AgentClient> {
            passlane_agent::client::AgentClient::connect(&self.socket).ok()
        }

        /// The windows the deposits asked the connect for.
        fn asked_secs(&self) -> Vec<u64> {
            self.asked_secs.lock().unwrap().clone()
        }
    }

    #[cfg(unix)]
    impl AnswerStore for SpawningStore {
        fn take(
            &self,
            vault: &str,
            challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            let mut client = self.client()?;
            match client.get_challenge_response(vault, challenge_hex) {
                Ok((response, expiry)) => {
                    let bytes = passlane_approval::encoding::hex_decode(&response).ok()?;
                    (bytes.len() == passlane_approval::message::CHALLENGE_RESPONSE_LEN)
                        .then_some((Zeroizing::new(bytes), expiry))
                }
                Err(_) => None,
            }
        }

        fn is_running(&self) -> bool {
            self.client().is_some()
        }

        fn deposit(
            &self,
            vault: &str,
            challenge_hex: &str,
            answer_hex: &str,
            secs: u32,
        ) -> Result<u64, String> {
            let socket = self.socket.clone();
            crate::session_agent::deposit_answer_session_with(
                vault,
                challenge_hex,
                answer_hex,
                secs,
                &|needed| {
                    self.asked_secs.lock().unwrap().push(needed);
                    serve_on(&socket)
                },
            )
            .map_err(|e| e.message)
        }
    }

    /// Bind an in-process agent on `socket` and return a client to it —
    /// the spawn double for a deposit's connect (passlane#96), like
    /// `serve_like_the_daemon` in the session-agent tests: a socket
    /// already being served is connected to, never re-bound.
    #[cfg(unix)]
    fn serve_on(socket: &Path) -> Result<passlane_agent::client::AgentClient, Error> {
        use passlane_agent::server::{AgentConfig, AgentServer};
        let config = AgentConfig::new(socket).with_sweep_interval(Duration::from_millis(20));
        match AgentServer::bind(config) {
            Ok(server) => {
                std::thread::spawn(move || server.serve().unwrap());
            }
            // A double that is already serving: connect to it, exactly
            // as a spawned daemon yields to one that won the bind.
            Err(passlane_agent::error::AgentError::AlreadyRunning(_)) => {}
            Err(e) => return Err(Error::new(&e.to_string())),
        }
        passlane_agent::client::AgentClient::connect(socket)
            .map_err(|e| Error::new(&e.to_string()))
    }

    /// The acceptance case (passlane#96): an interactive approval granted
    /// with the timed scope, no agent running, one allowed to start —
    /// the hold lands, not the warning. The deposit runs the production
    /// body with the connect doubled, the spawned agent keeps the answer
    /// for the window the approver granted, and the next command rides
    /// it without asking the phone again.
    #[cfg(unix)]
    #[test]
    fn a_timed_approval_with_no_agent_starts_one_and_lands_the_hold() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("approvals");
        std::fs::create_dir_all(&dir).unwrap();
        let (pin, page, passkey) = mock_page();
        pin_approver(&dir, pin.clone(), None).unwrap();
        let keys = Arc::new(Mutex::new((load_identity(&dir).unwrap(), page, passkey)));
        let keys_for_paste = keys.clone();
        let terminal = Arc::new(ScriptedTerminal::new(
            None,
            Box::new(move |shown| {
                Some(page_answer_scoped(
                    &keys_for_paste.lock().unwrap(),
                    shown,
                    Some(ANSWER),
                    passlane_approval::message::Scope::Timed { seconds: 900 },
                ))
            }),
        ));
        let shown_notes = terminal.clone();
        let store = Arc::new(SpawningStore::new(state.path()));
        let transport = LinkTransport {
            dir: dir.clone(),
            holder: pin,
            requester: "tester".into(),
            interactive: true,
            store: store.clone(),
            terminal,
            // The hold asks nothing of this gate: the approver already
            // chose, so it deposits regardless — as in production, where
            // `autostart_ready` only shapes the once-scoped offer.
            could_autostart: false,
            max_wait: Some(Duration::from_secs(30)),
            poll_interval: Duration::from_millis(5),
            log: crate::agent::ApprovalLog::at(state.path().join("approvals.log")),
            approvals_asked: AtomicUsize::new(0),
            session_held: std::sync::atomic::AtomicBool::new(false),
            timed_seen: std::sync::atomic::AtomicBool::new(false),
            tip_shown: std::sync::atomic::AtomicBool::new(false),
        };
        let request = PhoneRequest {
            vault_id: "work".into(),
            vault_name: "work".into(),
            operation: Operation::Unlock,
            challenge: [0x5a; 32],
        };
        let answer = transport.respond(&request).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The hold landed: its note, and no warning.
        let notes = shown_notes.notes();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("Held until") && n.contains("(memory only)")),
            "the hold's note: {notes:?}"
        );
        assert!(
            !notes.iter().any(|n| n.contains("Warning: the approval was not held")),
            "the approver's window is not dropped: {notes:?}"
        );
        // The granted window shaped the deposit: 900 s granted, the hold
        // asked for what remained of it.
        let asked = store.asked_secs();
        assert_eq!(asked.len(), 1, "one deposit: {asked:?}");
        assert!(
            asked[0] > 0 && asked[0] <= 900,
            "the remaining window, not a fresh one: {asked:?}"
        );
        // The next command rides the session the deposit landed: no new
        // request, no new prompt, the answer served by the agent.
        let second = transport.respond(&request).unwrap();
        assert_eq!(second.response.as_slice(), ANSWER);
        assert_eq!(second.origin, AnswerOrigin::SessionAgent);
        assert_eq!(shown_notes.shown().len(), 1, "no second request");
        assert_eq!(shown_notes.prompts(), 1, "no second paste prompt");
    }

    /// A deposit through the real body whose connect refuses exactly as
    /// the refusal cases do (passlane#96): the command still has its
    /// answer, and the hold is dropped with today's warning, unchanged.
    #[cfg(unix)]
    struct RefusedConnect(String);

    #[cfg(unix)]
    impl AnswerStore for RefusedConnect {
        fn take(
            &self,
            _vault: &str,
            _challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            None
        }

        fn is_running(&self) -> bool {
            false
        }

        fn deposit(
            &self,
            vault: &str,
            challenge_hex: &str,
            answer_hex: &str,
            secs: u32,
        ) -> Result<u64, String> {
            let why = self.0.clone();
            crate::session_agent::deposit_answer_session_with(
                vault,
                challenge_hex,
                answer_hex,
                secs,
                &move |_| Err(Error::new(&why)),
            )
            .map_err(|e| e.message)
        }
    }

    /// The refusals keep today's warning (passlane#96): a dead socket
    /// named by `PASSLANE_AGENT_SOCK` (never a silent fallback,
    /// passlane#65), and the not-running message a missing binary or an
    /// opted-out environment produces. Each is the message the real
    /// `connect_or_start` returns for its case, so the warning shown is
    /// byte-for-byte today's.
    #[cfg(unix)]
    #[test]
    fn hold_refusals_keep_todays_warning_through_the_deposit() {
        let dead_socket = crate::session_agent::to_error(
            passlane_agent::error::AgentError::NotListening(PathBuf::from("/tmp/dead-named.sock")),
        )
        .message;
        for refusal in [
            crate::session_agent::not_running_error().message,
            dead_socket,
        ] {
            let state = tempfile::tempdir().unwrap();
            let dir = state.path().join("approvals");
            std::fs::create_dir_all(&dir).unwrap();
            let (pin, page, passkey) = mock_page();
            pin_approver(&dir, pin.clone(), None).unwrap();
            let keys = Arc::new(Mutex::new((load_identity(&dir).unwrap(), page, passkey)));
            let keys_for_paste = keys.clone();
            let terminal = Arc::new(ScriptedTerminal::new(
                None,
                Box::new(move |shown| {
                    Some(page_answer_scoped(
                        &keys_for_paste.lock().unwrap(),
                        shown,
                        Some(ANSWER),
                        passlane_approval::message::Scope::Timed { seconds: 900 },
                    ))
                }),
            ));
            let shown_notes = terminal.clone();
            let transport = LinkTransport {
                dir: dir.clone(),
                holder: pin,
                requester: "tester".into(),
                interactive: true,
                store: Arc::new(RefusedConnect(refusal.clone())),
                terminal,
                could_autostart: false,
                max_wait: Some(Duration::from_secs(30)),
                poll_interval: Duration::from_millis(5),
                log: crate::agent::ApprovalLog::at(state.path().join("approvals.log")),
                approvals_asked: AtomicUsize::new(0),
                session_held: std::sync::atomic::AtomicBool::new(false),
                timed_seen: std::sync::atomic::AtomicBool::new(false),
                tip_shown: std::sync::atomic::AtomicBool::new(false),
            };
            let answer = transport
                .respond(&PhoneRequest {
                    vault_id: "work".into(),
                    vault_name: "work".into(),
                    operation: Operation::Unlock,
                    challenge: [0x5a; 32],
                })
                .unwrap();
            assert_eq!(answer.response.as_slice(), ANSWER);
            assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
            let notes = shown_notes.notes();
            assert!(
                notes
                    .iter()
                    .any(|n| n == &format!("Warning: the approval was not held: {refusal}")),
                "today's warning, unchanged: {notes:?}"
            );
        }
    }

    /// The tip: an approval completes, nothing is held, the next
    /// command will re-ask — the once-tapper is told the timed scope
    /// exists, once per run.
    #[test]
    fn an_approval_completing_with_nothing_held_suggests_the_timed_scope_once() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(page_answer(keys, shown, Some(ANSWER)))),
        );
        rig.ask(Operation::Unlock).unwrap();
        let notes = rig.terminal().notes();
        assert!(
            notes.iter().any(|n| n == "Tip: 'passlane unlock --session' holds one approval in \
                                    the session agent, so commands until it expires do not ask \
                                    again."),
            "the tip appears: {notes:?}"
        );

        // Once per run: the run's second approval completes and does not
        // draw a second tip.
        rig.ask(Operation::Save).unwrap();
        let notes = rig.terminal().notes();
        assert_eq!(
            notes
                .iter()
                .filter(|n| n.contains("unlock --session' holds one approval"))
                .count(),
            1,
            "one tip per run: {notes:?}"
        );
    }

    /// A declined deposit-offer leaves nothing held, so the tip still
    /// teaches — the person who just declined a hold for THIS approval
    /// is the one the tip is for: the next approval can be timed at the
    /// phone, where the choice is theirs.
    #[test]
    fn a_declined_offer_still_draws_the_tip() {
        let rig = Rig::new(true, true, holding(false));
        rig.ask(Operation::Unlock).unwrap();
        assert_eq!(rig.terminal().confirmations(), 1, "the offer was made");
        let notes = rig.terminal().notes();
        assert!(
            notes.iter().any(|n| n.contains("unlock --session' holds one approval")),
            "nothing held, so the tip appears: {notes:?}"
        );
    }

    /// An accepted offer holds a session: the tip must not appear — a
    /// suggestion while a session is live would only nag.
    #[test]
    fn an_accepted_offer_holds_a_session_and_draws_no_tip() {
        let rig = Rig::new(true, true, holding(true));
        rig.ask(Operation::Unlock).unwrap();
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 1, "the held-until notice, nothing else: {notes:?}");
        assert!(notes[0].contains("Held until"), "{notes:?}");
        assert!(
            !notes.iter().any(|n| n.contains("holds one approval in the session agent")),
            "a session is live: no tip: {notes:?}"
        );
    }

    /// An answer served by a live session never even reaches the
    /// approval flow — no request, so no tip. (An agent-held answer
    /// consuming into this command is the "session is live" case.)
    #[test]
    fn a_session_served_answer_draws_no_tip_and_no_request() {
        let prompts = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            true,
            Box::new(move |env: Env| {
                env.agent
                    .as_ref()
                    .expect("agent")
                    .deposit("work", &"5a".repeat(32), ANSWER);
                Arc::new(ScriptedTerminal::new(
                    None,
                    Box::new(move |_| {
                        prompts.fetch_add(1, Ordering::SeqCst);
                        None
                    }),
                ))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        assert!(rig.terminal().shown().is_empty(), "no request went out");
        assert!(
            rig.terminal().notes().is_empty(),
            "no approval completed here: no tip"
        );
    }

    /// The note under a run's second approval (the save after the
    /// unlock): the moment the double-ask is felt, the lesson is given.
    #[test]
    fn a_second_approval_in_one_run_notes_what_a_timed_approval_bridges() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(page_answer(keys, shown, Some(ANSWER)))),
        );
        rig.ask(Operation::Unlock).unwrap();
        let after_unlock = rig.terminal().notes().len();

        // The save after the unlock: the note appears alongside the
        // request, before the paste prompt. (The tip already fired at
        // the unlock's completion — once per run.)
        rig.ask(Operation::Save).unwrap();
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), after_unlock + 1, "just the note: {notes:?}");
        assert!(
            notes
                .iter()
                .any(|n| n.contains("second approval in one command (the save after the unlock)")),
            "the note names the moment: {notes:?}"
        );
        assert!(
            notes.iter().any(|n| n.contains("would have held the unlock's approval")),
            "it says what a timed approval bridges: {notes:?}"
        );
    }

    /// When the unlock rode a session, the save is the run's FIRST ask
    /// — nothing was bridged away, no note. This is the desk ceremony
    /// the acceptance asks for: with a session live, one command is
    /// one approval.
    #[test]
    fn no_second_approval_note_when_the_unlock_rode_a_session() {
        let rig = Rig::new(
            true,
            true,
            Box::new(|env: Env| {
                // A session holds the unlock's answer before the run
                // begins — what a timed approval or `unlock --session`
                // leaves behind.
                env.agent
                    .as_ref()
                    .expect("agent")
                    .deposit("work", &"5a".repeat(32), ANSWER);
                pasting(|keys, shown| Some(page_answer(keys, shown, Some(ANSWER))))(env)
            }),
        );
        // The unlock is served by the session: no request at all.
        rig.ask(Operation::Unlock).unwrap();
        // The save — a fresh challenge the session cannot hold — is
        // this transport's first ask, and no note appears.
        rig.ask(Operation::Save).unwrap();
        let notes = rig.terminal().notes();
        assert!(
            !notes
                .iter()
                .any(|n| n.contains("second approval in one command")),
            "the save was the first ask of this run: {notes:?}"
        );
        // The tip appears (the save's answer held nothing) — the next
        // unlock is what a timed approval would spare.
        assert!(
            notes.iter().any(|n| n.contains("unlock --session' holds one approval")),
            "nothing held after the save: {notes:?}"
        );
    }

    /// When the unlock rode a live **timed** session, the save is the
    /// run's first ask — no second-approval note. The save rotates the
    /// KDF seed, though, so the session (keyed to the old one) can no
    /// longer spare the next unlock: the tip fires — nothing else will
    /// (passlane#94, review round 2: a session that cannot serve the
    /// next challenge is not "live" in the sense that matters).
    #[test]
    fn a_served_timed_session_keeps_the_note_quiet_but_the_save_stales_it() {
        let rig = Rig::new(
            true,
            true,
            Box::new(|env: Env| {
                env.agent
                    .as_ref()
                    .expect("agent")
                    .deposit_timed("work", &"5a".repeat(32), ANSWER);
                pasting(|keys, shown| Some(page_answer(keys, shown, Some(ANSWER))))(env)
            }),
        );
        // The unlock is served by the still-live session: no request,
        // and the session's deadline travels with the answer — nothing
        // downstream may hold it past that.
        let served = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(served.response.as_slice(), ANSWER);
        assert_eq!(served.origin, AnswerOrigin::SessionAgent);
        assert!(
            matches!(served.grant, AnswerGrant::HeldUntil(_)),
            "the serving session's deadline bounds the answer: {:?}",
            served.grant
        );
        // The save — a fresh challenge the session cannot hold — is
        // this transport's first ask, so the note stays quiet.
        rig.ask(Operation::Save).unwrap();
        let notes = rig.terminal().notes();
        assert!(
            !notes
                .iter()
                .any(|n| n.contains("second approval in one command")),
            "the save was the first ask of this run: {notes:?}"
        );
        assert!(
            notes.iter().any(|n| n.contains("unlock --session' holds one approval")),
            "the save rotated the seed: the next unlock re-asks: {notes:?}"
        );
    }

    #[test]
    fn interactive_giving_up_ends_the_request_without_an_answer() {
        // An empty paste cancels at once.
        let rig = Rig::new(true, false, pasting(|_, _| None));
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("cancelled")),
            "{err:?}"
        );
        assert_eq!(rig.terminal().shown().len(), 1, "no second request");
    }

    #[test]
    fn interactive_a_wrong_blob_is_rejected_once_and_names_both_requests() {
        // The blob answers an earlier, still-pending request (a different
        // command's). It is refused BEFORE verification — so the other
        // command's approval is not spent — with both request ids in the
        // message so the mixup explains itself.
        let pasted: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let keys_slot: Arc<Mutex<Option<Arc<Mutex<PageKeys>>>>> = Arc::new(Mutex::new(None));
        let rig = Rig::new(true, false, {
            let pasted = pasted.clone();
            let keys_slot = keys_slot.clone();
            Box::new(move |env: Env| {
                *keys_slot.lock().unwrap() = Some(env.keys.clone());
                Arc::new(ScriptedTerminal::new(
                    None,
                    Box::new(move |_| pasted.lock().unwrap().clone()),
                ))
            })
        });
        // Command one abandons its request at the prompt (nothing pasted
        // yet), leaving it pending; its response blob is then built from
        // that request and pasted into command two's prompt.
        let _ = rig.ask(Operation::Unlock).unwrap_err();
        let shown = rig.terminal().shown();
        let keys = keys_slot.lock().unwrap().clone().unwrap();
        let blob = page_answer(&keys.lock().unwrap(), &shown[0], Some(ANSWER));
        *pasted.lock().unwrap() = Some(blob.clone());
        let err = rig.ask(Operation::Save).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        let pending = rig.pending();
        let wrong = &pending[0].rid; // the abandoned request's
        let expected = &pending[1].rid; // the save's own
        assert!(
            message.contains(&wrong[..8]),
            "names the answered one: {message}"
        );
        assert!(
            message.contains(&expected[..8]),
            "names the expected one: {message}"
        );
        assert!(
            message.contains("another command's live request"),
            "says what state the answered request is in: {message}"
        );
        assert!(
            message.contains(&format!("saving vault '{}'", pending[1].vault)),
            "says what the prompt waits for: {message}"
        );
        assert!(
            message.contains("Re-run the command to ask again"),
            "{message}"
        );
        assert_eq!(
            rig.terminal().prompts(),
            2,
            "one prompt per command, no retry"
        );
        // The refusal happened before verification, so it spent nothing:
        // the abandoned request is still pending, and its response still
        // verifies for whoever asks under that rid again.
        assert_eq!(pending[0].state, RequestState::Pending, "{message}");
        let redeemed = approvals::verify_response(&rig.dir, &blob, Disposition::Grant, &|_| Ok(()));
        assert!(
            redeemed.is_ok(),
            "the wrong-pasted blob is still redeemable: {redeemed:?}"
        );
    }

    #[test]
    fn interactive_a_byte_identical_re_paste_of_a_used_blob_is_self_diagnosing() {
        // The real-world trap (passlane#72 evidence): the response that
        // already served its command, pasted again at the next one. One
        // prompt, then a message that names the spent request against
        // the fresh one.
        let spent: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let rig = Rig::new(true, false, {
            let spent = spent.clone();
            pasting(move |keys, shown| {
                let mut slot = spent.lock().unwrap();
                if slot.is_none() {
                    // Command one's own response, remembered verbatim.
                    *slot = Some(page_answer(keys, shown, Some(ANSWER)));
                }
                slot.clone()
            })
        });
        // Command one consumes its request with the paste it asked for.
        rig.ask(Operation::Unlock).unwrap();
        // Command two gets the very same bytes pasted at its own prompt.
        let err = rig.ask(Operation::Unlock).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        let pending = rig.pending();
        assert!(
            message.contains("already approved and used"),
            "names the spent request's state: {message}"
        );
        assert!(
            message.contains(&pending[0].rid[..8]),
            "names the spent request: {message}"
        );
        assert!(
            message.contains(&pending[1].rid[..8]),
            "names the request the prompt waits for: {message}"
        );
        assert!(
            message.contains("Re-run the command to ask again"),
            "{message}"
        );
        assert_eq!(
            rig.terminal().prompts(),
            2,
            "one prompt per command, no retry"
        );
    }

    #[test]
    fn interactive_an_expired_blob_is_rejected_once_and_explains_itself() {
        // A blob sealed in the past: its envelope has lapsed even though
        // it answers the request this prompt waits for. The message says
        // both — right request, dead blob — and how to recover.
        let rig = Rig::new(
            true,
            false,
            pasting(|keys: &PageKeys, shown| {
                let (cli, page, passkey) = keys;
                Some(
                    mock_page_answer_at(
                        cli,
                        page,
                        passkey,
                        &shown.rid,
                        Decision::Allow,
                        Some(ANSWER),
                        passlane_approval::message::Scope::Once,
                        crate::approvals::now_secs() - 400,
                    )
                    .to_base64url(),
                )
            }),
        );
        let err = rig.ask(Operation::Unlock).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(
            message.contains("failed verification"),
            "the verifier's reason is carried through: {message}"
        );
        assert!(
            message.contains("does answer this command's request"),
            "right request, dead blob: {message}"
        );
        assert!(
            message.contains("Re-run the command to ask again"),
            "{message}"
        );
        assert_eq!(rig.terminal().prompts(), 1);
    }

    #[test]
    fn non_interactive_open_prints_the_link_and_explains_the_relay() {
        let rig = Rig::new(false, false, pasting(|_, _| None));
        let err = rig.ask(Operation::Unlock).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        let pending = rig.pending();
        assert!(message.contains(&pending[0].rid[..8]), "{message}");
        assert!(
            message.contains("'passlane approve --response <blob-from-the-holder>'"),
            "{message}"
        );
        assert!(message.contains("re-run this command"), "{message}");
        assert!(
            message.contains("session agent is not running"),
            "no agent: the owner is told what that means: {message}"
        );

        // The link is on stdout for an agent to relay, and nothing is
        // consumed: the request simply waits for the approval.
        let shown = rig.terminal().shown();
        assert!(shown[0].link_on_stdout);
        assert_eq!(shown[0].rid, pending[0].rid);
        assert_eq!(pending[0].kind, RequestKind::Unlock);
        assert_eq!(pending[0].state, RequestState::Pending);
        assert_eq!(
            pending[0].challenge.as_deref(),
            Some("5a".repeat(32).as_str())
        );
    }

    #[test]
    fn non_interactive_save_waits_for_an_answer_deposited_from_elsewhere() {
        // While the command waits, the owner approves from another
        // terminal: `passlane approve --response` verifies the blob and
        // hands the answer to the session agent.
        let rig = Rig::new(
            false,
            true,
            reacting(|keys, dir, agent, shown| {
                let blob = page_answer(keys, shown, Some(ANSWER));
                let verified =
                    approvals::verify_response(dir, &blob, Disposition::Grant, &|handoff| {
                        assert_eq!(handoff.kind, RequestKind::Save);
                        assert_eq!(handoff.response, ANSWER);
                        agent.deposit("work", handoff.challenge.unwrap(), ANSWER);
                        Ok(())
                    })
                    .unwrap();
                assert_eq!(verified.kind, RequestKind::Save);
            }),
        );
        let answer = rig.ask(Operation::Save).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        assert!(rig.terminal().shown()[0].link_on_stdout);
        // The approval left the request granted (the depositor's doing).
        assert!(matches!(
            rig.pending()[0].state,
            RequestState::Granted { once: true, .. }
        ));
    }

    #[test]
    fn non_interactive_enrollment_waits_for_its_one_approval_from_elsewhere() {
        // passlane#89: the enrollment's single approval is minted inside
        // the re-key write, so without a terminal the command cannot exit
        // and be re-run — it waits, exactly like a save, for the answer
        // the owner deposits with the session agent from anywhere.
        let rig = Rig::new(
            false,
            true,
            reacting(|keys, dir, agent, shown| {
                let blob = page_answer(keys, shown, Some(ANSWER));
                approvals::verify_response(dir, &blob, Disposition::Grant, &|handoff| {
                    assert_eq!(handoff.kind, RequestKind::EnrollKey);
                    agent.deposit("work", handoff.challenge.unwrap(), ANSWER);
                    Ok(())
                })
                .unwrap();
            }),
        );
        let answer = rig.ask(Operation::EnrollKey).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        assert!(rig.terminal().shown()[0].link_on_stdout);
        assert_eq!(
            rig.pending()[0].kind, RequestKind::EnrollKey,
            "the wait was for the create-key approval"
        );
    }

    #[test]
    fn non_interactive_enrollment_without_an_agent_says_why_it_cannot_wait() {
        // No terminal and no agent: the request is emitted and shown, but
        // the answer would have nowhere to go — the command refuses to
        // wait for a timeout and says what it needs instead.
        let rig = Rig::new(false, false, pasting(|_, _| None));
        let err = rig.ask(Operation::EnrollKey).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(
            message.contains("only exists during the re-key write"),
            "{message}"
        );
        assert!(message.contains("'passlane-agent'"), "{message}");
        assert!(message.contains("interactive terminal"), "{message}");
        assert!(
            !message.contains("re-run this command"),
            "the enrollment cannot resume; the guidance must not say to re-run: {message}"
        );
        assert_eq!(rig.terminal().shown().len(), 1, "the link is still shown");
    }

    #[test]
    fn non_interactive_save_stops_as_soon_as_the_request_is_denied() {
        let rig = Rig::new(
            false,
            true,
            reacting(|keys, dir, _agent, shown| {
                approvals::approve_response(dir, &page_denial(keys, shown, "no")).unwrap();
            }),
        );
        let started = Instant::now();
        let err = rig.ask(Operation::Save).unwrap_err();
        assert!(matches!(err, ResponseError::Denied(_)), "{err:?}");
        // The refusal was seen on the very first look, not after a wait:
        // one check before the request went out, one after.
        assert_eq!(
            rig.agent().takes(),
            2,
            "a denial ends the wait on the first look"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a denial ends the wait instead of letting it time out"
        );
    }

    #[test]
    fn non_interactive_save_without_an_agent_says_why_it_cannot_wait() {
        let rig = Rig::new(false, false, pasting(|_, _| None));
        let err = rig.ask(Operation::Save).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(message.contains("only exists during the save"), "{message}");
        assert!(message.contains("'passlane-agent'"), "{message}");
        assert!(message.contains("interactive terminal"), "{message}");
        assert_eq!(rig.terminal().shown().len(), 1, "the link is still shown");
    }

    #[test]
    fn non_interactive_save_gives_up_when_nothing_arrives() {
        let store = Arc::new(MemoryStore::default());
        let takes = Arc::new(AtomicUsize::new(0));
        let counting = CountingStore {
            inner: store.clone(),
            takes: takes.clone(),
        };
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("approvals");
        std::fs::create_dir_all(&dir).unwrap();
        let (pin, _page, _passkey) = mock_page();
        pin_approver(&dir, pin.clone(), None).unwrap();
        let transport = LinkTransport {
            dir,
            holder: pin,
            requester: "tester".into(),
            interactive: false,
            store: Arc::new(counting),
            terminal: Arc::new(ScriptedTerminal::new(None, Box::new(|_| None))),
            could_autostart: false,
            max_wait: Some(Duration::from_millis(60)),
            poll_interval: Duration::from_millis(5),
            log: crate::agent::ApprovalLog::at(state.path().join("approvals.log")),
            approvals_asked: AtomicUsize::new(0),
            session_held: std::sync::atomic::AtomicBool::new(false),
            timed_seen: std::sync::atomic::AtomicBool::new(false),
            tip_shown: std::sync::atomic::AtomicBool::new(false),
        };
        let err = transport
            .respond(&PhoneRequest {
                vault_id: "work".into(),
                vault_name: "work".into(),
                operation: Operation::Save,
                challenge: [0x5a; 32],
            })
            .unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("in time")),
            "{err:?}"
        );
        // It waited and kept looking — more than the one check an answer
        // already held would have needed.
        assert!(
            takes.load(Ordering::SeqCst) >= 3,
            "polled {} times",
            takes.load(Ordering::SeqCst)
        );
    }

    struct CountingStore {
        inner: Arc<MemoryStore>,
        takes: Arc<AtomicUsize>,
    }

    impl AnswerStore for CountingStore {
        fn take(
            &self,
            vault: &str,
            challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            self.takes.fetch_add(1, Ordering::SeqCst);
            self.inner.take(vault, challenge_hex)
        }

        fn is_running(&self) -> bool {
            true
        }

        fn deposit(
            &self,
            vault: &str,
            challenge_hex: &str,
            answer_hex: &str,
            secs: u32,
        ) -> Result<u64, String> {
            AnswerStore::deposit(&*self.inner, vault, challenge_hex, answer_hex, secs)
        }
    }

    #[test]
    fn an_answer_held_by_the_agent_is_used_without_asking() {
        // From `unlock --session` earlier, or an approval deposited while
        // this command was not running: no QR, no prompt, no new request.
        let prompts = Arc::new(AtomicUsize::new(0));
        let observed = prompts.clone();
        let rig = Rig::new(
            true,
            true,
            Box::new(move |env: Env| {
                env.agent
                    .as_ref()
                    .expect("agent")
                    .deposit("work", &"5a".repeat(32), ANSWER);
                Arc::new(ScriptedTerminal::new(
                    None,
                    Box::new(move |_| {
                        prompts.fetch_add(1, Ordering::SeqCst);
                        None // a person who walks away from the prompt
                    }),
                ))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        assert_eq!(observed.load(Ordering::SeqCst), 0, "no prompt");
        assert!(rig.terminal().shown().is_empty(), "no QR, no link");
        assert!(rig.pending().is_empty());
        assert!(
            rig.log_lines().is_empty(),
            "nothing was asked, nothing to audit"
        );

        // A single-use answer: it is gone, so the second command asks.
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("cancelled")),
            "{err:?}"
        );
        assert_eq!(observed.load(Ordering::SeqCst), 1);
        assert_eq!(rig.terminal().shown().len(), 1);
    }

    #[test]
    fn the_audit_log_records_the_request_and_how_it_ended() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(page_answer(keys, shown, Some(ANSWER)))),
        );
        rig.ask(Operation::EnrollKey).unwrap();
        let events = rig.log_lines();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["event"], "request");
        assert_eq!(events[0]["vault"], "work");
        assert_eq!(events[0]["field"], "enroll_key");
        assert_eq!(events[0]["policy"], "phone-key");
        assert_eq!(events[0]["request"]["operation"]["kind"], "enroll_key");
        assert_eq!(events[0]["request"]["challenge"], "5a".repeat(32));
        assert_eq!(events[1]["event"], "decision");
        assert_eq!(events[1]["id"], events[0]["id"]);
        assert_eq!(events[1]["decision"], "approved");

        // A refusal is audited as denied, correlated the same way.
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(page_denial(keys, shown, "no"))),
        );
        rig.ask(Operation::Unlock).unwrap_err();
        let events = rig.log_lines();
        assert_eq!(events[1]["decision"], "denied");
    }

    /// A terminal that pastes a valid unlock answer and then answers the
    /// deposit-offer (passlane#77) with `hold`.
    fn holding(hold: bool) -> TerminalFactory {
        Box::new(move |env: Env| {
            let terminal =
                pasting(move |keys, shown| Some(page_answer(keys, shown, Some(ANSWER))))(env);
            *terminal.confirm_answers.lock().unwrap() = vec![hold].into();
            terminal
        })
    }

    /// The deposit-offer, accepted: the pasted answer is held and the
    /// next command opens without asking the phone again (passlane#77).
    #[test]
    fn an_accepted_offer_holds_the_answer_for_later_commands() {
        let rig = Rig::new(true, true, holding(true));
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
        assert!(
            rig.agent().holds("work", &"5a".repeat(32)),
            "the pasted answer was deposited"
        );
        assert_eq!(rig.agent().deposits(), 1);

        // The held answer serves the next command: no new request, no
        // paste prompt — and the one after that too: a timed session
        // serves every unlock until it expires or the seed rotates
        // (only a save mints a fresh challenge).
        let second = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(second.response.as_slice(), ANSWER);
        assert_eq!(second.origin, AnswerOrigin::SessionAgent);
        let third = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(third.response.as_slice(), ANSWER);
        assert_eq!(third.origin, AnswerOrigin::SessionAgent);
        assert_eq!(rig.terminal().shown().len(), 1, "no second QR");
        assert_eq!(rig.terminal().prompts(), 1, "no second paste prompt");
    }

    /// The offer, declined: exactly today's behavior — the answer serves
    /// this command and dies with it, so the next command dances again.
    #[test]
    fn a_declined_offer_keeps_the_answer_process_local() {
        let rig = Rig::new(true, true, holding(false));
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
        assert_eq!(rig.terminal().confirmations(), 1, "the offer was made");
        assert!(!rig.agent().holds("work", &"5a".repeat(32)));
        assert_eq!(rig.agent().deposits(), 0);

        // The next command needs its own approval again: a fresh
        // request, a fresh paste, and an answer that likewise dies with
        // the command that asked for it.
        let second = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(second.origin, AnswerOrigin::LinkTransport);
        assert_eq!(rig.terminal().shown().len(), 2, "a fresh request");
        assert_eq!(rig.terminal().prompts(), 2, "a fresh paste prompt");
        assert_eq!(rig.agent().deposits(), 0, "still nothing held");
    }

    /// A save's answer is never offered: it belongs to the save that
    /// asked for it, not to the commands that follow.
    #[test]
    fn save_answers_are_not_offered_for_deposit() {
        let rig = Rig::new(true, true, holding(true));
        rig.ask(Operation::Save).unwrap();
        assert_eq!(rig.terminal().confirmations(), 0, "no offer for a save");
        assert_eq!(rig.agent().deposits(), 0);
    }

    /// No agent running and none that could be started: the offer is
    /// never made — an unanswerable question is noise, and non-terminal
    /// contexts (the non-interactive arm) never see it at all.
    #[test]
    fn no_offer_when_nothing_could_hold_the_answer() {
        let rig = Rig::new(true, false, holding(true));
        rig.ask(Operation::Unlock).unwrap();
        assert_eq!(
            rig.terminal().confirmations(),
            0,
            "nothing could hold it: nothing is asked"
        );
    }

    /// An offer accepted but refused by the agent (its cap is below the
    /// offer's duration): a warning, never a failure — the command
    /// already has its answer.
    #[test]
    fn a_refused_deposit_is_a_warning_not_a_failure() {
        let refusing = RefusingDeposit {
            inner: Arc::new(MemoryStore::default()),
        };
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("approvals");
        std::fs::create_dir_all(&dir).unwrap();
        let (pin, page, passkey) = mock_page();
        pin_approver(&dir, pin.clone(), None).unwrap();
        let keys = Arc::new(Mutex::new((load_identity(&dir).unwrap(), page, passkey)));
        let keys_for_paste = keys.clone();
        let terminal = ScriptedTerminal::new(
            None,
            Box::new(move |shown| {
                Some(page_answer(
                    &keys_for_paste.lock().unwrap(),
                    shown,
                    Some(ANSWER),
                ))
            }),
        )
        .with_confirm_answers(vec![true]);
        let transport = LinkTransport {
            dir: dir.clone(),
            holder: pin,
            requester: "tester".into(),
            interactive: true,
            store: Arc::new(refusing),
            terminal: Arc::new(terminal),
            could_autostart: false,
            max_wait: Some(Duration::from_secs(30)),
            poll_interval: Duration::from_millis(5),
            log: crate::agent::ApprovalLog::at(state.path().join("approvals.log")),
            approvals_asked: AtomicUsize::new(0),
            session_held: std::sync::atomic::AtomicBool::new(false),
            timed_seen: std::sync::atomic::AtomicBool::new(false),
            tip_shown: std::sync::atomic::AtomicBool::new(false),
        };
        let answer = transport
            .respond(&PhoneRequest {
                vault_id: "work".into(),
                vault_name: "work".into(),
                operation: Operation::Unlock,
                challenge: [0x5a; 32],
            })
            .unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
    }

    /// A store that cannot hold what it is offered.
    struct RefusingDeposit {
        inner: Arc<MemoryStore>,
    }

    impl AnswerStore for RefusingDeposit {
        fn take(
            &self,
            vault: &str,
            challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            self.inner.take(vault, challenge_hex)
        }
        fn is_running(&self) -> bool {
            true
        }
        fn deposit(
            &self,
            _vault: &str,
            _challenge_hex: &str,
            _answer_hex: &str,
            _secs: u32,
        ) -> Result<u64, String> {
            Err("session of 900s exceeds this agent's cap of 300s".into())
        }
    }

    #[test]
    fn holder_pin_is_found_by_key_id() {
        let state = tempfile::tempdir().unwrap();
        let (pin, _page, _passkey) = mock_page();
        let kid = pin.enc_kid().unwrap();
        pin_approver(state.path(), pin.clone(), None).unwrap();
        assert_eq!(holder_pin(state.path(), &kid).unwrap(), pin);

        let err = holder_pin(state.path(), "0000000000000000").unwrap_err();
        assert!(err.message.contains("no longer pinned"), "{}", err.message);
        assert!(err.message.contains("'approval-page' ("), "{}", err.message);
        assert!(
            err.message.contains("'passlane hwkey remove --secret'"),
            "{}",
            err.message
        );

        let empty = tempfile::tempdir().unwrap();
        let err = holder_pin(empty.path(), "0000000000000000").unwrap_err();
        assert!(
            err.message.contains("'passlane approvals pair'"),
            "{}",
            err.message
        );
        assert!(!err.message.contains("Pinned approvers"), "{}", err.message);
    }
}
