use passlane_approval::message::Scope;

use crate::actions::{Action, unlock_reporting_factors};
use crate::completion_cache;
use crate::keychain;
use crate::phone_key::{Answer, PhoneRequest};
use crate::vault_registry;
use crate::vault_registry::VaultConfig;
use passlane_core::vault::entities::Error;

pub struct UnlockAction {
    /// Hold the unlock factors in the session agent (memory only) for
    /// this many seconds instead of storing the password in the keychain.
    session_secs: Option<u64>,
}

impl UnlockAction {
    pub fn new(session_secs: Option<u64>) -> UnlockAction {
        UnlockAction { session_secs }
    }
}

/// What became of a phone-held key's answer under `unlock --session`.
#[derive(Debug, PartialEq, Eq)]
enum Held {
    /// The vault has no phone-held key.
    NotPhoneGated,
    /// The answer is in the agent until this unix time.
    Until(u64),
    /// A live session already held it until this unix time — nothing
    /// was re-deposited (re-depositing could only duplicate the
    /// session or stretch it past the approver's window).
    AlreadyKept(u64),
    /// No answer was obtained in this process.
    NoAnswer,
    /// The agent refused it; the agent's message.
    Refused(String),
}

/// `unlock --session` on a phone-gated vault: hold the answer that opened
/// the vault alongside the password, so the session really covers repeated
/// use — otherwise every command would have to ask the phone again.
///
/// The answer's grant bounds the hold (passlane#94): an approval the
/// approver gave until a deadline keeps only what remains of that window
/// — the verifier's deadline, not a fresh window from hold time, so the
/// work between the paste and this hold (decrypting the vault, creating
/// the password session) cannot stretch the grant. A grant whose window
/// has already passed is not held at all. An answer a live session
/// already holds is not re-deposited: the session's own deadline governs
/// it, and a second deposit could only duplicate it. A once-scoped
/// approval granted no window, and holding it for the requested duration
/// is this command's own documented act (`unlock --session` has always
/// meant exactly that).
///
/// `opened_with` yields the answer this process obtained for the vault's
/// current seed; `hold` hands (vault, challenge, answer, scope) to the
/// agent.
#[allow(clippy::type_complexity)]
fn hold_phone_answer(
    config: &VaultConfig,
    secs: u64,
    opened_with: impl FnOnce() -> Option<(PhoneRequest, Answer)>,
    hold: impl FnOnce(&str, &str, &[u8], Scope) -> Result<u64, Error>,
) -> Held {
    if config.phone_key.is_none() {
        return Held::NotPhoneGated;
    }
    let Some((request, answer)) = opened_with() else {
        return Held::NoAnswer;
    };
    // The wire carries a u32; the agent enforces its own, lower, cap.
    let seconds = match answer.grant {
        crate::phone_key::AnswerGrant::Once => secs,
        crate::phone_key::AnswerGrant::Timed { until } => {
            let remaining = until.saturating_sub(crate::approvals::now_secs());
            if remaining == 0 {
                return Held::Refused(
                    "the approval's reuse window had already passed".into(),
                );
            }
            secs.min(remaining)
        }
        // A live session already holds it — with its own deadline, which
        // nothing here may extend. Re-depositing would only add a second
        // session for the same answer.
        crate::phone_key::AnswerGrant::HeldUntil(until) => {
            return Held::AlreadyKept(until)
        }
    }
    .min(u32::MAX as u64) as u32;
    match hold(
        &config.name,
        &request.challenge_hex(),
        answer.response.as_slice(),
        Scope::Timed { seconds },
    ) {
        Ok(until) => Held::Until(until),
        Err(e) => Held::Refused(e.message),
    }
}

impl Action for UnlockAction {
    fn run(&self) -> Result<String, Error> {
        let config = vault_registry::current()?;
        if let Some(secs) = self.session_secs {
            // Fail before prompting for the password if there is no agent
            // to hold the session — and start one when none is running
            // and that is allowed (passlane#77), with a cap that
            // accommodates this request so the agent never refuses the
            // `unlock --session` that spawned it.
            crate::session_agent::connect_or_start(secs)?;
        }
        // While this action holds the phone answer itself, the
        // transport's own session suggestions stand down (passlane#94,
        // review round 2): this command creates one hold — the
        // requested duration and whatever the approver granted both
        // applied — instead of an automatic deposit plus an explicit
        // one, and it is never told to approve with a timed session it
        // is already using.
        let _explicit_hold = self.session_secs.map(|_| crate::session_agent::ExplicitHold::mark());
        let unlocked = unlock_reporting_factors()?;
        match self.session_secs {
            None => {
                keychain::save_master_password(&config.name, &unlocked.factors.master_password)?;
                completion_cache::update_cache(&unlocked.vault);
                Ok(format!("Vault '{}' unlocked", config.name))
            }
            Some(secs) => {
                // A hardware key whose secret stays in the device cannot be
                // handed over; say so, or the session looks like more than
                // it is the first time a command still asks for the key.
                let challenge_response = crate::session_agent::challenge_response_material(
                    unlocked.factors.challenge_factor.as_ref(),
                );
                let key_note = match (&config.hwkey, &config.phone_key, &challenge_response) {
                    (None, None, _) => "the unlock factors",
                    (Some(_), _, Some(_)) => "the unlock factors, hardware key included",
                    (Some(_), _, None) => {
                        "the master password — the hardware key itself is still needed for \
                         every command"
                    }
                    // A phone-gated vault's approval is held separately,
                    // right below; the note says what this session itself
                    // carries.
                    (None, Some(_), _) => "the master password",
                };
                let expires_at = crate::session_agent::create_unlock_session(
                    &config.name,
                    &unlocked.factors.master_password,
                    challenge_response,
                    secs,
                )?;
                // The answer, if a phone gave one, goes in next — the
                // answer never outlives the password it opens with.
                let held = hold_phone_answer(
                    &config,
                    secs,
                    crate::phone_key::take_last_open_answer,
                    |vault, challenge, answer, scope| {
                        crate::session_agent::create_challenge_response_session(
                            vault,
                            challenge,
                            &passlane_approval::encoding::hex_encode(answer),
                            scope,
                        )
                    },
                );
                completion_cache::update_cache(&unlocked.vault);
                let when = chrono::DateTime::from_timestamp(expires_at as i64, 0)
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_else(|| format!("+{secs}s"));
                let phone = match held {
                    Held::NotPhoneGated => String::new(),
                    // The phone answer's own expiry: it can be shorter
                    // than the password session's (the approver's
                    // window capped it, or the session already holding
                    // it ends sooner) — say so, or the message would
                    // promise a phone-free hour the grant never gave.
                    Held::Until(until) => {
                        let until = chrono::DateTime::from_timestamp(until as i64, 0)
                            .map(|t| t.to_rfc3339())
                            .unwrap_or_else(|| format!("+{until}s"));
                        format!(
                            " The phone's approval is held with it until {until}, so commands \
                             will not ask again before then."
                        )
                    }
                    Held::AlreadyKept(until) => {
                        let until = chrono::DateTime::from_timestamp(until as i64, 0)
                            .map(|t| t.to_rfc3339())
                            .unwrap_or_else(|| format!("+{until}s"));
                        format!(
                            " The phone's approval was already held by a live session until \
                             {until}; nothing was re-deposited."
                        )
                    }
                    Held::NoAnswer => {
                        " The phone's approval could not be kept: each command will ask \
                          the phone again."
                            .to_string()
                    }
                    Held::Refused(message) => {
                        format!(
                            " The phone's approval could not be kept ({message}): each \
                             command will ask the phone again."
                        )
                    }
                };
                Ok(format!(
                    "Vault '{}' unlocked — the session agent holds {} until {} (memory only, \
                     nothing stored in the keychain; 'passlane lock' revokes it early).{}",
                    config.name, key_note, when, phone
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passlane_approval::message::Operation;
    use zeroize::Zeroizing;

    fn config(phone: bool) -> VaultConfig {
        VaultConfig {
            name: "work".into(),
            path: "/nonexistent/work.kdbx".into(),
            keyfile: None,
            hwkey: None,
            phone_key: phone.then(|| crate::vault_registry::PhoneKeyConfig {
                vault_uid: None,
                holder_kid: "0123456789abcdef".into(),
                enrolled_at: 1,
            }),
        }
    }

    fn opened() -> (PhoneRequest, Answer) {
        (
            PhoneRequest {
                vault_id: "work".into(),
                vault_name: "work".into(),
                operation: Operation::Unlock,
                challenge: [0xab; 32],
            },
            Answer {
                response: Zeroizing::new(vec![7; 20]),
                origin: crate::phone_key::AnswerOrigin::LinkTransport,
                grant: crate::phone_key::AnswerGrant::Once,
            },
        )
    }

    #[test]
    fn a_vault_without_a_phone_key_holds_nothing_extra() {
        let held = hold_phone_answer(
            &config(false),
            900,
            || panic!("never consulted"),
            |_, _, _, _| panic!("nothing is held"),
        );
        assert_eq!(held, Held::NotPhoneGated);
    }

    #[test]
    fn the_opening_answer_is_held_for_the_sessions_duration() {
        let held = hold_phone_answer(
            &config(true),
            900,
            || Some(opened()),
            |vault, challenge, answer, scope| {
                assert_eq!(vault, "work");
                assert_eq!(challenge, "ab".repeat(32));
                assert_eq!(answer, &[7u8; 20]);
                assert_eq!(scope, Scope::Timed { seconds: 900 });
                Ok(1_900)
            },
        );
        assert_eq!(held, Held::Until(1_900));
    }

    /// A timed grant is the approver's chosen window, as the verifier's
    /// deadline (passlane#94, review round 3): the hold keeps only what
    /// remains of it — however long `--session` asked for, and however
    /// long the work between the paste and this hold took. A
    /// once-scoped approval granted no window, so the requested
    /// duration stands — that extension has always been what
    /// `unlock --session` means.
    #[test]
    fn a_timed_grant_caps_the_hold_at_the_remaining_window() {
        let now = crate::approvals::now_secs();
        // Sixty seconds (minus whatever this test's own run time eats)
        // left of the grant: that is all that may be held, even for
        // `--session 3600`.
        let mut granted = opened();
        granted.1.grant = crate::phone_key::AnswerGrant::Timed { until: now + 60 };
        let held = hold_phone_answer(
            &config(true),
            3600,
            || Some(granted),
            |_, _, _, scope| {
                assert!(
                    matches!(scope, Scope::Timed { seconds } if (1..=60).contains(&seconds)),
                    "the hold keeps at most the remaining window: {scope:?}"
                );
                Ok(1_234)
            },
        );
        assert_eq!(held, Held::Until(1_234));

        // A window longer than the request is no constraint at all.
        let mut granted = opened();
        granted.1.grant = crate::phone_key::AnswerGrant::Timed { until: now + 7200 };
        let held = hold_phone_answer(
            &config(true),
            3600,
            || Some(granted),
            |_, _, _, scope| {
                assert_eq!(scope, Scope::Timed { seconds: 3600 });
                Ok(3_600)
            },
        );
        assert_eq!(held, Held::Until(3_600));
    }

    /// A grant whose window closed before the hold is not held at all
    /// (passlane#94, review round 3): the vault work between the paste
    /// and the deposit must not revive an expired approval.
    #[test]
    fn an_expired_timed_grant_is_not_held() {
        let now = crate::approvals::now_secs();
        let mut granted = opened();
        granted.1.grant = crate::phone_key::AnswerGrant::Timed { until: now - 1 };
        let held = hold_phone_answer(
            &config(true),
            3600,
            || Some(granted),
            |_, _, _, _| panic!("an expired grant is not held"),
        );
        assert!(
            matches!(&held, Held::Refused(message) if message.contains("reuse window")),
            "{held:?}"
        );
    }

    /// An answer a live session already holds is never re-deposited
    /// (passlane#94 review): a second session for the same answer could
    /// only duplicate the first or stretch it past the approver's
    /// window — the existing session's deadline governs, and the
    /// command reports it.
    #[test]
    fn an_answer_a_session_already_holds_is_not_redeposited() {
        let mut served = opened();
        served.1.grant = crate::phone_key::AnswerGrant::HeldUntil(1_200);
        let held = hold_phone_answer(
            &config(true),
            3600,
            || Some(served),
            |_, _, _, _| panic!("nothing is re-deposited"),
        );
        assert_eq!(held, Held::AlreadyKept(1_200));
    }

    #[test]
    fn without_an_answer_nothing_is_held_and_nobody_is_asked() {
        let held = hold_phone_answer(
            &config(true),
            900,
            || None,
            |_, _, _, _| panic!("there is nothing to hold"),
        );
        assert_eq!(held, Held::NoAnswer);
    }

    #[test]
    fn an_agent_that_refuses_is_reported_not_hidden() {
        let held = hold_phone_answer(
            &config(true),
            900,
            || Some(opened()),
            |_, _, _, _| Err(Error::new("session agent error: gone")),
        );
        assert_eq!(held, Held::Refused("session agent error: gone".into()));
    }

    #[test]
    fn an_absurd_duration_is_clamped_to_the_wire_type() {
        let held = hold_phone_answer(
            &config(true),
            u64::MAX,
            || Some(opened()),
            |_, _, _, scope| {
                assert_eq!(scope, Scope::Timed { seconds: u32::MAX });
                Ok(0)
            },
        );
        assert_eq!(held, Held::Until(0));
    }
}
