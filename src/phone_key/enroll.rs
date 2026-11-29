//! Enrolling a phone-held key: the holder's single approval creates the
//! key and its recovery sheet, and re-keys the vault with it.
//!
//! The order is the one the issue requires (SPEC §7):
//!
//! 1. The vault arrives open, with the factors it has today (the caller
//!    opens it through the unlock chain).
//! 2. Re-key, in ONE approval (passlane#89). The save generates the seed
//!    the vault will be written with and challenges the holder's key
//!    with it: that challenge is the `EnrollKey` request. The holder
//!    answers only once the recovery sheet has been scanned back, so
//!    the answer returning *is* the scan-back confirmation the CLI
//!    waits for — and it is also the challenge response the write uses,
//!    which is what makes one approval enough. The CLI cannot pick the
//!    seed (keepass-ng generates it inside the save; no public API
//!    accepts a caller-chosen one — see docs/features/phone-held-key.md
//!    for the recorded decision), so it mints the request at the write
//!    instead: the request's challenge is the seed the vault is written
//!    with, literally.
//! 3. Open the saved file with that same answer. This is the proof that
//!    the enrollment works — the holder's key is the one the vault now
//!    needs — and it runs before anything is persisted.
//!
//! The caller records the factor in the registry, and rolls it back
//! (see [`rollback_enrollment`]) if that fails.

use std::sync::{Arc, Mutex};

use passlane_core::vault::entities::Error;
use passlane_core::vault::keepass_vault::KeepassVault;
use zeroize::Zeroizing;

use super::{
    Answer, CHALLENGE_LEN, FixedAnswer, PhoneRequest, ResponseError, ResponseSource,
    enrolling_key, fixed_key, kdf_seed,
};
use crate::vault_registry::VaultConfig;

/// A successful enrollment: the metadata to record. The vault itself
/// stays with the caller, who re-saves it without the factor when the
/// enrollment cannot be recorded (see [`rollback_enrollment`]).
pub(crate) struct Enrollment {
    /// Unix time the vault was re-keyed to the holder's key.
    pub enrolled_at: u64,
}

impl std::fmt::Debug for Enrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Enrollment")
            .field("enrolled_at", &self.enrolled_at)
            .finish()
    }
}

/// Strip a just-enrolled phone-held key again: for when the factor cannot
/// be recorded — passlane would otherwise not know to ask the holder, and
/// the vault would be unreachable through it.
pub(crate) fn rollback_enrollment(vault: &mut KeepassVault) -> Result<(), Error> {
    vault.update_challenge_response(None)
}

/// The enrollment's single approval, on its way into the re-key write:
/// the holder is asked for the create-key answer (the request the
/// responder minted for the seed the write is about to use), the file on
/// disk is checked to still be the one this enrollment opened, and the
/// (seed, answer) pair is recorded for the proving open.
struct EnrollingSource {
    inner: Arc<dyn ResponseSource>,
    /// The vault file's path, re-read when the answer arrives.
    path: String,
    /// The file's KDF seed when the enrollment began: the file this
    /// command's in-memory vault was opened from. The write the answer
    /// is about to authorize must land on that file, not on whatever a
    /// sync client put at the path while the approval was waited for.
    opened_from: [u8; CHALLENGE_LEN],
    recorded: Mutex<Option<SaveAnswer>>,
}

/// The re-key write's answer: the seed the vault is written with, and
/// the holder's answer to it.
type SaveAnswer = ([u8; CHALLENGE_LEN], Zeroizing<Vec<u8>>);

impl ResponseSource for EnrollingSource {
    fn respond(&self, request: &PhoneRequest) -> Result<Answer, ResponseError> {
        let answer = self.inner.respond(request)?;
        // A replacement while the approval was being waited for must not
        // be saved over: the re-key writes this in-memory vault over the
        // file, and a sync client may have put another vault at the path
        // during the (human-paced) wait. The seed tells — nothing of
        // ours has touched the file since this enrollment opened it — so
        // a seed that no longer matches refuses the answer before any
        // write, leaving the replacement exactly as it landed. The save
        // then aborts with the vault in memory restored to the factors
        // it had. The window this leaves, between the check and the
        // write itself, is the microseconds of the re-key, not the
        // minutes an approval can take.
        match kdf_seed::read_kdf_seed(&self.path) {
            Ok(seed) if seed == self.opened_from => {}
            Ok(_) => {
                return Err(ResponseError::Unavailable(
                    "the vault file changed while its key creation approval was being waited \
                     for (a sync client may have replaced it); nothing was re-keyed and \
                     nothing was enrolled — the file stands as it is. Re-run the command to \
                     ask again."
                        .into(),
                ))
            }
            Err(e) => {
                return Err(ResponseError::Unavailable(format!(
                    "the vault file could not be re-read before the re-key ({}); nothing was \
                     re-keyed and nothing was enrolled. Re-run the command to ask again.",
                    e.message
                )))
            }
        }
        *self.recorded.lock().unwrap() = Some((request.challenge, answer.response.clone()));
        Ok(answer)
    }
}

/// Enrol `config`'s vault with the key `source`'s holder creates on
/// request. The vault must be open on the factors it has today (no
/// challenge-response), and `password` is the master password it was
/// opened with — the proving open of the re-keyed file uses it again.
pub(crate) fn enroll(
    config: &VaultConfig,
    vault: &mut KeepassVault,
    password: &str,
    vault_id: &str,
    source: Arc<dyn ResponseSource>,
) -> Result<Enrollment, Error> {
    if config.hwkey.is_some() || config.phone_key.is_some() {
        return Err(Error::new(&format!(
            "Vault '{}' already has a challenge-response factor. Remove it first with \
             'passlane hwkey remove'.",
            config.name
        )));
    }

    // 2. Re-key in one approval. If the save fails — the holder never
    //    answered, the request expired, the file was replaced — the
    //    vault type restores its previous factor in memory and the file
    //    on disk is untouched.
    let opened_from = kdf_seed::read_kdf_seed(&config.path)?;
    let recording = Arc::new(EnrollingSource {
        inner: source,
        path: config.path.clone(),
        opened_from,
        recorded: Mutex::new(None),
    });
    vault.update_challenge_factor(Some(enrolling_key(
        vault_id,
        &config.name,
        recording.clone(),
    )))?;

    // 3. Prove it: open the file as it is on disk with the one answer the
    //    approval produced. Anything wrong here is undone before
    //    returning — except a replaced file, which nothing of ours may
    //    touch again.
    match prove_enrollment(config, password, &recording) {
        Ok(()) => {}
        Err(ProofFailure::FileReplaced(e)) => return Err(e),
        Err(ProofFailure::Failed(e)) => {
            return Err(undo_failed_enrollment(config, vault, &recording, e));
        }
    }

    Ok(Enrollment {
        enrolled_at: crate::approvals::now_secs(),
    })
}

/// Undo an enrollment whose proof failed, saving the vault without the
/// factor again — unless the file on disk is no longer this enrollment's
/// own write, in which case nothing of ours may be saved over it.
fn undo_failed_enrollment(
    config: &VaultConfig,
    vault: &mut KeepassVault,
    recording: &EnrollingSource,
    e: Error,
) -> Error {
    // Re-check whose write is on disk before saving over it: the
    // proof did check, but a replacement may land in between, and
    // the rollback's save must clobber nothing but this
    // enrollment's own re-keyed file.
    let recorded = recording
        .recorded
        .lock()
        .unwrap()
        .as_ref()
        .map(|(seed, _)| *seed)
        .expect("the proof ran, so a save was recorded");
    match kdf_seed::read_kdf_seed(&config.path) {
        Ok(seed) if seed == recorded => match vault.update_challenge_factor(None) {
            Ok(()) => Error::new(&format!(
                "{} The phone-held key was not enrolled; the vault is as it was.",
                e.message
            )),
            Err(rollback) => Error::new(&format!(
                "{} Rolling the phone-held key back also failed: {}. The vault file \
                     now needs the phone-held key, but passlane does not know that yet — \
                     retry 'passlane hwkey add --phone', or recover with the recovery \
                     sheet ('passlane hwkey remove --secret').",
                e.message, rollback
            )),
        },
        Ok(_) => Error::new(&format!(
            "{} The vault file then changed while the enrollment was being undone \
                 (a sync client may have replaced it); nothing was saved over it. The \
                 file on disk is not this enrollment's write and stands as it is; \
                 nothing was enrolled and nothing was recorded.",
            e.message
        )),
        Err(read) => Error::new(&format!(
            "{} The vault file could not be re-read before the rollback ({}), so \
                 nothing was saved over it. The vault file now needs the phone-held \
                 key, but passlane does not know that yet — retry 'passlane hwkey add \
                 --phone', or recover with the recovery sheet ('passlane hwkey remove \
                 --secret').",
            e.message, read
        )),
    }
}

/// Why the proving open failed. A **replaced file** must not be touched
/// again — not even by the rollback, whose save would put the older
/// in-memory database over whatever a sync client put there.
enum ProofFailure {
    FileReplaced(Error),
    Failed(Error),
}

fn prove_enrollment(
    config: &VaultConfig,
    password: &str,
    recording: &EnrollingSource,
) -> Result<(), ProofFailure> {
    let (seed, answer) = recording
        .recorded
        .lock()
        .unwrap()
        .clone()
        .ok_or_else(|| {
            ProofFailure::Failed(Error::new("the save did not ask the holder for an answer"))
        })?;
    let on_disk = kdf_seed::read_kdf_seed(&config.path).map_err(|e| {
        ProofFailure::Failed(Error::new(&format!(
            "the vault file could not be re-read: {}",
            e.message
        )))
    })?;
    if on_disk != seed {
        return Err(ProofFailure::FileReplaced(Error::new(
            "the vault file changed while it was being re-keyed (a sync client may have \
             replaced it); the file on disk was not written by this enrollment. Nothing is \
             saved over it: that file stands as it is, this enrollment did not complete, and \
             the registry records no phone-held key. Reconcile the file (let the sync client \
             finish, or restore its version) and re-run 'passlane hwkey add --phone'.",
        )));
    }
    let key = fixed_key(config, FixedAnswer::new(seed, answer));
    match KeepassVault::open_with_challenge_factor(
        password,
        &config.path,
        config.keyfile.clone(),
        Some(&key),
    ) {
        Ok(_) => Ok(()),
        Err(e) => Err(ProofFailure::Failed(Error::new(&format!(
            "the re-keyed vault did not open with the holder's answer: {}",
            e.message
        )))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phone_key::tests::{MockPhone, config_for, hmac_sha1};
    use crate::phone_key::open_key;
    use passlane_approval::message::Operation;
    use passlane_core::vault::vault_trait::PasswordVault;

    const SECRET: [u8; 20] = [0x5a; 20];

    /// A registered vault with no second factor, and its file bytes.
    fn plain_vault(dir: &std::path::Path) -> (VaultConfig, Vec<u8>) {
        let path = dir.join("vault.kdbx");
        let path = path.to_str().unwrap();
        KeepassVault::new(path, "master-pw", None, None).unwrap();
        let config = config_for(std::path::Path::new(path));
        let bytes = std::fs::read(&config.path).unwrap();
        (config, bytes)
    }

    /// Open the vault with `key`; the error message if it does not open.
    fn open_failure(path: &str, key: Option<&keepass_ng::ChallengeResponseKey>) -> String {
        match KeepassVault::open("master-pw", path, None, key) {
            Ok(_) => panic!("the vault opened without the right factor"),
            Err(e) => e.message,
        }
    }

    #[test]
    fn the_single_approval_re_keys_the_vault_and_proves_it() {
        // passlane#89: one approval. The create-key request's challenge
        // is the seed the re-key write itself uses — the holder's answer
        // IS the write's challenge response, and the proof reuses it
        // without a second ask.
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let seed_before = kdf_seed::read_kdf_seed(&config.path).unwrap();
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));

        let enrollment = enroll(&config, &mut vault, "master-pw", "work", phone.clone()).unwrap();
        assert!(enrollment.enrolled_at > 0);

        // Exactly one ask: the create-key approval (gated on the
        // scan-back), whose answer the write used and the proof reused.
        // The two-step path — a separate save approval — is gone.
        let asked = phone.asked();
        assert_eq!(asked.len(), 1, "one approval: {asked:?}");
        assert_eq!(asked[0].operation, Operation::EnrollKey);
        // The approval's challenge is the seed the file was written
        // with, not the seed the vault arrived with.
        assert_eq!(
            asked[0].challenge,
            kdf_seed::read_kdf_seed(&config.path).unwrap()
        );
        assert_ne!(asked[0].challenge, seed_before);

        // The vault now needs the phone, and opens with it.
        assert!(open_failure(&config.path, None).contains("Incorrect key"));
        let key = open_key(&config, phone.clone()).unwrap();
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", &config.path, None, Some(&key))
                .is_ok()
        );
        // And the next save asks afresh, for its own new seed.
        let mark = phone.mark();
        let key = open_key(&config, phone.clone()).unwrap();
        let mut vault =
            KeepassVault::open_with_challenge_factor("master-pw", &config.path, None, Some(&key))
                .unwrap();
        vault
            .save_one_credential(passlane_core::vault::entities::Credential::new(
                None, "pw", "Example", "user", None, None,
            ))
            .unwrap();
        assert_eq!(
            phone
                .asked_since(mark)
                .iter()
                .map(|r| r.operation.clone())
                .collect::<Vec<_>>(),
            [Operation::Unlock, Operation::Save]
        );
    }

    #[test]
    fn a_holder_that_never_confirms_the_sheet_enrolls_nothing() {
        // The holder refuses at the key-creation step — which is exactly
        // what a recovery sheet that was never scanned back amounts to.
        // The refusal reaches the save before anything is written.
        let dir = tempfile::tempdir().unwrap();
        let (config, before) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        phone.refuse(ResponseError::Unavailable(
            "the recovery sheet was not scanned back".into(),
        ));

        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let err = enroll(&config, &mut vault, "master-pw", "work", phone.clone()).unwrap_err();
        assert!(
            err.message
                .contains("the recovery sheet was not scanned back"),
            "{}",
            err.message
        );
        // The vault was never re-keyed: byte for byte as it was.
        assert_eq!(std::fs::read(&config.path).unwrap(), before);
        assert_eq!(phone.asked().len(), 1, "it was asked exactly once");
    }

    /// A holder that answers the create-key approval while a sync client
    /// replaces the vault file — the mid-approval replacement the
    /// enrollment must never save over.
    struct ReplacingDuringApproval {
        replacement: std::path::PathBuf,
        target: String,
        inner: Arc<MockPhone>,
    }

    impl ResponseSource for ReplacingDuringApproval {
        fn respond(&self, request: &PhoneRequest) -> Result<Answer, ResponseError> {
            let answer = self.inner.respond(request)?;
            if request.operation == Operation::EnrollKey {
                std::fs::copy(&self.replacement, &self.target).unwrap();
            }
            Ok(answer)
        }
    }

    #[test]
    fn a_file_replaced_while_the_approval_is_waited_for_is_never_saved_over() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let replacement = dir.path().join("replacement.kdbx");
        KeepassVault::new(replacement.to_str().unwrap(), "other-pw", None, None).unwrap();
        let replacement_bytes = std::fs::read(&replacement).unwrap();

        let replacing = Arc::new(ReplacingDuringApproval {
            replacement,
            target: config.path.clone(),
            inner: phone.clone(),
        });
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let err = enroll(&config, &mut vault, "master-pw", "work", replacing.clone()).unwrap_err();
        assert!(
            err.message
                .contains("changed while its key creation approval was being waited for"),
            "{}",
            err.message
        );
        // The replacement stands, byte for byte — the re-key never saved
        // over it — and the single approval was the only ask.
        assert_eq!(std::fs::read(&config.path).unwrap(), replacement_bytes);
        assert_eq!(
            phone.asked().len(),
            1,
            "the create-key approval was answered; nothing followed"
        );
    }

    #[test]
    fn rollback_strips_the_factor_again() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        enroll(&config, &mut vault, "master-pw", "work", phone).unwrap();
        assert!(open_failure(&config.path, None).contains("Incorrect key"));

        rollback_enrollment(&mut vault).unwrap();
        let vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        assert!(vault.grep(None).is_empty());
    }

    #[test]
    fn an_enrolled_vault_is_not_enrolled_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = plain_vault(dir.path()).0;
        config.phone_key = Some(crate::vault_registry::PhoneKeyConfig {
            holder_kid: "0123456789abcdef".into(),
            vault_uid: None,
            enrolled_at: 1,
        });
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let err = enroll(&config, &mut vault, "master-pw", "work", phone.clone()).unwrap_err();
        assert!(
            err.message
                .contains("already has a challenge-response factor")
        );
        assert!(phone.asked().is_empty());
    }

    /// A recording of a save that already happened: one (seed, answer)
    /// pair, as the real EnrollingSource would hold it.
    fn primed_recording(seed: [u8; CHALLENGE_LEN]) -> Arc<EnrollingSource> {
        struct NeverAsked;
        impl ResponseSource for NeverAsked {
            fn respond(&self, _: &PhoneRequest) -> Result<Answer, ResponseError> {
                unreachable!("the proof reads the recording, not the source")
            }
        }
        Arc::new(EnrollingSource {
            inner: Arc::new(NeverAsked),
            path: String::new(),
            opened_from: seed,
            recorded: Mutex::new(Some((
                seed,
                Zeroizing::new(hmac_sha1(&SECRET, &seed).to_vec()),
            ))),
        })
    }

    #[test]
    fn a_replaced_file_is_classified_and_never_saved_over() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        // The enrollment's own re-keyed write: a vault that needs the
        // phone, with a known seed.
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        enroll(&config, &mut vault, "master-pw", "work", phone).unwrap();
        let seed = kdf_seed::read_kdf_seed(&config.path).unwrap();

        // A sync client replaces the file with another vault entirely.
        let replacement = dir.path().join("replacement.kdbx");
        KeepassVault::new(replacement.to_str().unwrap(), "other-pw", None, None).unwrap();
        let replacement_bytes = std::fs::read(&replacement).unwrap();
        std::fs::copy(&replacement, &config.path).unwrap();

        // The proof classifies it as a replacement, not a failed proof.
        let recording = primed_recording(seed);
        let classified = prove_enrollment(&config, "master-pw", &recording);
        assert!(matches!(classified, Err(ProofFailure::FileReplaced(_))));

        // And the undo of a *failed* proof (wrong answer, same replaced
        // file) does not save anything over it either: the re-read finds
        // a foreign seed and leaves the file alone. The in-memory vault
        // the undo holds is this branch's never-saved bystander — a
        // stand-in opened elsewhere stands in for it.
        assert!(
            KeepassVault::open("master-pw", &config.path, None, None).is_err(),
            "our password does not open the replacement"
        );
        let stand_in = dir.path().join("stand-in.kdbx");
        KeepassVault::new(stand_in.to_str().unwrap(), "bystander", None, None).unwrap();
        let mut held_vault =
            KeepassVault::open("bystander", stand_in.to_str().unwrap(), None, None).unwrap();
        let err = undo_failed_enrollment(
            &config,
            &mut held_vault,
            &primed_recording(seed),
            Error::new("the re-keyed vault did not open with the holder's answer: no"),
        );
        assert!(
            err.message
                .contains("changed while the enrollment was being undone"),
            "{}",
            err.message
        );
        assert!(
            !err.message.contains("vault is as it was"),
            "no rollback was claimed: {err}"
        );
        // The replacement stands exactly as it was, and opens with its
        // own password and no second factor.
        assert_eq!(std::fs::read(&config.path).unwrap(), replacement_bytes);
        assert!(KeepassVault::open("other-pw", &config.path, None, None).is_ok());
    }

    #[test]
    fn a_failed_proof_of_our_own_write_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        enroll(&config, &mut vault, "master-pw", "work", phone).unwrap();
        let seed = kdf_seed::read_kdf_seed(&config.path).unwrap();
        assert!(open_failure(&config.path, None).contains("Incorrect key"));

        let err = undo_failed_enrollment(
            &config,
            &mut vault,
            &primed_recording(seed),
            Error::new("the re-keyed vault did not open with the holder's answer: no"),
        );
        assert!(
            err.message.contains("the vault is as it was"),
            "{}",
            err.message
        );
        assert!(KeepassVault::open("master-pw", &config.path, None, None).is_ok());
    }

    #[test]
    fn an_enrolled_vault_opens_with_the_secret_itself() {
        // The factor is ordinary KeePass challenge-response: a YubiKey
        // programmed with the sheet secret — here `LocalChallenge`, which
        // computes exactly what such a slot does — opens the vault the
        // phone enrolled. That is the fallback the recovery sheet buys.
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        enroll(&config, &mut vault, "master-pw", "work", phone).unwrap();

        let secret_hex = passlane_approval::encoding::hex_encode(&SECRET);
        let as_a_yubikey_slot =
            keepass_ng::ChallengeResponseKey::LocalChallenge(secret_hex.clone());
        let vault = KeepassVault::open("master-pw", &config.path, None, Some(&as_a_yubikey_slot))
            .expect("the sheet secret opens the phone-enrolled vault");
        assert!(vault.grep(None).is_empty());

        // A different secret does not, and neither does no second factor.
        let wrong = keepass_ng::ChallengeResponseKey::LocalChallenge("00".repeat(20));
        assert!(open_failure(&config.path, Some(&wrong)).contains("Incorrect key"));
        assert!(open_failure(&config.path, None).contains("Incorrect key"));
    }
}
