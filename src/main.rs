mod actions;
mod agent;
mod approvals;
mod completion_cache;
mod hwkey;
mod keychain;
mod phone_key;
mod repl;
mod session_agent;
mod store;
mod ui;
mod vault_registry;

use crate::actions::add::AddAction;
use crate::actions::approvals::ApprovalsAction;
use crate::actions::approve::ApproveAction;
use crate::actions::change_password::ChangePasswordAction;
use crate::actions::completions::CompletionsAction;
use crate::actions::delete::DeleteAction;
use crate::actions::edit::EditAction;
use crate::actions::export::ExportAction;
use crate::actions::generate::GeneratePasswordAction;
use crate::actions::help::PrintHelpAction;
use crate::actions::hwkey::HwKeyAction;
use crate::actions::import::ImportCsvAction;
use crate::actions::list::ListAction;
use crate::actions::lock::LockAction;
use crate::actions::sessions::{SessionsListAction, SessionsLockAction, SessionsRevokeAction};
use crate::actions::show::ShowAction;
use crate::actions::unlock::UnlockAction;
use crate::actions::vault::VaultAction;
use actions::*;
use clap::{ArgAction, Command, arg};
use init::InitAction;
use std::env;

pub fn cli() -> Command {
    Command::new("passlane")
        .about("A password manager using Keepass as the storage backend.")
        .subcommand_required(false)
        .arg_required_else_help(false)
        .allow_external_subcommands(true)
        .arg(
            arg!(--vault <NAME> "Name of the vault to use for this command. Defaults to $PASSLANE_VAULT, then the active vault (see 'passlane vault use').")
                .global(true)
                .env("PASSLANE_VAULT"),
        )
        .subcommand(
            Command::new("init")
                .about("Initialize passlane. Walks you through the configuration process.")
        )
        .subcommand(
            Command::new("vault")
                .about("Manage vaults: list them, add one, switch the active vault, remove or rename.")
                .subcommand(
                    Command::new("list")
                        .about("List configured vaults and their state.")
                )
                .subcommand(
                    Command::new("add")
                        .about("Create a new vault or register an existing vault file.")
                        .arg(arg!([NAME] "Name for the vault, e.g. personal, work, family."))
                )
                .subcommand(
                    Command::new("use")
                        .about("Make a vault the active one used by default.")
                        .alias("switch")
                        .arg(arg!(<NAME> "Vault name."))
                )
                .subcommand(
                    Command::new("remove")
                        .about("Remove a vault from the configuration. The vault file is not deleted.")
                        .arg(arg!(<NAME> "Vault name."))
                )
                .subcommand(
                    Command::new("rename")
                        .about("Rename a vault.")
                        .arg(arg!(<OLD_NAME> "Current vault name."))
                        .arg(arg!(<NEW_NAME> "New vault name."))
                )
                .subcommand(
                    Command::new("info")
                        .about("Show details of a vault. Defaults to the active vault.")
                        .arg(arg!([NAME] "Vault name."))
                )
        )
        .subcommand(
            Command::new("add")
                .about("Adds an item to the vault. Without arguments adds a new credential, use -p to add a payment card and -n to add a secure note.")
                .arg(arg!(
                    -p --payments "Add a payment card."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "Add a secure note."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "Add a One Time Password authorizer."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -g --generate "Generate the password to be saved."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -l --clipboard "Get the password to save from the clipboard."
                ).action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("edit")
                .about("Edit an entry.")
                .arg(arg!(-c --credentials "Edit credentials.").action(ArgAction::SetTrue).requires("search"))
                .arg(arg!(-p --payments "Edit payment cards.").action(ArgAction::SetTrue))
                .arg(arg!(-n --notes "Edit secure notes.").action(ArgAction::SetTrue))
                .arg(arg!(-o --otp "Edit One Time Password authorizer.").action(ArgAction::SetTrue))
                .arg(arg!(<REGEXP> "The regular expression used to search services whose credentials to edit.").group("search").required(false))
                .arg_required_else_help(true)
        )
        .subcommand(
            Command::new("csv")
                .about("Imports credentials from a CSV file.")
                .arg(arg!(<FILE_PATH> "The the CSV file to import."))
        )
        .subcommand(
            Command::new("delete")
                .about("Deletes one or more entries.")
                .arg(arg!(
                    -c --credentials "Delete credentials."
                ).action(ArgAction::SetTrue).requires("search"))
                .arg(arg!(
                    -p --payments "Delete payment cards."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "Delete secure notes."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "Delete One Time Password authorizer."
                ).action(ArgAction::SetTrue))
                .arg(arg!(<REGEXP> "The regular expression used to search services whose credentials to delete.").group("search").required(false))
                .arg_required_else_help(true)
        )
        .subcommand(
            Command::new("show")
                .about("Shows one or more entries.")
                .arg(arg!(
                    -v --verbose "Verbosely display matches table in clear text."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -p --payments "Shows payment cards."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "Shows one time passwords (OTPs)"
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "Shows secure notes."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -c --credentials "Shows credentials by searching with the specified regular expression."
                ).action(ArgAction::SetTrue).requires("search"))
                .arg(arg!(
                    --out "Print password to stdout instead of copying to clipboard. This is an agent-facing reveal: the entry's 'agent' attribute (never|ask|allow, default never) applies and restricted entries are withheld."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    --plain "Render tables without borders for narrower output."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    --once "With -o, print the single matching OTP code to stdout and exit (no clipboard, no countdown). Errors if zero or multiple authorizers match. The code is valid only briefly. The entry's 'agent' attribute (never|ask|allow, default never) applies."
                ).action(ArgAction::SetTrue))
                .arg(arg!(<REGEXP> "Regular expression used to search services to show.").group("search").required(false))
                .arg_required_else_help(true)
        )
        .subcommand(
            Command::new("list")
                .about("Lists entries from the vault for scripting and automation. WARNING: outputs passwords to stdout. Secret fields follow each entry's 'agent' attribute (never|ask|allow, default never): restricted entries come back redacted.")
                .arg(arg!(
                    --json "Output as JSON"
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -v --verbose "Show full details in plain text output."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -p --payments "List payment cards."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "List secure notes."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "List TOTP entries."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -c --credentials "List credentials (default)."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    --code "With -o, output the currently generated TOTP code for each match instead of the stored secret. Codes are valid only briefly (see valid_for_seconds)."
                ).action(ArgAction::SetTrue))
                .arg(arg!(<REGEXP> "Regular expression to filter entries.").required(false))
        )
        .subcommand(
            Command::new("lock")
                .about("Lock a vault by removing its stored master password and revoking its session-agent sessions. Use --all to lock every vault.")
                .arg(arg!(
                    --all "Lock all configured vaults."
                ).action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("unlock")
                .about("Unlock a vault: open it and store the master password in the keychain. With --session, hold the unlock factors in the session agent instead (memory only).")
                .arg(arg!(
                    -o --otp "Legacy alias for --vault totp, the vault that held the one-time passwords before multi-vault support."
                ).action(ArgAction::SetTrue))
                .arg(
                    arg!(--session [SECS] "Hold the vault's unlock factors in the running passlane-agent (memory only, nothing in the keychain) for SECS seconds (default 3600, the one-hour tier, capped by the agent). Starts the agent when none is running and a default socket path is in use.")
                        .num_args(0..=1)
                        .default_missing_value("3600")
                        .value_parser(clap::value_parser!(u64))
                )
        )
        .subcommand(
            Command::new("sessions")
                .about("Manage the in-memory sessions held by the passlane session agent: unlock factors and timed approvals that live until expiry, revoke or lock. See docs/features/session-agent.md.")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("list")
                        .about("List the agent's live sessions (id, vault, grant, scope, expiry).")
                )
                .subcommand(
                    Command::new("revoke")
                        .about("Revoke sessions: one by id (or its short prefix), a vault's with the --vault flag, or all with 'revoke all'.")
                        .arg(arg!(<TARGET> "Session id (or short prefix from 'sessions list'), or 'all'."))
                )
                .subcommand(
                    Command::new("lock")
                        .about("Lock the session agent: revoke every session it holds (the agent keeps running).")
                )
        )
        .subcommand(
            Command::new("passwd")
                .about("Change the master password of the vault.")
                .arg(arg!(
                    -o --otp "Legacy alias for --vault totp, the vault that held the one-time passwords before multi-vault support."
                ).action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("hwkey")
                .about("Manage the vault's second factor: a hardware key (e.g. a YubiKey) or a phone-held key, protecting the vault with challenge-response.")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("add")
                        .about("Enrol a second factor for the vault: a hardware key, or with --phone a key held by another device.")
                        .long_about(
                            "Without --phone, enrolls one of the connected key's HMAC-SHA1 challenge-response slots \
                             (program it first with e.g. 'ykman otp chalresp'). The vault then opens only with the master \
                             password (and keyfile) plus that key; every save needs a touch.\n\nWith --phone, another device creates and holds the challenge-response secret — it never \
                             exists on this computer — and every open and save asks that device for an approval over the \
                             link transport (a QR code to scan, or a link to relay). The device shows a recovery sheet; \
                             the key is not enrolled until you scan that sheet back on the device. With no approver \
                             pinned yet, this command pairs the iOS app first (or pair it yourself beforehand with \
                             'passlane approvals pair'; the approval page needs 'passlane approvals enroll'). See \
                             docs/features/phone-held-key.md."
                        )
                        .arg(
                            arg!(
                                --phone "Enrol a key held by another device instead of a hardware key: the pinned approver, or when none is pinned the iOS app paired first."
                            ).action(ArgAction::SetTrue).conflicts_with_all(["slot", "serial"])
                        )
                        .arg(arg!(
                            --slot <SLOT> "Challenge-response slot to use (1 or 2)."
                        ).value_parser(["1", "2"]))
                        .arg(arg!(
                            --serial <SERIAL> "Serial number of the key to enroll, when several are connected."
                        ).value_parser(clap::value_parser!(u32)))
                        .arg(arg!(
                            --page <URL> "Approval page base URL — the domain the pairing link for the app rides on, used when --phone has to pair the device first. Defaults to $PASSLANE_APPROVAL_PAGE, then https://approve.northernpeaks.dev."
                        ).conflicts_with_all(["slot", "serial"]).requires("phone"))
                        .arg(arg!(
                            --approver <LABEL> "Label of the pinned approver that should hold the key. Defaults to the only pinned approver; with several, you are asked."
                        ).conflicts_with_all(["slot", "serial"]).requires("phone"))
                )
                .subcommand(
                    Command::new("remove")
                        .about("Remove the second factor from the vault: the hardware key or the phone-held key.")
                        .arg(arg!(
                            --secret "Recover with a backed-up secret instead of the enrolled factor: the HMAC-SHA1 slot secret of the hardware key, or the secret on the phone-held key's recovery sheet (lost key or phone)."
                        ).action(ArgAction::SetTrue))
                )
                .subcommand(
                    Command::new("status")
                        .about("Show the enrolled second factor (hardware key or phone-held key) and connected keys.")
                )
        )
        .subcommand(
            Command::new("export")
                .about("Exports the vault contents to a CSV file.")
                .arg(arg!(
                    -p --payments "Exporet payment cards."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "Export secure notes."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "Shows one time passwords (OTPs)"
                ).action(ArgAction::SetTrue))
                .arg(arg!(<file_path> "The the CSV file to export to."))
        )
        .subcommand(
            Command::new("gen")
                .about("Generate a random password and copy it to the clipboard.")
                .arg(arg!(
                    --out "Print password to stdout instead of copying to clipboard."
                ).action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("approve")
                .about("Verify an approval response pasted from the approval page and release the pending request it answers.")
                .long_about("Verifies the response envelope against the pinned approver keys (replay-protected, request-id matched), then releases the pending request: an Allow turns into a grant the original command consumes on re-run. BLOB is the pasted envelope, or @<file> to read it from a file. Without --response, at a terminal, the response is pasted at a prompt (one that does not echo it, on macOS and Linux).")
                .arg(arg!(
                    --response <BLOB> "The response envelope from the approval page (or @file). Omit it at a terminal to paste the response at a prompt."
                ).required(false))
        )
        .subcommand(
            Command::new("approvals")
                .about("Manage approvers for the link transport: pair the iOS app or enroll the approval page, list pins, inspect pending requests.")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("pair")
                        .about("Pair the iOS app as an approver (SPEC §5: QR-borne pairing secret, mutual confirmation codes).")
                        .long_about(
                            "Prints a pairing link and terminal QR for the passlane app. The app scans it, \
                             both sides show two confirmation codes, and its sealed pairing response is \
                             pasted back here; the pin is stored only after the mutual code is \
                             confirmed. The pairing secret and the request envelope ride the URL \
                             fragment, so the domain never sees either. Without the app, the approval \
                             page is the other path: 'passlane approvals enroll'."
                        )
                        .arg(arg!(
                            --page <URL> "Approval page base URL — the domain the pairing link rides on. Defaults to $PASSLANE_APPROVAL_PAGE, then https://approve.northernpeaks.dev."
                        ))
                )
                .subcommand(
                    Command::new("enroll")
                        .about("Pin the static approval page as an approver (SPEC §6: ECDH key + passkey binding ceremony).")
                        .long_about("Prints an enrollment link for the approval page. The page enrolls a WebCrypto ECDH encryption key and a WebAuthn passkey, and its passkey signs SHA-256(enrollment_nonce ‖ ECDH public key); the pasted blob is verified and both keys pinned before any approval travels.")
                        .arg(arg!(
                            --page <URL> "Approval page base URL. Defaults to $PASSLANE_APPROVAL_PAGE, then https://approve.northernpeaks.dev."
                        ))
                )
                .subcommand(
                    Command::new("list")
                        .about("List pinned approvers.")
                )
                .subcommand(
                    Command::new("pending")
                        .about("List pending approval requests and their state.")
                )
                .subcommand(
                    Command::new("link")
                        .about("Print the link of a still-pending request again, to relay it to the approver (unlock and save requests of a phone-held key included).")
                        .arg(arg!(<RID> "Request id, or its first characters as 'approvals pending' shows them."))
                )
                .subcommand(
                    Command::new("remove")
                        .about("Forget a pinned approver.")
                        .arg(arg!(<LABEL> "Label of the approver to remove."))
                )
        )
        .subcommand(
            Command::new("repl")
                .about("Launch the interactive REPL session.")
        )
        .subcommand(
            Command::new("completions")
                .about("Generate shell completions and save to ~/.passlane/. Shows the line to add to your shell rc file.")
                .arg(arg!([SHELL] "Target shell (bash, zsh, fish). Auto-detected from $SHELL if omitted."))
        )
}

/// The vault a command targets: the --vault flag or $PASSLANE_VAULT first,
/// then the legacy unlock -o / passwd -o alias for the migrated TOTP vault.
fn explicit_vault(matches: &clap::ArgMatches) -> Option<String> {
    if let Some(name) = matches.get_one::<String>("vault") {
        return Some(name.clone());
    }
    match matches.subcommand() {
        Some(("unlock", sub)) | Some(("passwd", sub))
            if sub.get_one::<bool>("otp").map_or(false, |v| *v) =>
        {
            Some("totp".to_string())
        }
        _ => None,
    }
}

fn main() {
    env_logger::init();
    let matches = cli().get_matches();

    // Migrate the pre-multi-vault configuration before anything reads it.
    if let Err(e) = vault_registry::migrate_legacy() {
        eprintln!("{}", e);
        std::process::exit(1);
    }
    // Pick the target vault up front so every action, including the REPL,
    // works on the same vault. An explicitly named vault must resolve or the
    // command aborts; the implicit (active) vault may be missing for commands
    // like init or gen, which surface the error later via current().
    // Vault-management commands, vault-independent commands and the REPL are
    // exempt: a stale --vault/PASSLANE_VAULT name must not lock the user out
    // of the very commands ('vault list', 'vault add', 'init') that fix the
    // situation — and inside the REPL, 'vault use <name>' recovers. Exempted
    // commands fall back to the active (or only) vault when the explicit
    // name doesn't resolve.
    let subcommand = matches.subcommand().map(|(name, _)| name);
    // No subcommand at all means help output (or the bare REPL): never gate
    // that on vault resolution, so 'passlane --vault bogus' still shows help.
    let needs_vault = match subcommand {
        Some(
            "vault" | "init" | "gen" | "completions" | "repl" | "approvals" | "approve"
            | "sessions",
        ) => false,
        Some(_) => true,
        None => false,
    };
    if let Some(name) = explicit_vault(&matches) {
        if let Err(e) = vault_registry::init_current(Some(name.as_str())) {
            if needs_vault {
                eprintln!("{}", e);
                std::process::exit(1);
            }
            eprintln!(
                "Warning: ignoring the unknown vault '{}' — using the active vault instead.",
                name
            );
            let _ = vault_registry::init_current(None);
        }
    } else if let Err(e) = vault_registry::init_current(None) {
        // Fail fast with the actionable resolution error (e.g. "several
        // vaults are configured and none is active") instead of letting the
        // command die later on the generic "No vault selected".
        if needs_vault {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    }
    enum RoutedAction {
        Action(Box<dyn Action>),
        UnlockingAction(Box<dyn UnlockingAction>),
    }

    let action = match matches.subcommand() {
        Some(("init", _)) => RoutedAction::Action(Box::new(InitAction {})),
        Some(("vault", sub_matches)) => {
            RoutedAction::Action(Box::new(VaultAction::new(sub_matches)))
        }
        Some(("add", sub_matches)) => RoutedAction::Action(Box::new(AddAction::new(sub_matches))),
        Some(("show", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(ShowAction::new(sub_matches)))
        }
        Some(("list", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(ListAction::new(sub_matches)))
        }
        Some(("delete", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(DeleteAction::new(sub_matches)))
        }
        Some(("csv", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(ImportCsvAction::new(sub_matches)))
        }
        Some(("lock", sub_matches)) => RoutedAction::Action(Box::new(LockAction::new(
            sub_matches.get_one::<bool>("all").map_or(false, |v| *v),
        ))),
        Some(("unlock", sub_matches)) => RoutedAction::Action(Box::new(UnlockAction::new(
            sub_matches.get_one::<u64>("session").copied(),
        ))),
        Some(("passwd", _)) => RoutedAction::Action(Box::new(ChangePasswordAction::new())),
        Some(("sessions", sub_matches)) => {
            let action: Box<dyn Action> = match sub_matches.subcommand() {
                Some(("list", _)) => Box::new(SessionsListAction::new()),
                Some(("revoke", revoke_matches)) => {
                    // The global --vault flag scopes 'revoke all' to one
                    // vault; plain 'revoke all' drops everything.
                    let vault = revoke_matches.get_one::<String>("vault").cloned();
                    let target = revoke_matches
                        .get_one::<String>("TARGET")
                        .cloned()
                        .unwrap_or_else(|| "all".to_string());
                    Box::new(SessionsRevokeAction::new(target, vault))
                }
                Some(("lock", _)) => Box::new(SessionsLockAction::new()),
                _ => Box::new(PrintHelpAction::new(cli())),
            };
            RoutedAction::Action(action)
        }
        Some(("hwkey", sub_matches)) => {
            RoutedAction::Action(Box::new(HwKeyAction::new(sub_matches)))
        }
        Some(("approve", sub_matches)) => {
            RoutedAction::Action(Box::new(ApproveAction::new(sub_matches)))
        }
        Some(("approvals", sub_matches)) => {
            RoutedAction::Action(Box::new(ApprovalsAction::new(sub_matches)))
        }
        Some(("export", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(ExportAction::new(sub_matches)))
        }
        Some(("edit", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(EditAction::new(sub_matches)))
        }
        Some(("gen", sub_matches)) => {
            RoutedAction::Action(Box::new(GeneratePasswordAction::new(sub_matches)))
        }
        Some(("completions", sub_matches)) => {
            let shell = sub_matches.get_one::<String>("SHELL").cloned();
            RoutedAction::Action(Box::new(CompletionsAction::new(shell, cli())))
        }
        Some(("repl", _)) => {
            // The REPL opens no vault up front: its cache is refreshed the
            // way every command's used to be.
            completion_cache::refresh_if_stale();
            repl::start_repl();
            return;
        }
        _ => {
            if env::args().len() == 1 {
                repl::start_repl();
                return;
            } else {
                RoutedAction::Action(Box::new(PrintHelpAction::new(cli())))
            }
        }
    };
    // A command that opens the vault brings the completion cache up to
    // date from that vault after the unlock, with no keychain read. Every
    // other command refreshes a stale cache here, as before (the refresh
    // is skipped without a terminal and while a session serves the vault).
    if matches!(action, RoutedAction::Action(_)) {
        completion_cache::refresh_if_stale();
    }
    match action {
        RoutedAction::Action(action) => {
            action
                .run()
                .map(|msg| println!("{}", msg))
                .unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    std::process::exit(1);
                });
        }
        RoutedAction::UnlockingAction(action) => {
            action
                .execute()
                .map(|msg| println!("{}", msg.unwrap_or("".to_string())))
                .unwrap_or_else(|e| {
                    eprintln!("{}", e);
                    std::process::exit(1);
                });
        }
    }
}
