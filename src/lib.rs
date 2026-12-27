//! Rusthorse: a local secrets vault with an approval-gated agent.
//!
//! Secrets live in a KeePass KDBX4 file. A long-running **agent** holds the
//! unlocked vault and is the only component that ever handles secret values.
//! Clients (the `rusthorse` CLI, AI coding agents, scripts) talk to the agent
//! over a Unix socket and can *use* a secret — for example by asking the agent
//! to run a command with the secret in its environment — only after the human
//! approves the exact request in a graphical dialog.
//!
//! The big picture is in `docs/architecture.md`, the security reasoning in
//! `docs/threat-model.md` and the wire format in `docs/protocol.md`.
//!
//! Module map:
//!
//! - [`vault`]: reading and writing the KDBX4 file.
//! - `restore`: the files of a restore: what is at the vault's path, the
//!   backup, and putting one in the place of the other.
//! - [`agent`]: the server side; policy, approvals, spawning approved commands.
//! - [`client`]: the client side of the socket protocol.
//! - [`protocol`]: request/response types and framing (including fd passing).
//! - [`ui`]: the `Ui` trait, the text dialogs may show (`dialog_text`), the
//!   zenity dialogs and the estimate of their height.
//! - [`dialog_program`]: showing dialogs with `rusthorse-dialog`, or zenity.
//! - [`dialog_protocol`]: the protocol between the agent and `rusthorse-dialog`.
//! - [`helper_program`]: finding and checking the helper programs the agent
//!   starts (`rusthorse-dialog`, `rusthorse-broker`) next to its executable.
//! - [`broker_grant`]: what a grant of the credential broker carries besides
//!   its token and key — the approved destination and the run's limits —
//!   and the rules shared with `rusthorse-broker` (method labels,
//!   token-shaped strings, usable keys).
//! - [`broker_protocol`]: the control channel between the agent and
//!   `rusthorse-broker`, tokens and grant IDs, the broker's limits and the
//!   file of certificate authorities it trusts.
//! - `broker_host`: the agent's side of the credential broker: the registry
//!   of grants, starting and supervising one broker per grant, admission,
//!   revocation and expiry.
//! - [`exec`]: program resolution and environment preparation for `run`.
//! - [`redact`]: streaming removal of secret values from command output.
//! - [`session_lock`]: locking when the screen locks or the computer suspends.
//! - [`settings`]: the agent's settings, their bounds and their file.
//! - `supervise`: deadlines and process groups for the helper processes of
//!   dialogs, and for the checks `doctor` runs of them.
//! - [`peer`]: identifying the process on the other end of the socket.
//! - [`audit`]: the append-only audit log, and reading it in pages.
//! - [`generate`]: generating random secret values.
//! - [`import`]: parsing `.env` files, and the approval and the batches of
//!   an import.
//! - [`keyring`]: the items of GNOME Keyring (any Secret Service), for imports
//!   the agent reads itself.
//! - [`paths`]: default file locations.
//! - [`util`]: small shared helpers.

pub mod agent;
pub mod audit;
pub mod broker_grant;
mod broker_host;
pub mod broker_protocol;
pub mod client;
pub mod dialog_program;
pub mod dialog_protocol;
pub mod exec;
pub mod generate;
pub mod helper_program;
pub mod import;
pub mod keyring;
pub mod paths;
pub mod peer;
pub mod protocol;
pub mod redact;
mod restore;
pub mod session_lock;
pub mod settings;
mod supervise;
pub mod ui;
pub mod util;
pub mod vault;
