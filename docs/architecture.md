# Architecture

This document explains how Rusthorse is put together: the components, how a
request flows through them, how data is stored, and where each part lives in
the code. Security reasoning is in the [threat model](threat-model.md); the
wire format is in [protocol.md](protocol.md).

## Overview

```mermaid
flowchart LR
    subgraph caller["Caller: your shell, an AI agent, a script"]
        CLI["rusthorse (CLI)"]
    end
    subgraph agentbox["rusthorse agent — systemd user service"]
        H["connection handler<br/>SO_PEERCRED check"]
        P["policy & approvals"]
        V["unlocked vault<br/>(in memory)"]
        C["approved command<br/>(child of the agent)"]
        R["redactor"]
        L["audit log"]
    end
    U(("you"))
    F[("vault.kdbx")]

    CLI -- "Unix socket: JSON messages<br/>+ data frames (input, output)" --> H
    H --> P
    P -- "dialogs (rusthorse-dialog,<br/>or zenity)" --> U
    P --> V
    V <-- "decrypt / encrypt" --> F
    P -- "spawn" --> C
    C -- "stdout / stderr pipes" --> R
    R -- "redacted output as data frames;<br/>the CLI writes its own stdout" --> CLI
    P --> L
```

The CLI and agent share a binary; the dialog, manager and credential broker
are optional separate programs:

- **The agent** (`rusthorse agent`) runs for the whole desktop session. It is
  the only component that decrypts the vault, holds the decrypted database,
  shows approval/secret-entry dialogs and starts approved commands. An
  approved `reveal` also sends one value to its client.
- **The CLI** (every other subcommand) is a thin client. It turns command-line
  arguments into one request, sends it over the socket, prints the response
  and exits. For `run` it receives no values from the vault. It holds a value
  only when supplied by the user or requested through `reveal`; `init` without
  an agent handles the new master password locally.
- **`rusthorse-manager`** (GTK 4 and libadwaita, built separately) is a
  window to manage entries: a client of the agent like the CLI, which shows
  or copies a value only through an approved `reveal`. It never opens the
  vault or asks for a master password. See [Visual manager](#visual-manager).
- **`rusthorse-dialog`** (GTK 4 and libadwaita, built separately) shows one
  dialog for the agent and exits. Without it, the agent uses zenity.

- **`rusthorse-broker`** is one process per HTTP grant. It receives only that
  grant's credential, token, approved origin and limits, not the vault or
  master password. It puts the credential where the program put the token,
  in requests it forwards to that HTTPS origin only, and relays responses;
  the agent owns approval, accounting and revocation.

## Process model

```mermaid
flowchart TB
    systemd["systemd --user"] --> agent["rusthorse agent<br/>(non-dumpable)"]
    agent --> dialog["rusthorse-dialog, or zenity<br/>(one process per dialog)"]
    agent --> broker["rusthorse-broker<br/>(one process per grant, non-dumpable)"]
    agent --> cmd["approved command<br/>(own process group)"]
    terminal["terminal / AI agent"] --> shell["shell"] --> cli["rusthorse run …"]
    cli -. "socket + fds" .-> agent
    cmd -. "pipes owned by the agent<br/>(the caller's own fds only with --no-redact)" .-> cli
```

- The agent is started by systemd, so it is **not** a descendant of the
  caller. Linux (with Yama `ptrace_scope=1`, the default on Ubuntu and Mint)
  only lets a process inspect its own descendants, and the agent also marks
  itself non-dumpable (`PR_SET_DUMPABLE=0`), which blocks inspection by any
  other process of the same user and disables core dumps.
- Approved commands are children of the agent, in their own process group.
  The caller's shell cannot attach to them with a debugger either.
- Dialogs are separate processes started by the agent — `rusthorse-dialog`,
  or zenity when it is not installed. The caller cannot answer them through
  its terminal.

## Lifecycle of a `run` request

```mermaid
sequenceDiagram
    autonumber
    participant C as rusthorse run (caller)
    participant A as agent
    participant Z as dialog
    participant X as approved command

    C->>A: connect; Run{bindings, argv, cwd, env, redact} (fds 0,1,2 only with --no-redact)
    A->>A: SO_PEERCRED: same uid? read process chain
    A->>A: resolve program, clean environment,<br/>refuse details too long to show
    alt vault locked
        A->>Z: master password dialog
        Z-->>A: password
        A->>A: decrypt vault.kdbx (Argon2id)
    end
    A->>A: check entries exist (UUIDs)
    A->>Z: approval dialog (command, program, directory, secrets, requester,<br/>where it connects, warnings)
    Z-->>A: Allow once — via a socket pair
    Note over A,Z: Any other answer, or none in time, is recorded and ends<br/>the request here: the command does not run
    A->>A: audit record (fail closed)
    A->>A: re-check: same vault generation? same program and directory inodes? same entries?
    A->>X: spawn with env + secrets; stdout, stderr = agent-owned pipes;<br/>stdin = /dev/null (or a pipe with --stdin)
    loop while running
        opt run --stdin
            C-->>A: the CLI reads its own stdin and sends it as data frames
        end
        X-->>A: output
        A-->>C: redacted output as data frames; the CLI writes it to its stdout/stderr
    end
    X-->>A: exit (not yet reaped)
    A->>A: terminate what is left of its process group, join all workers, reap
    A->>A: audit record (exit status)
    A-->>C: Exited{code, signal}
    C->>C: exit with the same status
```

Cleaning the environment (`exec::prepare_env`) removes `LD_*` variables,
whatever the requester sent for the variables that receive values, tokens or
the broker's address, and variables whose name is empty or contains `=`, and
sorts the others the dialog must show: variables that can make the program
run other code (`RISKY_VARS`), variables that name where it connects
(`exec::destination`: `*_URL`, `*_HOST`, …, shown under "Destinations") and
variables that route its connections or change which servers it trusts
(proxies, certificate authorities, shown as a warning). A later duplicate
replaces an earlier one, as in the command's environment. Destination values
are shortened for the dialog and the audit record (`shown_destination`:
scheme, host and port of a URL, item by item in a list variable such as
`GOPROXY`, split as its program splits it); a value without an
unambiguous form is replaced by `(not shown)` and named in a warning. The
command gets the values unchanged.

When the command exits, and also if the caller disconnects (for example it is
killed or interrupted) before that, the agent sends `SIGTERM` to whatever is
left of the command's process group and `SIGKILL` three seconds later. A
caller that disconnects (or half-closes) earlier, while the dialog is open,
takes the dialog with it: the agent watches the connection from the moment
the request is read, takes the dialog down, checks again after the human
answers and once more right before the command starts, and starts nothing
([protocol](protocol.md#framing)). One that disconnects after that last check
is noticed once the command has started, which is then stopped in the same
way.

The leader is reaped only afterwards, so its process group id cannot be
reused by an unrelated process while it is being signalled. A process whose
main thread has exited while other threads still run counts as alive.

With redaction, the agent never touches the caller's own descriptors. It
sends the redacted output over the connection as data frames, and the
`rusthorse run` process writes them to its stdout and stderr (and, with
`--stdin`, reads its own stdin and sends it on). Output is delivered like in a
pipeline: while the caller stays connected, the agent waits for it to read,
however slowly. `rusthorse run` writes each channel on its own thread and
grants the agent credit per channel as it writes, so a stuck stdout does not
hold up stderr (each channel has a 1 MiB window). The only thing the agent
writes is its own socket. A full close, a half-close or a protocol violation
by the caller cancels the request: the agent shuts the socket down — which
fails any send in progress at once — and terminates the command. Input has
its own window too, so input that the command has not read yet never stops
the agent from reading the connection. If the caller's stdout or stderr is
closed (`| head`), or a write to either fails otherwise, `rusthorse run` shuts
the connection down (through a handle that
needs no lock) and exits with status 141, like a process killed by
`SIGPIPE` — within about half a second, even if its other output is stuck.

## Lifecycle of a `broker_run_v2`

The CLI sends a distinct request (since protocol 9) with entry names, variable
names, each binding's destination (`--broker VAR=ENTRY@URL`) and the run's
limits (`--broker-requests`, `--broker-lifetime`, `--broker-locks`), never a
token or source key. It checks the destinations and the limits before sending,
and pairs a `--url` with the broker binding by the same entry spelling; an
alias that would instead expose the entry's provider URL is refused. The agent
refuses unknown fields, parses each destination into an origin (`https://`,
a lowercase host name that is not an IP address, an optional port) and a
base path, checks the limits, resolves UUIDs, and rejects duplicate brokered
entries, mixed use of the same entry, invalid variables and credentials
outside 8–4096 visible ASCII characters. Nothing in the entry decides the
destination: there is no default and no fallback to its URL. The helper's
availability and room for the grants are checked even before unlocking; no
grant is served if the agent's expiry thread could not start.

The approval shows, for each grant, the variables of its token and of the
broker's address, the entry, the approved origin and the base path apart
from it (marked "not a limit"), how and when it ends, and its request limit
(or no limit) and concurrency; then bindings by value in a mixed run,
command, program, directory and requester. Its explanation says that the key
goes in the token's place in requests to the approved origin, at any path
there. It warns about spending credit (a request limit is not a spending
limit), opaque request bodies and unredacted output when requested. All dialog parts pass `dialog_text` and the
size checks; no part is truncated. A single ordinary grant fits the tested
zenity height estimate, but two or more may exceed it and be refused;
`rusthorse-dialog` scrolls, subject to the text limits.

Preparation is one transaction:

1. Record approval, then under the agent's state lock check the generation,
   read the credentials and enter all grants as `starting`. Lock order is
   state then registry; admission never acquires the vault-state lock.
2. Record each grant's creation durably, bind its loopback port and start its
   broker. As soon as the process exists, register its control channel and
   process handle. Under that same registry lock, check `starting` and send
   `Install` non-blockingly. A revocation before this sends no credential; a
   revocation after it contains the registered broker even before `Ready`. A
   send that cannot complete fails preparation closed.
3. Wait at most 10 seconds for installation and readiness. The broker hardens
   itself before reading, validates the install and listening fd, parses the
   CA bundle, initializes TLS and registers sockets before answering `Ready`.
4. Under the registry lock require every grant to remain `starting`, then
   activate them together and start the command. Failure ends all grants,
   stops their brokers and releases the ports before a did-not-run answer.
   Cleanup also precedes a best-effort `aborted` audit record.

The command gets one token per broker binding (`rh_` plus 64 lowercase hex
characters), and `http://127.0.0.1:PORT` plus the destination's base path in
its URL variable. The agent replaces requester values for those variables and adds
`127.0.0.1` to `NO_PROXY` and `no_proxy`. This helps clients that honor those
variables; it does not force a client to use them. Other entries may still be
given by value. Default output redaction covers both values and tokens;
`--no-redact` passes the requester's three input/output descriptors through
and can expose a printed token.

### HTTP, admission and accounting

One broker owns one listener, one credential and one grant. The agent keeps a
duplicate listener until the command ends, preventing port reuse after broker
failure while that command might still use it. The broker runs with an empty
environment, cwd `/`, its own process group and a socket pair as stdin/stdout;
stderr is discarded. It is not an OS sandbox.

HTTP/1.1 is used on both hops; TLS 1.2/1.3, SNI and `Host` from the approved
origin and the fixed ALPN offer `http/1.1` on the upstream hop. No request
target or header changes where the broker connects. Each request uses a new
TLS connection. The broker sets `Host`, `Content-Length` and
`Accept-Encoding` (identity) and drops hop-by-hop headers; it forwards the
other request headers, the method (not `CONNECT`, `TRACE` or `OPTIONS`) and
the origin-form path and query as the program sent them, with a body on any
accepted method. It knows nothing about the API: there is no route, header
list or query rule, and any path at the approved origin is allowed. The
program presents the token literally in a request header; the broker
replaces each exact occurrence of it in the forwarded header values with the
credential, in one pass, and refuses the request (`401`, before admission)
when no forwarded header value holds it, when it appears elsewhere in the
head, when another token-shaped string or the credential itself appears
there, or when the head grows past its limit. Redirects and encoded
responses are refused; literal credentials in relayed bodies are redacted,
and relayed headers that carry the credential or a token are dropped. SSE is
streamed through the redactor, which retains a small suffix needed to match a
credential split across chunks. Opaque request bodies are not inspected. See
the [scope amendment's rules](adr/0013-credential-broker.md#the-broker-without-profiles-or-presets),
which keep phase 1's
[framing, admission and forwarding rules](adr/0013-credential-broker.md#requests-and-responses)
without their route check.

Declared bodies are limited to 16 MiB, with a 64 MiB per-broker reservation
budget before admission. The reservation is held by both the exchange until a
response head and the body bytes, including bytes Hyper retains for writing.
It returns only after both release it; kernel socket buffers are outside this
budget. At most 16 requests are in flight and 64 client connections open per
grant. DNS uses `getaddrinfo` on bounded blocking work: a lookup retains its
semaphore slot until it actually returns, even after its request timed out.
Public addresses are tried in order within one 10-second resolution/connect
deadline, without a second resolution. There is no Happy Eyeballs; a stalled
first address may consume the deadline.

The broker numbers admissions from 1 and names each request's method by its
label only (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OTHER`). The
agent's reader validates numbers and the message's shape (a route, a path or
a raw method breaks the conversation), refuses invalid state/limits
immediately, or reserves a use and slot
under the registry lock. A bounded per-grant queue (256 jobs) feeds an audit
thread, which durably records the admission, rechecks state and lifetime, then
answers exactly once. Only then is the body read and the request forwarded. An
admitted attempt spends its use regardless of its outcome; each SDK retry is
another attempt. `finished` frees its slot and queues its completion record. A
failed completion record revokes the grant.

### Ending grants and the unlock barrier

The registry distinguishes `starting`, `active`, `exhausted` and `revoked`.
Exhaustion stops new admissions and lets admitted requests finish. A normally
revoked broker stays alive until its command ends; its registry entry remains
listed and consumes the 16-slot cap. If the broker exits, the entry is removed
sooner, but the run keeps its copy of the listener until cleanup.
`status.grants` counts only starting, active and exhausted grants. Listing and
revocation work while locked, without a dialog.

Every grant ends on explicit lock, failed save, agent exit or its command's
end; entry changes, manual revocation, broker failure and expiry end the
grants they concern. Every automatic lock ends every starting grant. For
active/exhausted grants it follows the run's `automatic_locks`: `end` or
`continue` (the CLI's default, with a 12-hour maximum lifetime). Broker
traffic never postpones the vault's idle lock.

Revocation is decided under the registry lock: no later admission succeeds.
The agent tells the brokers and immediately refuses admissions waiting for
audit, without waiting for the log. It allows 250 ms to send and one second
for confirmation, then kills and reaps an unresponsive broker. Concurrent
revocations wait for the same completed containment, not merely a requested
kill. A lock/edit/revocation is reported done only after every concerned
broker confirms or is gone. Requests already sent may still take effect; there
is a window between decision and containment. Suspend locking retains the
timing limitations of
[L20](threat-model.md#l20--locking-with-the-screen-depends-on-the-desktops-signals).

When the agent sees the command's leader exit or the requester disconnect, it
revokes before terminating the remaining process group or draining output.
Descendants outside that group may survive, but their token loses its grant.
Ports are released after the run's cleanup.

An agent timer checks expiry every second on `CLOCK_BOOTTIME`. The broker
independently watches its installed remaining lifetime on that clock,
rereading at intervals of at most one second while scheduled so suspension
counts, and checking again before forwarding and relaying response data.
Expiry closes existing work and drops the credential. The broker reports
`finished` but no unsolicited `revoked`; it confirms a later agent revoke. EOF
on the control channel exits immediately without waiting for DNS work. SIGTERM
of the agent normally causes this EOF (systemd also kills its cgroup), but
does not run the serve-loop `StopGrants` guard, so it does not produce
`agent_stopped` grant-end records.

For grants surviving automatic locks, the agent keeps a keyed fingerprint of
the encrypted file bytes last read or written, across locks. At unlock, under
the state lock it checks the generation, compares fingerprints and decides
`vault_changed` for all surviving grants when different or missing. It
releases the state lock, contains the brokers, writes the unlock record
outside that lock, then rechecks the generation before publishing the unlocked
vault and new fingerprint. A lock before the comparison cancels the attempt
and keeps the previous fingerprint; a subsequent valid unlock finds the
change. Once comparison decided revocation, a later lock cannot cancel it.
Failed unlocks retain the previous fingerprint; an agent save of another entry
updates it without revoking unrelated grants.

## Policy

| Request | Unlock needed | Human interaction |
|---|---|---|
| `status`, `lock` | no | none |
| `unlock` | — | master password dialog |
| `create_vault` | — (there is no vault yet) | new master password dialogs |
| `list`, `show` | yes | none — metadata only |
| `add` (value typed by you) | yes | value dialog |
| `add --stdin` | yes | approval |
| `add --generate` | yes | approval (the agent generates the value) |
| `change_password` | yes | current and new password dialogs |
| `backup` | yes | none — the copy is as protected as the vault; audited |
| `restore` | no | approval, then the vault's current master password (when it is unlocked, or a KeePass file is at its path) and the backup's |
| `import` (values from the client) | yes | one approval for the batch |
| `keyring_items`, `dotenv_names` | no | approval (the requester learns labels, attributes or names) |
| `import_from` (values read by the agent) | yes | one approval for the batch, naming the source |
| `edit` | yes | approval (+ value dialog with `--value`) |
| `remove` | yes | approval |
| `reveal` | yes | approval with a warning; the dialog names the client's stated purpose (print, show, copy) |
| `run` | yes | approval |
| `broker_run_v2` | yes | approval of each grant's approved origin and the run's limits |
| `grants`, `revoke_grant` | no | none |
| `configure` | yes | approval showing each old and new value |

"Metadata" is the entry name, group, kind, username, URL, host, port, tags,
whether a value and notes exist, the *names* of other fields and the
modification time. Values, notes and the values of other fields are never
sent without approval.

Fields that the KDBX file marks as *protected* (KeePassXC lets you protect
any field) are withheld from metadata as well; `protected_fields` lists their
names.

### Vault generation

The agent keeps a *generation* counter, incremented on every unlock, lock and
saved change. Every approved request that uses the unlocked vault or changes
it or the settings, except `restore`, records the generation before it
asks the human and acts only if it is unchanged afterwards — checked under the
same lock that reads the values or applies the change — so a lock, edit or
removal that happens while a dialog is open cancels the request instead of
acting on stale information. `restore` has a rule of its own, since it also
works on a locked vault and replaces the file whole: if the vault was unlocked
when it began, any lock before the current master password has been checked
stops it, and a later one does not; right before the replacement it checks
that the file at the vault's path is still the one it examined. An unlock records the generation before showing
the password dialog and is cancelled if a `lock` arrived meanwhile.

### Every use is asked

An approval covers the one request it was given for: the same command run
again is asked again. Earlier builds could remember an approval for a while
("Allow for N"); that was removed
([ADR 0014](adr/0014-no-remembered-approvals.md)).

### Locking

The decrypted vault is dropped after the idle timeout (default 15 minutes; see
[Agent settings](#agent-settings)) without an *approved* use (`status`, `list`, `show` and denied requests do not
count), on `rusthorse lock`, when a save fails, when the agent stops, and when
the session is locked or the computer is about to sleep. A command that is
already running keeps values it was given by ordinary bindings. Broker grants
instead obey the rules above; automatic locks can keep them alive.

The last two come from `session_lock`
([ADR 0009](adr/0009-lock-on-screen-lock-and-suspend.md)): three threads
(`zbus`, blocking API) watch logind's `PrepareForSleep` on the system bus —
holding a *delay* inhibitor, taken at start and after each resume and released
once the vault is locked, so that logind waits for the lock, up to its
`InhibitDelayMaxSec` —, logind's session `Lock` signal and `LockedHint` for
sessions of the agent's user, and the screensavers' `ActiveChanged` on the
session bus. Each reads signals on one connection and asks its questions (the
owner of logind's name, a session's user, the inhibitor — the last on a helper
thread) on a second one with a 2-second limit, so that a reply never waits
behind queued signals; the inhibitor never delays a lock, the other questions
by at most that limit. logind's signals count only from the current owner of
its name; malformed ones are ignored. A lock from them drops the vault and
changes the generation even when it is already locked, so an unlock under way
does nothing. Signals only lock; no signal unlocks. A watcher whose bus goes
away reports itself inactive in `status` and connects again every five
seconds; on connecting — and when a screensaver appears — it locks if a
session is locked or a screensaver on already, or if it gets no answer in
time. The inhibitor is let go only once the lock is done — never because
logind left or restarted (systemd keeps inhibitors across restarts); that only
changes `status`. (Two caveats: while none is held, no suspend is under way
and logind is on the bus, the watcher also asks for one again every 30
seconds; and an inhibitor belongs to one connection of the watcher — when the
watcher's own bus connection is lost, it is let go within about 30 seconds,
and a new one is asked for once the watcher has connected again.) The agent's
handle on the watchers closes their connections
and waits up to 3 seconds for their threads when the agent is dropped. The
watchers exist only with the `session-lock` Cargo feature (on by default).
Those of suspend and those of the screen lock start and stop apart, so that
`configure` can turn one off without letting go of the other's inhibitor.

### Agent settings

Four settings — the idle timeout, the dialog timeout, and locking on suspend and on screen lock — come from their
defaults, the settings file `$XDG_CONFIG_HOME/rusthorse/agent.toml` and the
flags of `rusthorse agent`, in that order (`settings`,
[ADR 0007, section 3](adr/0007-visual-manager.md#3-persistent-agent-configuration-m2)).
The agent reads the file when it starts and refuses to start with a file or
a flag it cannot accept (a value out of bounds, an unknown key, a file other
users can change). `status` reports each setting and its source.

`configure` changes them while the agent runs; only the manager's Settings
page sends it (the CLI has no command for it). One at a time: before anyone is
asked, it refuses a value out of bounds, a setting a flag fixes, and any
change when the agent was started without a settings file (an agent embedded
in a test); it needs the vault unlocked (asking for the master password
first), and the human's approval of each old and new value. The answer is
recorded first, fail closed; after Allow, under the state's lock and only if
the generation did not change, the agent replaces the file (missing
directories made, and the directory that holds each synced, as for a new
vault; a private temporary file, synced, renamed, the directory synced, as
a directory only),
sets the settings in effect and bumps the generation. Then it tells
the dialogs their new timeout (a dialog already open
keeps its own), starts or stops the watchers of a lock trigger that changed,
and checks the idle lock at once: the approval is not a use of the vault, so
a shorter timeout counts from the last use. The idle timer runs every second
even while the timeout is off, so that turning it on needs nothing else.

## Storage format

The vault is a standard KeePass **KDBX 4** file, written with the
[`keepass`](https://crates.io/crates/keepass) crate:

- Written as KDBX 4.1, the only version the crate writes. A KDBX 4.0 file,
  which KeePassXC writes when nothing in it needs 4.1, is written back as
  4.1; a newer KDBX 4, and KDBX3 or older, are read but not written.

- New vaults: outer encryption AES-256, inner stream ChaCha20, GZip
  compression (the `keepass` crate's defaults); an existing file keeps its
  own.
- Key derivation for new vaults: Argon2id, 64 MiB, 20 passes, 2 lanes
  (about 0.7 s per unlock on a desktop CPU). Existing files keep their own
  parameters.

### Field mapping

| Rusthorse | KDBX field | Protected in the file | Returned without approval |
|---|---|---|---|
| name | `Title` | no | yes |
| username | `UserName` | no | yes |
| value | `Password` | yes | **no** |
| url | `URL` | no | yes |
| host | `Host` (custom) | no | yes |
| port | `Port` (custom) | no | yes |
| kind | `Kind` (custom): `api-key`, `login`, `server`, `device` or `ssh-key` | no | yes |
| notes | `Notes` | yes | **no** |
| tags | `Tags` | — | yes |
| group | entry's group path | — | yes |
| other fields | custom fields | as stored | names only |

Entries in the recycle bin are ignored, and none is put there: `add` and
`edit` refuse a group path that leads into it. Edits record the previous
state in the entry's KeePass history, so KeePassXC can show and restore old
versions; a move to another group (`edit --group`) also records the previous
group and the time of the move (`PreviousParentGroup`, `LocationChanged`).

A `Kind` field that holds anything other than the five kinds (written by
another client) is reported as one of the other fields, by name only, and
the entry has no kind. A metadata field that the file marks as protected —
`Kind` included — is withheld like a value. The kind only labels fields
([ADR 0008](adr/0008-entry-kinds.md)); no policy reads it.

Nothing for the credential broker is stored: a grant's destination and
limits come with each run. A `Rusthorse.Broker` field, where phase 1 stored
a broker profile as JSON, is one of the other fields: listed by name only,
never read, interpreted, migrated or widened, and kept as it is through
edits, saves and replacements (`add --replace`, `import --replace`), like any
custom field.

### Saving

Every change is saved immediately:

1. The new database is written to a temporary file in the same directory
   (mode `0600`) and `fsync`ed.
2. The current file is hard-linked to `vault.kdbx.bak`.
3. The temporary file is renamed over `vault.kdbx` (atomic) and the directory
   is `fsync`ed. A new vault is linked into place instead (and the temporary
   name removed): a link fails if `vault.kdbx` exists, so creating a vault
   never replaces one that another program created meanwhile.

Creating a vault makes its missing directories (mode `0700`) and, before
step 1, `fsync`s the directory that holds each one it made — also those
made before a failure — so that a crash cannot keep the vault and lose the
name of its directory. A sync that fails fails the creation, before
anything is written; a later attempt does not know of a directory an
earlier one made and could not sync.

Before step 1, and again between steps 1 and 2, the agent compares the file's
device, inode, size and modification time with what it loaded. If another
program (KeePassXC, a sync client) changed the file, the save is refused with
`vault_changed` instead of silently discarding those changes; locking and
unlocking reloads the file. The two checks narrow the window but are not an
atomic compare-and-swap, so only one program should write the vault at a time
(threat model L15). Every change is a transaction on an in-memory copy: if any
part of it fails (one invalid entry in an import, say), all of it is rolled
back. If the save itself fails, the agent locks the vault so that memory never
holds changes that are not on disk. A failure after step 3's rename — syncing
the directory — is different: the new file is already in place, so the agent
answers `outcome_unknown` (the change may not survive a crash) rather than
"not saved", and locks the vault so that the next unlock reads whatever the
file then holds. After a password change, the old-password `vault.kdbx.bak`
is deleted only once a save has completed.

### Restoring a backup

`restore` ([`src/restore.rs`](../src/restore.rs), and `Agent::restore`)
replaces the vault's file with a backup the requester names. It holds the
dialog lock from start to end, so no unlock, creation of a vault or second
restore runs meanwhile; a lock can. In order:

1. It notes whether the vault is unlocked and the count of locks so far, and
   reads what is at the vault's path (`Current::examine`): nothing, a vault
   (it begins as a KDBX file, of any version), or something that is not one
   (not KDBX, not a regular file, over 128 MiB). What it cannot examine, open
   or read is none of these, and refuses the restore: a program can cause
   that for a vault that is there. The file is opened as one to unlock is,
   without waiting.
2. Every dialog the restore may show is measured with its longest line; one
   that does not fit refuses it.
3. The approval. It names the backup, the vault and the name under which the
   current file is kept, and warns when the vault is unlocked but its file is
   missing or not a vault, when a file there is not a vault, and when live
   grants would end.
4. The current master password, up to three times. With the vault unlocked,
   it is compared with the one in memory, whatever is at the path, and only
   while no lock came since step 1: an unlocked vault that was locked, even
   if it was unlocked again, stops the restore and is never replaced by a
   check of the file. With it locked, it must open the bytes read in step 1;
   if those are no vault, it is not asked for.
5. Only now the backup is read, whole, and must be KDBX 4; its password, up
   to three times, must open those bytes.
6. The same bytes go to a private temporary file next to the vault, `fsync`ed.
   Missing directories are made as for a new vault; the mode of one that
   exists is not changed.
7. `restored` is recorded; if it cannot be, the restore stops.
8. Under the state lock, the file from step 1 gets a second name
   (`vault.kdbx.before-restore`, or the first free of `-2`, `-3`…; a hard
   link, which fails if the name exists), its fingerprint is compared with
   step 1's, and the temporary file is renamed over it. Where there was no
   file, the new one is linked into place, which fails if one appeared. A
   directory in the vault's place is renamed aside instead, so for a moment
   nothing is there; if something else takes the place then, the directory
   stays aside and the answer is `outcome_unknown`. The directory is `fsync`ed. The vault is locked, which
   also changes the generation, and every grant ends (`vault_changed`).

A failure before the replacement leaves the vault's file as it was and
removes the temporary one. As for a save, the comparison and the rename are
not one step (threat model L15), and a failed sync after the rename is
`outcome_unknown`.

The directories that saves, restores and backups sync — the vault's, after
the rename and after the old-password copy is deleted; the one that holds each
directory made for a new vault or a restore; a backup's — are opened as directories
only (`O_DIRECTORY`), as are those that the settings file's saves and the
audit log sync. A vault file — to unlock it, for a restore
to read it and the backup, or a backup's copy to verify it — is opened without waiting (`O_NONBLOCK`) and read only if it is a
regular file, and a backup checks the vault file and copies it through the
same descriptor. What a program puts in place of one is not waited on. In
place of a directory, a FIFO or another file fails that sync at once, as
any other failure of it would: after the rename, the save's outcome is
unknown; after the old-password copy is deleted, the save is done and the
failed sync reported. In place of the vault file, it fails the unlock (not
a regular file) or a save's or backup's check (`vault_changed`); in place
of a backup's copy, the copy does not verify. Once a backup has checked the vault file, what is
put in its place is not read: the backup copies the file it checked.
Before, the agent waited for a writer to such a FIFO — for a save or a
backup with the state held, which held off every lock with the vault
unlocked.

Deleted entries are recorded in the KDBX `DeletedObjects` list, so that
merging with an older copy does not bring them back. Vault files larger than
128 MiB are refused before anything is decrypted.

## Concurrency

The agent accepts connections on one thread and handles each connection on
its own thread; a connection carries exactly one request, which must arrive
within 10 seconds. At most 64 connections are handled at once and at most 8
requests may wait for a dialog; more are refused. A request whose requester
goes away while it waits gets no dialog when its turn comes (the agent
checks right before each dialog), and is not carried out: the agent checks
again under the state mutex, right before it saves, backs up, reads a
value or puts an unlocked vault in use. Shared state (the vault,
the generation and the last-use time) sits behind one
mutex that is never held while a dialog is open or a command is running. A
second mutex serializes dialogs, so you are asked one question at a time. A
background thread checks the idle timeout every second.

### Dialogs

The agent shows its dialogs with `rusthorse-dialog`, Rusthorse's own GTK 4
program ([ADR 0006](adr/0006-own-dialog-program.md)), and with zenity only
when that program is not installed. Both are separate processes started from
an absolute path, with `/` as working directory and a minimal environment,
and both answer through a socket pair rather than a pipe, because other
processes of the same user can open a pipe through `/proc/<pid>/fd` but not
a socket. Default **Deny**, a timeout that denies, and only exact, expected
answers approve, in both.

Every string a dialog shows goes through `ui::dialog_text` first. Dialogs
draw only characters whose glyphs are predictable: printable ASCII, the
letters of Latin-1 and Latin Extended-A (accented letters of European
languages) except look-alikes of ASCII (`×`, `÷`, `ı`, `Ĳ`, `ĳ`, `ĸ`, `ŉ`,
`ſ`), and the punctuation of Rusthorse's own texts. Every other character —
controls, line and paragraph separators, invisible and combining characters,
other scripts, emoji — is shown as a `\u{…}` escape, so nothing a requester
sends can hide, reorder or overlap other text, letters of other scripts cannot
pass for Latin ones, and what is drawn has a known width. (Text that literally
contains `\u{…}` looks the same as an escape; the reader must assume the
character it names.)

**`rusthorse-dialog`.** The agent looks for it in the directory of its own
executable only, and uses it if — after resolving links — it is a regular,
executable file owned by the user or root that neither its group nor others
can write (under the umask of Debian, Ubuntu and their derivatives,
`cargo install` leaves it group-writable: the installation guide removes that
bit). If
the agent's own executable was replaced since it started, it shows no dialog
until restarted. The program gets one end of a socket pair as standard input
and output: the agent sends one length-framed JSON request (at most 64 KiB:
version, a random identifier, the dialog's texts) and closes its sending
side; the program answers with one frame (at most 32 KiB) carrying the same
version and identifier, and exits. An approval needs that one well-formed
answer, end of stream and a clean exit, all within one deadline (the dialog
timeout plus 5 seconds), recalculated before every read and write, so that an
answer sent a byte at a time cannot stretch it; after it the dialog counts as
unanswered. The program runs in its own process group, which the agent kills
— descendants that kept the socket open included — and then the program
itself, in case it left the group, before it reaps it, so neither id can
have been reused. The same happens, before the deadline, when the program
that asked goes away: while it waits for the answer, the agent also polls
the requester's connection, without reading it, and when that connection
is closed (for a run, also half-closed) it takes the dialog down this way
and records `requester_gone`; with zenity too.
Anything else — a crash, a partial, oversized or
contradictory answer, a failure after answering — is an error, never an
approval. Its environment holds only the session's display, D-Bus and locale
variables (and the X authority file, resolved before `HOME` changes), with
`HOME` and the XDG directories pointing to a new `0700` directory removed
after the dialog (those of configuration, data and cache: `XDG_CONFIG_HOME`,
`XDG_DATA_HOME`, `XDG_CACHE_HOME`; `XDG_RUNTIME_DIR` stays the session's and
`XDG_DATA_DIRS` is set to the system's, `/usr/local/share:/usr/share`), and
in-memory GSettings: no per-user GTK configuration,
style sheet or setting can restyle the dialog or enable the GTK Inspector.
The program refuses a request of another version, or with text that is not
drawable as it is, before showing anything. It shows every string as plain
text — no markup — in a window whose content scrolls while the buttons stay
in view; when the content does not fit, **Allow** stays disabled until its end
has been in view once (an obligation to reach the end, not proof of reading),
and a line next to it says "Scroll to the end to allow".
Selectable text takes the keyboard focus, so the end can be reached without a
mouse. Text wraps without hyphens — Pango would otherwise draw a hyphen that
is not in a command or a path where it breaks a long word — and the keys of
detail rows break between words only, with a parenthesized qualifier
("unverified", "environment") drawn small under its key.

**zenity.** zenity is run from `/usr/bin` (or `/usr/local/bin`), never
through `PATH`, under the same supervision: its own process group, a deadline
(its timeout plus 5 seconds), at most 64 KiB of output. Text for the entry dialog has backslashes and underscores
escaped. The question dialog is laid out with Pango markup — a headline, an
explanation, one block per detail, the facts in one quieter line, the
warnings in bold — after `&`, `<`, `>`, quotes and the backslash become
character references (the backslash as `&#92;`, which reads the same whether
or not zenity processes escape sequences), so a value can neither add a tag
nor be changed. It uses no colour or icon of its own, only options zenity 3
and 4 share. Only an exit status of 0 with no output, line
breaks aside, (Allow once) counts as approval.

zenity's dialogs cannot scroll, and their buttons sit below the content, so
with zenity a request whose dialog would be too tall to read at once is
refused rather than shown truncated. The height is estimated in pixels for an
11-point interface font at 96 DPI: details are monospaced (every character
the same width; one outside ASCII counted twice), warnings, which may quote
the requester, are measured as if every character were a bold "W", and lines
are wrapped word by word as Pango does, so text built from words just over
half a line long is counted as the line per word it really takes. The content
may take at most 880 pixels, leaving 200 for the title bar, buttons and a
desktop panel on a 1080-pixel screen. In the dialogs measured with the real
renderer (Sans 11, nearly two thousand built to be as tall as possible), the
real height stayed below the estimate, by 1 to 60 per cent. Larger fonts, a
higher scale or a smaller screen make dialogs taller than estimated.

With either program, a request whose dialog text would exceed 4000
characters is refused,
and imports — the CLI's and the manager's — are split into batches whose
dialogs fit (`import::batch_sizes`): at most 100 entries, the text within
those 4000 characters and, where the dialog cannot scroll (zenity), within the
estimated height.

## Audit log

Each decision appends one JSON object to `audit.jsonl`: time, action, outcome,
entry names, requester chain and, for `run`, the command line and directory.
The time is taken from the system clock when the record is written, so an
approval is dated after the human answered (usually within a moment), not when
the request arrived. Values are never logged. If a record cannot be written,
approval-gated requests are refused ("fail closed"). Broker runs add public
grant IDs, entries, approved origins and base paths. Each grant has a
fail-closed `created` record and a best-effort `ended` record with its
reason and admitted, finished, unknown and refused counts. Each admission has
a durable `broker_request` record with the method's label (`GET`, `HEAD`,
`POST`, `PUT`, `PATCH`, `DELETE` or `OTHER`) and a completion record with
the label, outcome, status and byte counts; never raw methods, paths, query
strings, headers, bodies, tokens or credentials. Which path at the approved
origin a request reached is therefore not recorded. Refusals are counted through revocation confirmation
rather than logged individually. An admission revoked while its record is
written gets a `not_forwarded` follow-up and counts as refused. Last
request/end records may arrive after the run's reply; a grant's end record is
its last record. The requests a destination answered with `401 Unauthorized`
are counted apart from these records, as the broker reports each request's
end: `grants` shows the count, and the run's reply names the grants that have
one, so that `rusthorse run` can say that the destination did not accept the
key. See [cli.md](cli.md#rusthorse-audit) and
[protocol.md](protocol.md#agentbroker-control-channel-broker-protocol-2).

Each record is synced to disk (`fdatasync`) when it is written, after the
names that lead to it (`AuditLog::record`). At every record the directory
that holds the log file — for a log reached through a symbolic link, the
directory of the file the link leads to — is opened, checked through that
open directory to hold the file the record goes into, by the name the log's
path leads to, and only then synced. The parent of each directory the
agent makes for the log is synced too, at every record until that sync
succeeds. If a directory sync or that check fails, the record fails and is
not written; if writing the record or `fdatasync` fails, the record fails
too, but part or all of it may be in the file, the record of an action that
was refused. A rename, replacement or removal by another program that
still stands at the check fails the record; one undone before the check goes
unnoticed, and the sync that follows covers the name put back. A program
that renames, replaces or removes the log after the check takes the record
with the file (out of the log, if it removes or
replaces it), and syncing the names it gives is its own. The names of
directories the agent did not make are taken as durable and as not
changing, and so are a symbolic link to the log and the directories on the
way to it. As for the vault's saves, any error of a directory sync is a
failure: on a file system whose directories cannot be synced, or with a log
directory the agent cannot read, every record fails, so the vault stays
locked and approval-gated requests are refused. Each directory is opened
as a directory only (`O_DIRECTORY`): a FIFO or another file that a program
put in place of one fails the record at once, instead of making the agent
wait, with the log held, for a writer to the FIFO. The same holds for the
directories that the vault's saves and backups and the settings file's
saves sync (see [Saving](#saving)). The log file itself is opened without
waiting (`O_NONBLOCK`, cleared once it is open) and written to only if it
is a regular file: a FIFO in its place — which would make the record wait
for a reader, and, once it has one, wait while the FIFO is full, every
other record behind it — or any other file that is not a regular one fails
the record at once, with nothing written to it. (Only the tests turn this
off, `AgentConfig::audit_fifo_waits`, so that a FIFO there can stand for a
disk that holds records up; `rusthorse agent` never does.)

`rusthorse audit` and the manager's History page read the file directly:
the CLI at its own configured path, the manager at the path the agent
reports in `status.audit_log`. The manager reads it in pages from its end
(`audit::read_page`: at most 256 KiB and 200 records a page, complete lines
only, a cursor that notices a rotated or truncated file, or another line
where the next page would end).

## Code map

| Module | Responsibility |
|---|---|
| [`src/main.rs`](../src/main.rs) | Command-line parsing and output formatting. |
| [`src/guide/ai.md`](../src/guide/ai.md) | The guide for AI agents that `rusthorse guide ai` prints. |
| [`broker/`](../broker) | Per-grant HTTP/TLS process and broker/system tests. |
| [`src/broker_grant.rs`](../src/broker_grant.rs) | What a grant carries besides its token and key: the destination's rules (origin and base path), the run's limits, method labels, token-shaped strings and which values the broker can send. |
| [`src/broker_protocol.rs`](../src/broker_protocol.rs) | Control frames, grant/token types, limits and CA-file validation. |
| [`src/broker_host.rs`](../src/broker_host.rs) | Agent registry, preparation, admission, audit jobs, expiry and containment. |
| [`src/agent.rs`](../src/agent.rs) | The agent: socket server, policy, unlock, approvals, `run`. |
| [`src/vault.rs`](../src/vault.rs) | KDBX4 access, field mapping, atomic saves. |
| [`src/restore.rs`](../src/restore.rs) | The files of a restore: what is at the vault's path, reading the backup, putting it in place. |
| [`src/session_lock.rs`](../src/session_lock.rs) | Locking on suspend and screen lock: the D-Bus watchers. |
| [`src/protocol.rs`](../src/protocol.rs) | Request and response types, framing, fd passing. |
| [`src/client.rs`](../src/client.rs) | Client side of the protocol; relays a `run`'s input and output. |
| [`src/ui.rs`](../src/ui.rs) | The `Ui` trait, `dialog_text`, the zenity implementation and its height estimate. |
| [`src/dialog_program.rs`](../src/dialog_program.rs) | Starting and supervising `rusthorse-dialog`; falling back to zenity when it is not installed. |
| [`src/helper_program.rs`](../src/helper_program.rs) | Finding and checking the helper programs the agent starts (`rusthorse-dialog`, `rusthorse-broker`) next to its own executable; running their `--check` for `doctor`. |
| [`src/supervise.rs`](../src/supervise.rs) | Deadlines and process groups for the helper processes of dialogs. |
| [`src/dialog_protocol.rs`](../src/dialog_protocol.rs) | The protocol between the agent and `rusthorse-dialog`. |
| [`dialog/`](../dialog) | `rusthorse-dialog`, the GTK 4 dialog program, and its tests on a virtual display. |
| [`manager/`](../manager) | `rusthorse-manager`, the GTK 4 window to manage entries: agent requests on a worker, the window, tests on a virtual display. |
| [`src/exec.rs`](../src/exec.rs) | Program resolution and environment cleaning for `run`. |
| [`src/redact.rs`](../src/redact.rs) | Streaming redaction of secret values. |
| [`src/peer.rs`](../src/peer.rs) | Peer credentials and the requester process chain. |
| [`src/audit.rs`](../src/audit.rs) | The audit log: appending records, and reading it in pages for the manager's History page. |
| [`src/settings.rs`](../src/settings.rs) | The agent's settings, their bounds and their file (`agent.toml`). |
| [`src/generate.rs`](../src/generate.rs) | Generating random values. |
| [`src/import.rs`](../src/import.rs) | `.env` parsing, the import approval and import batches. |
| [`src/keyring.rs`](../src/keyring.rs) | GNOME Keyring (Secret Service) for imports the agent reads; a fake service for tests (`fake-keyring`). |
| [`src/paths.rs`](../src/paths.rs), [`src/util.rs`](../src/util.rs) | Locations and helpers. |
| [`tests/agent.rs`](../tests/agent.rs) | End-to-end tests against a real agent. |
| [`packaging/`](../packaging), [`tests/packaging.rs`](../tests/packaging.rs) | The Debian package's scripts and files, and their tests. |
| [`contrib/systemd/`](../contrib/systemd) | The service file for source installations. |

## Design decisions

The reasoning behind the main choices is recorded as
[architecture decision records](adr/README.md); the index lists every record
with its status.

## Visual manager

`rusthorse-manager` ([ADR 0007](adr/0007-visual-manager.md),
[user guide](manager.md)) is a separate GTK 4 client of the agent, like the
CLI: it never opens the vault and never receives the master password. Its
forms carry metadata only; every change is a request the agent approves in
its own dialog.

- **Import.** It asks the agent for the keyring's items (`keyring_items`)
  or a `.env` file's names (`dotenv_names`) — the agent asks the human
  first — lets the human tick them, and sends `import_from` in batches with
  names only; the agent reads the values ([ADR 0012](adr/0012-import-read-by-the-agent.md)).
- **First start.** With no vault, it offers **Create vault…**, which sends
  `create_vault`: the agent asks for the new master password in its own
  dialogs. With nothing listening on the socket, it offers **Start agent**,
  which runs `systemctl --user start rusthorse-agent.service` — systemd, not
  the manager, starts the agent ([ADR 0011](adr/0011-first-start-from-the-manager.md)).
- **Requests.** It uses the current protocol's requests and targets entries by
  UUID. Before each request it checks the agent's protocol version. One
  request started by the human runs at a time, on a worker thread, with
  bounded waits; closing the window shuts the connection down. A lost answer
  to a request with effects is reported as an unknown outcome, never retried.
- **Status.** A background `status` every five seconds, also while a
  request waits for the human; it never blocks the controls and does not
  postpone the idle lock. A result that predates a request of the human's is
  ignored. A lock it observes clears the entries and a shown value, and
  answers the waiting request returns afterwards that describe the
  vault as open — a value, a list, an "unlocked" status read before the
  lock — are dropped, and the manager asks for the status again. An unlock
  done elsewhere (the CLI) loads the list, which asks nothing because the
  vault is open.
- **Show.** `reveal` with purpose `show`: the value appears in a window of its
  own, as plain monospace text that is not selectable, for at most 30
  seconds or until the window loses focus. Its Copy button copies the shown value without a new approval.
- **Kinds.** The entry form starts with a Kind row; the kind decides which
  of Username, URL, Host and Port the form offers and what the URL is called
  ("Endpoint URL" for an API key, "Admin page" for a device). A row with a
  value is always shown, and a "Show all fields" switch shows every row
  ([ADR 0008](adr/0008-entry-kinds.md)). The kind grants nothing, and the
  manager's command templates infer nothing from it.
- **Copy.** `reveal` with purpose `copy`: the value goes to the clipboard as
  plain text and stays until something else is copied; the desktop and
  clipboard histories may keep it. See
  [ADR 0007, section 2](adr/0007-visual-manager.md#copy) and
  [threat model L14](threat-model.md#l14--some-flows-move-values-through-the-client).
- **Grants.** The page lists on entry, every five seconds while shown, and
  after human requests or revocations. Revocation runs beside a pending human
  request, without a dialog; listing and revocation each have a 30-second job
  deadline. Rows are keyed by grant ID, updated in place and retained as Ended
  until the page is left, to keep another Revoke button from moving into a
  removed row's place. Each grant shows its approved origin, and its base
  path apart, as setup of the program's base URL and not a limit, and says
  whether its destination answered requests with `401` (**Key refused**, in
  the warning colour when it did), as of the last listing. No token reaches
  this page.
- **History.** The page reads the audit log file the agent's status names,
  on a thread of its own, a page at a time from its end
  ([Audit log](#audit-log)), only while the vault is unlocked; Lock now and
  an observed lock clear it, as they clear the entries, and a page still
  being read is then dropped. After Lock now, the vault counts as locked
  until the next status. Filters choose among the records read. Every text is drawn
  as plain text through the dialogs' filter. It sends the agent no request
  of its own.
- **Settings.** The page shows each setting `status` reports, with its
  source; one a flag fixes cannot be changed. A choice is kept across status
  checks until the agent reports other settings. Apply sends `configure`
  with only the settings that differ, and only while the last status says
  the vault is unlocked and Lock now was not sent since. Each dialog ends
  within its timeout (5 minutes at most); a `configure` that waits behind
  other dialogs, or that finds the vault locked meanwhile and asks for the
  master password first, can outlast the manager's ten-minute wait, which
  then reports its outcome as unknown.
- **Command templates.** An entry offers two command templates, each
  labelled: one gives the value to the command (`run`), the other goes
  through the broker and leaves the destination, the token's variable and
  the base URL's variable for the human to fill in. Nothing in the broker
  template is inferred from the entry's kind, its URL or a field phase 1
  stored; left unfilled, it is not a valid command; and no template is
  stored with the entry.
  The manager shows no broker profile and edits none: there are none.
- **Memory.** Values live in zeroizing buffers in Rust; GTK's own copies
  are emptied when no longer needed but cannot be wiped reliably, and a
  copied value is out of reach. The process is non-dumpable, so the desktop
  portal refuses it; its file dialogs are GTK's own
  (`manager/src/file_dialog.rs`).

## Native package

The Debian package installs four programs: `rusthorse`, `rusthorse-dialog`,
`rusthorse-manager` and `rusthorse-broker`. It recommends `ca-certificates`.
The broker parses the first existing candidate from
`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt` and
`/etc/ssl/ca-bundle.pem`, after `open_ca_file` verifies the resolved regular
file and every parent directory are root-owned and not group/other-writable. A
bad first candidate fails closed; it is not skipped. `doctor` checks the file
properties but leaves certificate parsing to broker startup.

`packaging/build-deb.sh` refuses install-before-check, cross-target and
`--manifest-path` options (cargo-deb names each package after the package
name of its manifest, unchecked, which could put it outside the staging
directory), takes `--output DIR` itself (default `target/debian`; a DIR
given that exists and is not a directory is refused before anything is
built), builds the workspace in release mode without test features, checks
the built broker, generates completions/licenses/docs, and runs `cargo deb`
with a new staging directory of its own as its output
(`target/release/packaging/staging.*`, mode 0700).
`check-broker.py --staged` then lists that directory: every entry must be a
regular file, examined without being followed, and there must be at least
one. It extracts each package, checks every entry named `rusthorse-broker`
(at least one across the run), and only when all pass moves the packages to
DIR under cargo-deb's names (a rename on the same file system; otherwise a
copy into a new file in DIR, flushed, then renamed), replacing any link at
those names without following it, and prints their paths. On a refusal or
any other failure it deletes the staging directory whole and moves nothing
more; `build-deb.sh` also deletes it if cargo-deb fails or the script is
interrupted. See `packaging/check-broker.py` and R01–R04 in the review
history. `--check` reports `test_upstream`; doctor and packaging refuse
such a build. Without debug assertions the feature does not compile. With
the feature but no `RUSTHORSE_BROKER_TEST_ROOTS`, the broker still uses
production configuration; the agent clears its environment. This does not
replace trust in the helper program itself.
