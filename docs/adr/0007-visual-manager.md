# 0007. A visual manager that remains a client of the agent

- Status: Accepted
- Accepted: 2026-11-09, when the maintainer asked that the ADRs' statuses be
  brought in step with what is built and reviewed
- Implementation: unreleased. M1 implemented and reviewed (2026-11-01, the
  rounds in the [review history](../threat-model.md#11-review-history)).
  Of M2, the agent's settings and the History page (both reviewed ready on
  2026-11-05) and the lock on screen lock and suspend
  ([ADR 0009](0009-lock-on-screen-lock-and-suspend.md)); listing and
  revoking remembered approvals was dropped on 2026-11-19 (section 4). Of
  M3, the import windows
  ([ADR 0012](0012-import-read-by-the-agent.md)) and restoration, dropped on
  2026-11-10 and built on 2026-12-26 (section 5 and the last amendment); the
  KeePassXC handoff was dropped on 2026-11-19 (section 6). Nothing of this
  ADR is left to build.
- Date: 2026-11-01
- Amended: 2026-11-01 — Copy of a value (section 2), at the maintainer's
  request: without it, long random keys had to be retyped. A first design
  served the value to a single paste; trying it on Cinnamon showed that the
  desktop itself defeats that, and the maintainer chose a plain copy.
- Amended: 2026-11-05 — History (section 4), at the maintainer's choice: the
  manager reads the audit log file the agent's status names, as
  `rusthorse audit` does, instead of through a new agent request. Any
  program of the user can read that file (L13), so a request would protect
  nothing, and would add code to the agent and the protocol.
- Amended: 2026-11-05 — Agent settings (section 3), after a review of the
  plan by Codex and the maintainer's choices: changes apply at once, need an
  unlocked vault, and the bounds are fixed; `reload_config` is dropped.
- Amended: 2026-11-10 — Restoration (section 5), at the maintainer's
  decision: there is no `restore` operation, in the agent or in the manager
  (superseded 2026-12-26: see the last item).
  A backup is the vault file as it was, so restoring it is putting that file
  in the vault's place, which the human does by hand; the agent reads what is
  there at the next unlock. A restore through the agent had been designed
  (about 2,100 lines over the vault, the agent, the CLI and the manager, and
  protocol 12) when the maintainer asked what it gave that the file itself
  does not: it would add a request that replaces the whole vault, which any
  program could ask for, and a file named by the requester for the agent to
  open, for a task that is rare. The manual procedure, for another computer
  and for the same one, is in the
  [installation guide](../installation.md#backups-and-restore), and
  end-to-end tests follow its steps.
- Amended: 2026-11-19 — Remembered approvals (section 4), the KeePassXC
  handoff (section 6) and editing notes, at the maintainer's decision: none
  of the three will be built. The maintainer's agent put to each the
  question asked of restoration, what it gives that is not there already,
  and recommended dropping them; the maintainer agreed. Remembered approvals
  are off by default; `status` and the manager's Status page count them and
  a lock forgets them all, so the requests that would list them and revoke
  one alone would serve only those who turn the setting on, and only to
  forget one instead of all. The handoff needed a mode of the agent that
  refuses to unlock and to save until released, with recovery after a crash
  of the manager, for a task that is rare: editing in KeePassXC stays the
  manual procedure of the
  [installation guide](../installation.md#editing-the-vault-in-keepassxc),
  within L15 (a lock does not reserve the vault). Notes, which M1 shows and
  does not edit, are changed with `rusthorse edit --notes` or in KeePassXC:
  the manager's forms carry metadata only, and notes are withheld like a
  value, so editing them there would take a dialog of the agent to type
  them in. No code of the agent, the vault or the CLI changes; the manager's
  page of remembered approvals and its Edit form now say this instead of
  announcing a later version.
- Amended: 2026-12-26 — Remembered approvals were removed altogether
  ([ADR 0014](0014-no-remembered-approvals.md)): the `remember` setting of
  section 3 and the page and count of section 4 are gone, and a `remember`
  key in the settings file is ignored.
- Amended: 2026-12-26 — Restoration, at the maintainer's decision: `restore`
  is built, in the agent, the CLI and the manager; see the
  [amendment](#amendment-2026-12-26-restoring-a-backup-through-the-agent) at
  the end.

## Context

The owner needs to browse, organise and edit entries before entrusting real
credentials to Rusthorse. The approved [HTML prototype](../design/manager/index.html)
defines the visual direction: a sidebar, searchable entry list, details,
ordinary libadwaita cards and explicit actions. It contains fake data and
simulated behaviour, not promises about the implementation. The Abrigo icon
is preserved under `data/icons/hicolor/scalable/apps/`.

## Decision

### 1. Trust boundary and first milestone (M1)

`rusthorse-manager` is a separate GTK 4 + libadwaita client. It never opens,
decrypts or saves a vault, and never asks for the master password. Approval,
unlock and value-entry dialogs remain agent-owned. The manager's metadata
forms are not approval dialogs. It cannot turn a click on Save into an
approval. It connects to `RUSTHORSE_SOCKET` or the usual XDG socket and checks
protocol compatibility before operations. No service is started or restarted.
(Since [ADR 0011](0011-first-start-from-the-manager.md): when no agent
answers, **Start agent** asks systemd to start the agent's service; the
manager still restarts nothing and starts no agent of its own.)

M1 implements status, explicit unlock/lock, metadata list/search/group
filter, details, create (including group), edit/rename/delete, generated
values, approved Show and Copy of password/notes, a safely
quoted UUID-based command snippet, password change and verified backup
through existing requests.
Existing groups cannot be changed by `edit`; M1 says so instead of emulating
a move with delete/add (which would lose identity/history). (Since protocol
7, `edit.group` moves an entry for real — same UUID, history kept — and the
manager's Edit form uses it.) Notes can be
shown but not edited in M1. (Since 2026-11-19 editing them in the manager
is not planned at all; see the amendment of that date above.) Protected metadata is displayed as withheld and
left untouched by forms. Only fields the user changes are sent.

The manager does not embed a command runner in M1: the snippet uses
`rusthorse run SECRET=<uuid> -- your-command` in the terminal/AI shell, keeping
secrets in the approved child and redacting its output as today. No subprocess
shell evaluates entry names. Search is local, over metadata already obtained.
(Since then: the variable is the entry's name when that is a valid variable
name, `SECRET` otherwise, and a second, labelled template goes through the
credential broker and leaves the destination and the variables to fill in —
[ADR 0013](0013-credential-broker.md#scope-amendment-2026-11-04).)

One user operation runs at a time on a worker, never on the GTK thread. A
bounded wait and connection shutdown on window close prevent indefinite
client workers. Closing a window or losing a reply does not prove a pending
change was cancelled: report unknown outcomes, never automatically retry.
Status polling is read-only and does not extend the agent's idle timeout.
Metadata and shown secrets are cleared on observed lock/disconnection; there
is no synchronous push notification of external locks in the protocol. (Since
then: status checks, the listing and revocation of the broker's grants and the
reading of the History page run beside the human's request, each one at a
time; none of them waits for a dialog the agent shows.)

### 2. Show, Copy and memory

Some uses of a secret need it outside a command: pasting an API key into a
provider's web console or a CI settings page, signing in to a web interface
(a router, an intranet), a graphical program that asks for a password, a
prompt that reads no environment variable (`ssh`, `mysql -p`). A long random
key cannot reasonably be retyped from the screen. So the manager offers two
ways to get a value out — Show and Copy — each after its own approval in the
agent's dialog. They are for the human at the desktop; an AI agent uses
`rusthorse run`, which keeps the value inside the approved command.

#### The stated purpose

`reveal` gains an optional `purpose` field: `show` or `copy`
([protocol.md](../protocol.md#requests)). The agent cannot verify it — the
requester receives the value and can do anything with it — so the dialog
labels it **"Stated purpose (unverified)"** and its explanation says so. The
purpose changes the dialog's title, question and warning, and is written in
the audit record (`value, to copy to the clipboard`), so the log tells a
copy from a display. Without the field (the CLI), nothing changes. The field
came with protocol 4: its meaning for `copy` changed before any release
(from "one paste, then cleared" to a plain copy), so the version was bumped
and a client of protocol 4 refuses an agent that could show the old wording.

#### Show

Each Show sends a fresh `reveal` with purpose `show` and waits for an
approval that is never remembered. The value appears in a window of its own:

- plain text, not selectable, so it never reaches the primary selection;
- as one piece of plain text in the monospace font, wrapped at the line's
  end with no hyphen added, and never split into groups (an earlier version grouped it by four
  characters; with a Copy button next to it, reading it in chunks no longer
  pays for the clutter); characters outside the dialogs' allow-list appear
  as `\u{…}` escapes, as in the agent's dialogs;
- hidden after 30 seconds, when the window loses focus, on close, on a lock
  the manager observes, and before any other request; its labels are emptied
  when it closes;
- with a Copy button that copies the value shown (see Copy below).

It is not cached in entry models. Rust-owned value buffers are zeroizing;
GTK, accessibility, display and allocator copies cannot be reliably wiped.
Disable core dumps and mark the manager non-dumpable before GTK starts; this
does not protect its screen from X11 or its accessibility tree. A reveal
authorizes this extra exposure, as it does with the CLI.

(Added on 2026-12-27.) A non-dumpable process cannot use the desktop portal:
the portal reads `/proc/<pid>/root` of who asks and refuses when it cannot.
The manager's file dialogs are therefore GTK's own (`gtk::FileChooserDialog`,
deprecated but in every GTK 4), in its own process, and not
`gtk::FileDialog`, which asks the portal and, refused, shows nothing and
never answers (seen with GTK 4.18.5, 4.20.1 and 4.22.4; up to 4.16 it falls
back to GTK's own dialog). Becoming dumpable while a file dialog is
open was not considered further: a revealed value's copies can remain in
memory that cannot be wiped reliably. Nor were portals turned off for the
whole process: GTK's function for it needs 4.18, and the environment variable
would have to be set before the program starts.

#### Copy

Copy sends a `reveal` with purpose `copy`; the agent's dialog asks "Copy the
value of an entry to the clipboard?" and warns that the value stays on the
clipboard until something else is copied and that a clipboard history may
keep it even after that, that
other programs of the session can read it, and that it must never be pasted
into a chat with an AI. After approval, the manager puts the value on the
clipboard **as plain text, like any copy**: it can be pasted any number of
times and stays until something else is copied. The manager says so after
each copy, and so do the Secret rows and the Help page.

The Show window has a **Copy** button that copies the value it shows,
exactly (escapes undone), without asking again: the `show` dialog says "you
can copy it from there" and warns of the clipboard history. Copying from the
Show window is therefore not a separate entry in the audit log; Copy from
the entry is (`value, to copy to the clipboard`).

**Why not more.** A first version served the value to a **single paste**: a
content provider of its own delivered the text to the first request only,
cleared it after 20 seconds, on lock and at exit, and announced
`x-kde-passwordManagerHint: secret` for clipboard histories. Two reviews
tightened it. Then the maintainer's first try on Cinnamon (Muffin 6.6)
showed what the desktop does with any copy:

- Muffin keeps its own copy of the clipboard (Mutter, which it derives from,
  is understood to do the same in GNOME; not verified): it
  fetches the text **the instant** an application copies — before any paste
  — and ignores `x-kde-passwordManagerHint` (it does not even ask for it).
  The single delivery went to the desktop, and the human's paste came back
  empty, every time.
- When the application that owns the clipboard exits, the desktop puts its
  copy back on the clipboard. Wiping the value inside the manager does not
  reach that copy; only a new owner with no text makes the desktop forget it.
- On X11, GTK 4 cannot deliver `x-kde-passwordManagerHint` at all (it serves
  only formats whose name contains a slash).

So that single-paste design cannot work on Cinnamon. Other protections may
be possible (clearing on a timer, as KeePassXC does), but the maintainer
judged that more would not be worth it: a
user who cannot copy a value will photograph or screenshot it, which is
worse. The protection that matters is that nothing gets a value without the
human's approval in the agent's dialog, and that the human is told where a
copied value goes.

Not chosen, for now: **drag and drop** of the value onto a field (only the
drop target receives it, no clipboard involved — an idea for a later
milestone); **auto-type** into the focused window (KeePassXC's approach;
X11 only, and it can type into the wrong window); the **primary selection**
(filled by any text selection, cleared by none).

### 3. Persistent agent configuration (M2)

The human administers their own agent, and must be able to set it up
without editing the systemd unit. (Amended on 2026-11-05: the first version
of this section also planned an explicit `reload_config`; it is dropped.)

**The settings.** Five, the agent's existing options, with the same
defaults:

| Setting | In the file | Flag | Default | Allowed |
|---|---|---|---|---|
| Lock after inactivity | `idle_timeout` | `--idle-timeout` | `15m` | `0` (never) or 1 s to 24 h |
| Remembered approvals | `remember` | `--remember` | `0` (off) | `0` or 1 s to 8 h |
| Dialog timeout | `dialog_timeout` | `--dialog-timeout` | `2m` | 15 s to 5 min |
| Lock on suspend | `lock_on_suspend` | `--no-lock-on-suspend` | on | on or off |
| Lock on screen lock | `lock_on_screen_lock` | `--no-lock-on-screen-lock` | on | on or off |

The bounds are operational, not security guarantees, and apply alike to the
file, the flags and the `configure` request. The dialog timeout stops at 5
minutes, so that one dialog ends well before the manager's ten-minute wait
for an answer; a request that waits behind other dialogs, or asks for the
master password first, can still outlast it, and the manager then reports
the outcome as unknown. A flag value accepted before outside these bounds
now stops the agent's start.

**The file.** `$XDG_CONFIG_HOME/rusthorse/agent.toml` (default
`~/.config/rusthorse/agent.toml`; `RUSTHORSE_AGENT_CONFIG` or `--config`
name another), TOML with those keys, each optional; durations are written
as the flags take them (`"15m"`, `"0"`). A missing file means the defaults.
The agent reads it when it starts; a file it cannot read, not a regular
file, writable by its group or by others (the agent cannot tell whether a
group is the user's alone; with a umask of `002` a file made by hand needs
`chmod 600`, which the error says), under a directory that someone else
could change (one that belongs to another user, or that its group or others
can write without the sticky bit — they could remove or replace the file)
or through another user's link (the path is followed link by link, and the
file read must be the one checked),
with an unknown key, a wrong type or a value out of bounds stops the start with an error that names the file, the key
and what is allowed — failing closed, since the defaults may protect less
than what the human set. Edits by hand take effect at the agent's next
start: there is no file watcher and no reload request.

**Precedence.** Default, then the file, then an explicit flag. `status`
reports each setting's effective value and source (`default`, `file`,
`flag`) and the file's absolute path; the manager shows them as reported and
computes no path of its own.

**Changing a setting: `configure`** (protocol 10). The request names only
the settings to change. The agent:

1. refuses, changing nothing, a request that changes nothing, a value out of
   bounds, or a setting fixed by a flag (the flag wins until the human
   removes it from the unit and restarts the agent);
2. needs the vault unlocked, and asks for the master password first when it
   is locked — settings are the administrator's, and an unlock is something
   a program cannot do for the human;
3. takes one `configure` at a time, from before its dialog to its end;
4. shows its own dialog with each setting's old and new value, a warning for
   each change that protects less (remembering turned on or longer, the idle
   lock longer or off, a lock on suspend or screen lock turned off, a longer
   dialog timeout), and no "Allow for…";
5. records the human's answer in the audit log, refusing if it cannot (fail
   closed); after Allow, acts only if the vault's generation did not change
   while the human decided; then writes the file — a private temporary
   file in the same directory, synced, renamed over the old one, the
   directory synced — with the file's values and the changes, never the
   values flags set; then applies the change and forgets remembered
   approvals, bumping the generation;
6. reports a failure before the rename as a definite error (nothing
   changed); once the file is renamed it applies the change, and a failure
   after that is `outcome_unknown`.

Applying is immediate. A dialog already open keeps the timeout it was shown
with. The idle lock counts from the last use of a secret, which `configure`
is not: lowering it below the time already idle locks the vault at once;
turning it on or off takes effect on the idle timer's next tick. A change of
a lock trigger starts or stops that trigger's watchers only; the others,
and the suspend inhibitor when suspend is unchanged, are left alone. Values
apply to the next approvals; "Allow for…" never approves anything by
itself.

A missing file means the defaults: the agent cannot tell a file never
written from one removed, so it writes the file only under directories
nobody else can change (a refused save changes nothing), and creates
missing ones private.

**What the dialog protects.** A change made through the protocol needs the
human's master password (when locked) and approval, and is recorded. Any
program of the user can still edit `agent.toml` or the systemd unit and
restart the agent (threat model L1); that is not prevented, and the docs say
so. No tamper detection or extra authentication is added: the same user
could alter it too.

### 4. Remembered approvals and history (M2)

New requests list unexpired grants and revoke a public random grant ID or all
grants. Never expose the full effective environment or a capability token:
those can themselves contain credentials. Return safe metadata (entry UUIDs,
command, directory, expiry); process names remain unverified. Revocation is
atomic with grant consumption, audited, and stops future uses, not commands
already started. Lock remains the M1 way to forget all grants.
(Superseded 2026-11-19: these requests and their page will not be built.
Remembered approvals are counted by `status` and forgotten together by a
lock; see the amendment of that date above.)

History reads the audit log at the path the agent reports in
`status.audit_log`, not a path the manager guesses, as `rusthorse audit`
reads it. (The first version of this section planned a bounded agent
request; amended on 2026-11-05: the file is readable by every program of
the user, L13, so a request would protect nothing.) The reading is bounded
and lives in the library (`audit::read_page`): pages from the end of the
file, at most 256 KiB and 200 records each, complete lines only. The next
page goes on from a cursor that holds the file's identity (device and inode),
its size, and the offset, length and hash of the oldest line read; a
different file, a shorter file (the agent only appends), another line
there, or no line ending just before it is reported as a changed file
(rotated, truncated or rewritten), and the page offers to read it again from
its end. A rewrite that keeps that line and the file's size goes unnoticed. A line longer than a page
stops the reading, and the page says so. Opening does not wait (a FIFO would
block) and only a regular file is read; the read runs on a thread of its
own, never on the GTK thread. Do not load an unbounded file, hold the audit
write lock while rendering, or claim audit timestamps cannot move backwards.
Render command lines as plain escaped text; they can contain sensitive
information the caller supplied. The page shows the history only while the
vault is unlocked and forgets it on Lock now and on an observed lock, like
the entries, dropping a page still being read: the log names entries and the
commands that used them. That protects the screen, not the file.

### 5. Import, backup and restoration (M1/M3)

M1 uses existing `backup`: absolute new destination, no overwrite, agent
verifies the encrypted copy. No backup catalogue is fabricated. A failed
verification can leave an unverified copy; say so. Keep independent copies.

M3 reuses `import`'s readers and batch planning for `.env` and Secret Service.
Preview names/duplicates first; `.env` parsing necessarily reads values even
for a preview, whereas Secret Service discovery can avoid reading values.
Require explicit attributes, begin with one item, retain originals. Values
then pass through zeroizing client buffers only for the chosen import. Each
batch needs agent approval; summarize confirmed, refused and uncertain
batches separately. Never silently retry or replace duplicates. (Superseded by
[ADR 0012](0012-import-read-by-the-agent.md) where it has the manager read the
sources and hold values: the agent reads them, and the manager sends names
only.)

Restoration needs a new agent-owned `restore` operation and CLI command:
approve source/destination and loss of newer entries, ask for the source
password only in the agent, validate a bounded source snapshot before
replacement, preserve a uniquely named verified pre-restore copy, then use
the atomic-save durability contract. Stop concurrent writes, bump generation,
clear grants and lock. A post-rename fsync failure is `outcome_unknown`.
Do not claim restore is implemented; M1 links to the existing manual procedure.
(Superseded 2026-11-10: no `restore` operation will be built. Restoring a
backup stays the manual procedure, which the manager's page and the
[installation guide](../installation.md#backups-and-restore) describe; see
the amendment of that date above.) (Superseded again 2026-12-26: `restore`
is built; see the
[amendment](#amendment-2026-12-26-restoring-a-backup-through-the-agent) at
the end.)

### 6. Screen lock, suspend and KeePassXC (M2/M3)

Implement lock-on-screen-lock/suspend **in the agent**, so closing the manager
cannot disable it. Observe the session's logind and supported screensaver
D-Bus signals; use a delay inhibitor to lock before suspend where available.
Status must report unavailable backends instead of promising protection.
Test duplicate signals, resume, bus loss and pending unlock cancellation.
(Specified and implemented by [ADR 0009](0009-lock-on-screen-lock-and-suspend.md).)

A plain `lock` does not reserve the vault: another requester can unlock it.
Therefore automatic KeePassXC handoff waits for an agent maintenance mode
that refuses unlock/writes until explicitly released, with recovery after a
manager crash. It must still document non-cooperating external writers (L15).
M1 recommends opening a **backup copy** in KeePassXC and offers no automatic
launch of the live vault. The manager never writes a KDBX itself.
(Superseded 2026-11-19: no maintenance mode and no automatic handoff will
be built. Editing in KeePassXC stays the manual procedure of the
[installation guide](../installation.md#editing-the-vault-in-keepassxc),
within L15; see the amendment of that date above.)

### 7. Protocol, packaging and tests

M1 adds one optional field, `reveal.purpose` (section 2), with protocol 4;
no other request or response changes, and the field is omitted when absent,
so the CLI's requests are unchanged. Future requests in M2/M3 need documented
capabilities or a version bump before a new client uses them. Changes to meaning, framing or error guarantees always
bump `PROTOCOL_VERSION`; new fields are optional and omitted when absent.
All clients preserve definite versus uncertain outcomes, even for unknown
error codes or unexpected response kinds.

`manager/` is a non-default workspace member, Rust 1.92, gtk4 0.11 (`v4_12`)
and libadwaita 0.9 (`v1_4`), like `dialog/`. No new GTK requirement for the
CLI/agent (MSRV 1.89). Install explicitly, with an optional desktop entry and
scalable icon; no autostart and no background service of its own. UI strings,
documentation and code stay in English; respect system styles and theme.

Test request construction, protected-field preservation, UUID targeting,
quoting, error classification and cancellation without GTK. Exercise widgets
only on an isolated Xvfb/session bus with fake paths and a scripted agent.
Mutation checks run on a copy. Policy/protocol changes in later milestones
require allowed and denied end-to-end tests in `tests/agent.rs` as well.

## Alternatives considered

- Embed KeePass decoding: would create another holder of the master password
  and bypass the agent's policy and concurrency checks.
- Launch CLI shell commands from button text: quoting and output parsing are
  unnecessary when the library's protocol types already exist.
- Implement all prototype pages immediately: would hide new policy and
  persistence mechanisms inside a GUI change. Milestones keep them reviewable.
- No Copy at all (the first version of this ADR): long random keys had to be
  retyped, or revealed in a terminal, whose scrollback keeps them, or
  photographed.
- Copy for a single paste, cleared after 20 seconds (built and reviewed,
  then dropped): the desktop's own clipboard manager takes the single paste
  and keeps a copy that it restores at exit; see section 2.
- Copy with a timer that clears the clipboard (KeePassXC's way): it would
  make the desktop forget the value after a while, but histories and other
  programs copy it in the first second, and a cleared clipboard surprises a
  user who copied something else meanwhile; the maintainer preferred a
  predictable plain copy and an honest note.
- A new approval for Copy in the Show window: the user had just approved
  seeing the value, and asking twice looked like a loop. The `show` dialog
  says instead that the value can be copied from there.

## Consequences

The first milestone is useful but does not reproduce every prototype control.
No persistent settings, grants/history viewer, import UI, restoration,
automatic screen/suspend lock or exclusive KeePassXC handoff is claimed yet.
(Since then: the lock on screen lock and suspend, ADR 0009; the import
windows, ADR 0012; the broker's Grants page, ADR 0013; the History page,
section 4; the agent's settings and the Settings page, section 3.)
Copy puts a value where other programs and clipboard histories can keep it;
the threat model (L14) records it.
Before real credentials, the maintainer must review the reveal exposure,
the Copy design, milestones and manual-lock limitations. ADR and M1 remain
**awaiting independent review**, not Accepted by their implementer. (Since
then: M1 was reviewed on 2026-11-01, in the rounds the
[review history](../threat-model.md#11-review-history) records under "ADR 0007
and manager milestone 1", and the settings and the History page on 2026-11-05;
this ADR was accepted on 2026-11-09. Listing and revoking remembered
approvals, restoration and the KeePassXC handoff are still not built.
On 2026-11-10 restoration through the agent was dropped: section 5.
On 2026-11-19 the listing and revoking of remembered approvals and the
KeePassXC handoff were dropped too: sections 4 and 6. On 2026-12-26
restoration through the agent was built after all: see the amendment below.)

## Amendment 2026-12-26: restoring a backup through the agent

The maintainer reversed the decision of 2026-11-10 and asked for a restore
through the agent (issues #1 and #4): `restore` in protocol 13,
`rusthorse restore BACKUP`, and **Restore a backup…** on the manager's Import
& backup page. The objections of that date stand as things to answer, not as
reasons against it: any program can send a request that replaces the whole
vault, and it names a file for the agent to open.

What answers them, at the maintainer's decisions of 2026-12-01:

- **The current master password is asked for, before the backup's**, whenever
  there is a vault to protect. Without that, a program could hand over a
  vault of its own, with a password it knows, and one wrong Allow would put
  it in place: the next secrets would go into a file it can read. Locked, the
  password must open the file that is there; unlocked, it is compared with
  the one in memory, whatever is at the path.
- **What cannot be read is not "no vault".** A program that can only read the
  vault's file can make opening it fail for a while (a lease), and one that
  owns it can take away its permissions. Such a failure refuses the restore
  before any dialog, instead of leaving out the current password.
- **A lock does not open a way around it.** Any client can lock without an
  approval. A restore that began with the vault unlocked stops if a lock came
  before the password was checked.
- **The backup is read only after the current password**, so a requester does
  not learn from the answer what is in a path, and the agent does not parse
  the file for one who cannot restore it.
- **Nothing is deleted.** The file replaced is kept under a name of its own.

A forgotten current password therefore stops a restore. The way around it is
by hand, on purpose: lock, move the vault's file elsewhere, restore; the
[installation guide](../installation.md#backups-and-restore) has the steps.
What remains is that a program that can write the vault's directory can take
the same steps, and then the approval, with its warning, and the backup's
password are all that a restore asks for
([threat model L9](../threat-model.md#l9--dialog-information-can-mislead)).
Such a program could replace the file without asking the agent at all.

Section 5 differs in three points: the current file kept is not verified to
open (it may be kept because it does not), a KDBX 3 file is refused, since
Rusthorse could not save it, and no catalogue of backups exists. The manager
sends the path and never opens the file.
