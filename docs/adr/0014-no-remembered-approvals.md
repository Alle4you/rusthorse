# 0014. Approvals are never remembered

- Status: Accepted
- Date: 2026-12-26
- Supersedes: [0005](0005-remembered-approvals-opt-in.md)

## Context

[ADR 0005](0005-remembered-approvals-opt-in.md) kept "Allow for N" in the
`run` dialog as an opt-in: for up to 8 hours, an *identical* request — same
command line, program, directory, entries, complete environment and vault
generation — ran without asking.

The maintainer turned it on for an hour on 2026-11-05 and found that it did
not do what its label suggests: whenever the command changed, the dialog came
back. The maintainer's audit log from 2026-11-02 to 2026-12-26, counted
without the runs with `--broker` (which never offered the button), agrees:

- of 203 approved runs, 76 were answered with "Allow for 1h", and 19 ran on
  a remembered approval: about one dialog in eleven was spared;
- after 55 of the 76, the idle lock, which forgets remembered approvals,
  came before the hour was over;
- about 60 per cent of the runs used SSH, where the remote command is part of
  the command line, so each new task is a new request.

This is one person's use, not a measure of everyone's.

The key could not be loosened without giving up what it protects. ADR 0005
already called a remembered approval a capability rather than a decision,
because an identical command can read other input.

## Decision

Remove it. Every `run` that starts a command needs an approval of its own,
also one identical to the last.

- The dialog has two answers, **Deny** and **Allow once**, with
  `rusthorse-dialog` (whose protocol goes to version 2) and with zenity.
- The `--remember` flag, the `remember` setting, `remember_secs` and
  `status.remembered_approvals` are gone, and so are the manager's page,
  its row in Settings and its count in Status: protocol 12.
- A `remember` key in `agent.toml` is ignored, whatever it holds: the agent
  itself wrote it there, and refuses unknown keys, so without this an upgrade
  would stop the agent. The next change of the settings leaves it out. The
  flag is not kept: an agent started with it does not start.
- Records of remembered approvals already in the audit log stay as they are.

## Alternatives considered

- **Keep it.** It spares few dialogs, and its label suggests more than it
  does.
- **Remember the entry, for any command, for N minutes.** Replayed on the
  same log with one hour, counted from the approval and ended by a lock, the
  184 dialogs would have been about 98. But for that time any
  program of the user could take the value without the human seeing the
  command: what the dialog says of the requester is informative only (L9), so
  the approval could not be tied to one agent. Seeing the command and
  approving it is the control Rusthorse offers.
- **Remember the entry and the program.** The programs are mostly
  `ssh-agent`, `sh` and `python3`, which run anything: in practice the same
  as the previous one.

## Consequences

- One approval per `run`, always. (A locked vault asks for the master password
  first; a request that is not valid is refused without an approval, in some
  cases only after that unlock.) A capability that could be used unseen
  (formerly L8 of the threat model) is gone, with its key and the room its
  note took from the dialog's limits.
- Whoever used it answers somewhat more dialogs. ADR 0005 feared that this
  would push users to work around Rusthorse; what remains against that is to
  put the work in one command or script, approved once, and, for HTTPS APIs,
  a broker grant ([ADR 0013](0013-credential-broker.md)).
