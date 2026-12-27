//! Restoring a backup: what is done to the files. What the human is asked,
//! and in which order, is the agent's (`Agent::restore`).
//!
//! A restore reads the backup once, checks those bytes, writes them to a new
//! file next to the vault and puts that file in the vault's place with one
//! rename, so that the path always leads to the old vault or to the new one,
//! whole. What was there is kept under another name first, one that nothing
//! had: a restore never deletes or overwrites a file. (A directory in the
//! vault's place is no vault, and is moved aside instead, over an empty one
//! made to hold the name.)

use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::util::{make_dirs, sync_directory, sync_parents};
use crate::vault::{Fingerprint, MAX_VAULT_BYTES};

/// The first bytes of every KeePass 2 (KDBX) file, of any version.
const KDBX_SIGNATURE: [u8; 8] = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];

/// The major version of the KDBX files a restore accepts.
const KDBX_MAJOR: u16 = 4;

/// Most copies of replaced vaults kept side by side, by name.
const MAX_KEPT: u32 = 1000;

/// What is at the vault's path when a restore begins.
pub(crate) enum Current {
    /// Nothing: no file, or not even its directory.
    Absent,
    /// A file that begins as a KeePass 2 (KDBX) file does: a vault, whether
    /// or not the rest of it is sound.
    Vault {
        /// Its encrypted bytes.
        bytes: Vec<u8>,
        /// Which file, and in which state, those were read from.
        file: Fingerprint,
    },
    /// Something that cannot be a vault.
    NotAVault {
        /// Why not, as the end of a sentence: "it is not a regular file".
        reason: String,
        /// Which file, and in which state.
        file: Fingerprint,
        /// Whether it is a directory, which can only be moved aside.
        directory: bool,
    },
}

impl Current {
    /// Examine what is at `path`, the vault's. An error means that this
    /// cannot be told: something is there, or may be, that cannot be
    /// examined, opened or read (permissions, a lease, a link that leads
    /// nowhere, an I/O error). It is never taken for "not a vault": a
    /// program that can only get in the way of reading the vault must not
    /// make a restore skip its password.
    pub(crate) fn examine(path: &Path) -> io::Result<Current> {
        // "vault/" and "vault/." name what is in a directory, not a file.
        let whole = path.as_os_str().as_bytes();
        let named = |name: &std::ffi::OsStr| whole.ends_with(name.as_bytes());
        if !path.file_name().is_some_and(named) {
            return Err(io::Error::other("the path does not end with a file name"));
        }
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                check_missing_parents(path)?;
                return Ok(Current::Absent);
            }
            Err(e) => return Err(e),
        }
        // Something is there: "not found" from here on is a link that leads
        // nowhere (or a file removed this instant), an error like the others.
        let (file, meta) = open_if_regular(path)?;
        let not_a_vault = |reason: String| Current::NotAVault {
            reason,
            file: Fingerprint::of(&meta),
            directory: fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()),
        };
        let Some(file) = file else {
            return Ok(not_a_vault("it is not a regular file".into()));
        };
        // Its size first: nothing that large is read to find it out.
        let bytes = if meta.len() > MAX_VAULT_BYTES {
            None
        } else {
            read_at_most(file)?
        };
        let Some(bytes) = bytes else {
            return Ok(not_a_vault(too_large("it")));
        };
        if !bytes.starts_with(&KDBX_SIGNATURE) {
            return Ok(not_a_vault("it is not a KeePass (KDBX) file".into()));
        }
        Ok(Current::Vault {
            bytes,
            file: Fingerprint::of(&meta),
        })
    }

    /// Drop the encrypted bytes, once no password is to be checked against
    /// them any more.
    pub(crate) fn forget_bytes(&mut self) {
        if let Current::Vault { bytes, .. } = self {
            *bytes = Vec::new();
        }
    }

    /// The file that was found there, if any.
    fn file(&self) -> Option<Fingerprint> {
        match self {
            Current::Absent => None,
            Current::Vault { file, .. } | Current::NotAVault { file, .. } => Some(*file),
        }
    }
}

/// Nothing is at `path`: check that its directory is one, or that it and
/// the missing ones above it could be made. A link that leads nowhere among
/// them is an error, as it is in the vault's own place.
fn check_missing_parents(path: &Path) -> io::Result<()> {
    for dir in path.ancestors().skip(1) {
        if dir.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(dir) {
            Ok(_) if fs::metadata(dir)?.is_dir() => break,
            Ok(_) => {
                return Err(io::Error::other(format!(
                    "{} is not a directory",
                    dir.display()
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Open `path` for reading if it is a regular file, links followed; `None`
/// with its metadata if it is something else, which is not opened. Never
/// waits (for the writer of a FIFO, or for a lease to be given up).
fn open_if_regular(path: &Path) -> io::Result<(Option<File>, Metadata)> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Ok((None, meta));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY)
        .open(path)?;
    // It may be another file by now: what was opened is what counts.
    let meta = file.metadata()?;
    Ok((meta.is_file().then_some(file), meta))
}

/// Everything in `file`, or `None` if that is more than a vault may hold.
fn read_at_most(file: File) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    file.take(MAX_VAULT_BYTES + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= MAX_VAULT_BYTES).then_some(bytes))
}

fn too_large(what: &str) -> String {
    format!(
        "{what} is larger than {} MiB",
        MAX_VAULT_BYTES / (1024 * 1024)
    )
}

/// Read the backup at `path`, which must be a regular file that begins as a
/// KDBX 4 file does. The error is a sentence for the requester.
pub(crate) fn read_backup(path: &Path) -> Result<Vec<u8>, String> {
    let shown = path.display();
    let unreadable = |e: io::Error| match e.kind() {
        io::ErrorKind::NotFound => format!("there is no file at {shown}"),
        _ => format!("cannot read {shown}: {e}"),
    };
    let (file, meta) = open_if_regular(path).map_err(unreadable)?;
    let file = file.ok_or_else(|| format!("{shown} is not a regular file"))?;
    if meta.len() > MAX_VAULT_BYTES {
        return Err(too_large(&shown.to_string()));
    }
    let bytes = read_at_most(file)
        .map_err(unreadable)?
        .ok_or_else(|| too_large(&shown.to_string()))?;
    if !bytes.starts_with(&KDBX_SIGNATURE) {
        return Err(format!("{shown} is not a KeePass (KDBX) file"));
    }
    // After the signature: the minor version, then the major one.
    let major = match bytes.get(10..12) {
        Some(&[low, high]) => u16::from_le_bytes([low, high]),
        _ => return Err(format!("{shown} is damaged: it ends within its header")),
    };
    if major != KDBX_MAJOR {
        return Err(format!(
            "{shown} is a KDBX {major} file; only a KDBX 4 file can be restored (KeePassXC \
             converts one: Database → Database Settings → Encryption)"
        ));
    }
    Ok(bytes)
}

/// The name under which the file at `vault` can be kept: the first of
/// `<name>.before-restore`, `<name>.before-restore-2`, … that nothing has.
pub(crate) fn kept_name(vault: &Path) -> io::Result<PathBuf> {
    for n in 1..=MAX_KEPT {
        let mut name = OsString::from(vault.as_os_str());
        name.push(".before-restore");
        if n > 1 {
            name.push(format!("-{n}"));
        }
        let path = PathBuf::from(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(path),
            Err(e) => return Err(e),
            Ok(_) => {}
        }
    }
    Err(io::Error::other(format!(
        "there are already {MAX_KEPT} files named {}.before-restore…; delete some",
        vault.display()
    )))
}

/// Why the backup did not take the vault's place.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReplaceError {
    /// What is at the vault's path is not what was examined. Nothing changed.
    #[error("another program changed what is at the vault's path during the restore")]
    Changed,
    /// Something took the name to keep the current file under. Nothing
    /// changed.
    #[error("{0} exists now, and a restore never replaces it")]
    KeptNameTaken(PathBuf),
    /// Nothing changed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A directory was in the vault's place, and was moved to this name; the
    /// backup could not take its place, nor the directory go back.
    #[error(
        "the directory that was at the vault's path was moved to {}, and then the backup could \
         not be put in its place ({cause})",
        kept.display()
    )]
    MovedAside {
        /// Where the directory is.
        kept: PathBuf,
        /// Why the backup is not in its place.
        #[source]
        cause: io::Error,
    },
    /// The backup is in the vault's place, but its directory could not be
    /// synced: that may not survive a crash or a power loss.
    #[error("syncing the vault's directory failed ({0})")]
    NotDurable(#[source] io::Error),
}

/// A backup's bytes in a new file next to the vault, on disk, ready to take
/// its place. Dropped before it does, that file is deleted.
pub(crate) struct Staged {
    tmp: PathBuf,
    vault: PathBuf,
    dir: PathBuf,
}

impl Staged {
    /// Write `bytes` to a new file, with mode `0600`, in the directory of
    /// `vault`, and sync it. Directories that are missing are made, with
    /// mode `0700`; those that exist are left as they are, their mode too:
    /// the vault may be in a directory shared with other files.
    pub(crate) fn write(vault: &Path, bytes: &[u8]) -> io::Result<Staged> {
        let dir = match vault.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let mut made = Vec::new();
        let result = make_dirs(&dir, &mut made);
        sync_parents(&made)?;
        result?;
        let mut name = OsString::from(".");
        name.push(
            vault
                .file_name()
                .ok_or_else(|| io::Error::other("the vault path has no file name"))?,
        );
        name.push(format!(".restore-{}", std::process::id()));
        // An agent killed at the wrong moment leaves such a file, and
        // another may have its process ID later: take the next name.
        let mut attempt = 1;
        let (tmp, mut file) = loop {
            let mut name = name.clone();
            if attempt > 1 {
                name.push(format!("-{attempt}"));
            }
            let tmp = dir.join(name);
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp);
            match opened {
                Ok(file) => break (tmp, file),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        };
        let staged = Staged {
            tmp,
            vault: vault.to_path_buf(),
            dir,
        };
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(staged)
    }

    /// Put the file in the vault's place, atomically, keeping what
    /// [`Current::examine`] found there (`current`) as `kept` — only if it
    /// is still that, and nothing is named `kept`. As for a save, another
    /// program that replaces the vault file between the last check and the
    /// rename is not noticed (`docs/threat-model.md`, L15).
    pub(crate) fn put_in_place(self, current: &Current, kept: &Path) -> Result<(), ReplaceError> {
        match current {
            // A link, unlike a rename, fails if the name exists: a vault
            // that appeared meanwhile is not replaced.
            Current::Absent => match fs::hard_link(&self.tmp, &self.vault) {
                // Its first name goes before the sync, not after it.
                Ok(()) => drop(fs::remove_file(&self.tmp)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(ReplaceError::Changed);
                }
                Err(e) => return Err(e.into()),
            },
            Current::NotAVault {
                directory: true, ..
            } => self.replace_directory(current, kept)?,
            Current::Vault { .. } | Current::NotAVault { .. } => {
                // A second name for the same file (a link in the vault's
                // place is itself kept, still leading where it did). It
                // fails if the name exists, so no copy is ever overwritten.
                if found_at(&self.vault) != current.file() {
                    return Err(ReplaceError::Changed);
                }
                fs::hard_link(&self.vault, kept).map_err(|e| self.stopped(e, current, kept))?;
                let replaced = if found_at(&self.vault) == current.file()
                    && found_at(kept) == current.file()
                {
                    fs::rename(&self.tmp, &self.vault).map_err(ReplaceError::from)
                } else {
                    Err(ReplaceError::Changed)
                };
                if let Err(e) = replaced {
                    let _ = fs::remove_file(kept);
                    return Err(e);
                }
            }
        }
        // From here on the backup is in the vault's place.
        #[cfg(test)]
        if tests::FAIL_SYNC.get() {
            return Err(ReplaceError::NotDurable(io::Error::other("a test's")));
        }
        sync_directory(&self.dir).map_err(ReplaceError::NotDurable)
    }

    /// A directory in the vault's place cannot have a second name, nor be
    /// replaced by a rename: it is moved aside first. There is no vault to
    /// lose in between.
    ///
    /// A rename replaces an empty directory without a word, so that each
    /// name is taken first by making one there, which fails if the name
    /// exists: what a rename replaces is that one. (`renameat2` would do it
    /// in one step, but `nix` has it only for glibc.)
    fn replace_directory(&self, current: &Current, kept: &Path) -> Result<(), ReplaceError> {
        if found_at(&self.vault) != current.file() {
            return Err(ReplaceError::Changed);
        }
        fs::create_dir(kept).map_err(|e| self.stopped(e, current, kept))?;
        if let Err(e) = fs::rename(&self.vault, kept) {
            // Only an empty directory can be deleted so.
            let _ = fs::remove_dir(kept);
            return Err(self.stopped(e, current, kept));
        }
        #[cfg(test)]
        if let Some(meanwhile) = tests::MEANWHILE.take() {
            meanwhile();
        }
        if let Err(cause) = fs::hard_link(&self.tmp, &self.vault) {
            if self.move_back(kept).is_err() {
                return Err(ReplaceError::MovedAside {
                    kept: kept.to_path_buf(),
                    cause,
                });
            }
            let _ = sync_directory(&self.dir);
            return Err(ReplaceError::Io(cause));
        }
        let _ = fs::remove_file(&self.tmp);
        Ok(())
    }

    /// Put the directory moved to `kept` back, replacing nothing.
    fn move_back(&self, kept: &Path) -> io::Result<()> {
        fs::create_dir(&self.vault)?;
        fs::rename(kept, &self.vault).inspect_err(|_| {
            let _ = fs::remove_dir(&self.vault);
        })
    }

    /// Why what is at the vault's path could not be given the name `kept`:
    /// that name exists, the vault's path has something else by now, or `e`.
    fn stopped(&self, e: io::Error, current: &Current, kept: &Path) -> ReplaceError {
        if e.kind() == io::ErrorKind::AlreadyExists {
            ReplaceError::KeptNameTaken(kept.to_path_buf())
        } else if found_at(&self.vault) != current.file() {
            ReplaceError::Changed
        } else {
            ReplaceError::Io(e)
        }
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Renamed, the name is gone already; linked, the vault stays.
        let _ = fs::remove_file(&self.tmp);
    }
}

/// The file at `path`, links followed, and its state.
fn found_at(path: &Path) -> Option<Fingerprint> {
    fs::metadata(path).ok().map(|m| Fingerprint::of(&m))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::PermissionsExt;

    thread_local! {
        /// Make the sync after a replacement on this thread fail.
        pub(crate) static FAIL_SYNC: Cell<bool> = const { Cell::new(false) };
        /// Run once a directory has been moved aside on this thread.
        pub(crate) static MEANWHILE: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    /// The start of a KDBX 4.1 file, and nothing more of one.
    fn kdbx() -> Vec<u8> {
        let mut bytes = KDBX_SIGNATURE.to_vec();
        bytes.extend([1, 0, 4, 0]);
        bytes
    }

    fn reason(path: &Path) -> String {
        match Current::examine(path).expect("examined") {
            Current::NotAVault { reason, .. } => reason,
            Current::Absent => panic!("absent"),
            Current::Vault { .. } => panic!("a vault"),
        }
    }

    #[test]
    fn what_is_at_the_vaults_path_is_told_apart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.kdbx");
        let examine = || Current::examine(&path);
        assert!(matches!(examine(), Ok(Current::Absent)));
        let deeper = dir.path().join("a/b/vault.kdbx");
        assert!(matches!(Current::examine(&deeper), Ok(Current::Absent)));
        // The signature alone makes it a vault: damage further in is for
        // its password's check to find.
        for bytes in [kdbx(), KDBX_SIGNATURE.to_vec()] {
            fs::write(&path, &bytes).expect("write");
            assert!(matches!(examine(), Ok(Current::Vault { bytes: b, .. }) if b == bytes));
        }
        // Through a link too.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("link");
        assert!(matches!(Current::examine(&link), Ok(Current::Vault { .. })));
        for bytes in [&b""[..], &KDBX_SIGNATURE[..7], b"text, not a vault"] {
            fs::write(&path, bytes).expect("write");
            assert_eq!(reason(&path), "it is not a KeePass (KDBX) file");
        }
        // Larger than a vault may be, whatever it begins with.
        let file = File::create(&path).expect("create");
        fs::write(&path, kdbx()).expect("write");
        file.set_len(MAX_VAULT_BYTES).expect("grow");
        assert!(matches!(examine(), Ok(Current::Vault { .. })));
        file.set_len(MAX_VAULT_BYTES + 1).expect("grow");
        assert_eq!(reason(&path), "it is larger than 128 MiB");
        fs::remove_file(&path).expect("remove");
        fs::create_dir(&path).expect("mkdir");
        assert_eq!(reason(&path), "it is not a regular file");
        let socket = dir.path().join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        assert_eq!(reason(&socket), "it is not a regular file");
    }

    /// What cannot be examined, opened or read is an error, never "nothing"
    /// or "not a vault".
    #[test]
    fn what_cannot_be_examined_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nowhere = dir.path().join("nowhere");
        std::os::unix::fs::symlink("/nonexistent/vault", &nowhere).expect("link");
        let round = dir.path().join("round");
        std::os::unix::fs::symlink(&round, &round).expect("link");
        let file = dir.path().join("file");
        fs::write(&file, kdbx()).expect("write");
        for path in [
            nowhere.clone(),
            round,
            nowhere.join("vault.kdbx"),
            nowhere.join("deeper/vault.kdbx"),
            file.join("vault.kdbx"),
            // No file name at the end.
            PathBuf::from("/"),
            dir.path().join("x/"),
            dir.path().join("."),
        ] {
            assert!(Current::examine(&path).is_err(), "{}", path.display());
        }
        if nix::unistd::geteuid().is_root() {
            return; // root opens any file
        }
        let closed = dir.path().join("closed");
        fs::create_dir(&closed).expect("mkdir");
        let chmod = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
        };
        chmod(&closed, 0o000);
        chmod(&file, 0o000);
        let results = [
            Current::examine(&closed.join("vault.kdbx")).is_err(),
            Current::examine(&closed.join("a/vault.kdbx")).is_err(),
            Current::examine(&file).is_err(),
        ];
        chmod(&closed, 0o700);
        assert_eq!(results, [true; 3]);
    }

    /// Whatever stops the replacement leaves the files as they were, and
    /// deletes the new one.
    #[test]
    fn a_replacement_that_stops_leaves_everything_as_it_was() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        let kept = kept_name(&vault).expect("a name");
        let names = || {
            let mut names: Vec<_> = fs::read_dir(dir.path())
                .expect("list")
                .map(|e| e.expect("entry").file_name())
                .collect();
            names.sort();
            names
        };
        // Changed in place, and replaced by another of the same bytes.
        type Change = fn(&Path);
        let changes: [Change; 4] = [
            |p| fs::write(p, "changed, and longer").expect("write"),
            |p| {
                let other = p.with_extension("other");
                fs::write(&other, kdbx()).expect("write");
                fs::rename(&other, p).expect("rename");
            },
            |p| fs::remove_file(p).expect("remove"),
            |p| {
                fs::remove_file(p).expect("remove");
                fs::create_dir(p).expect("mkdir");
            },
        ];
        for change in changes {
            fs::write(&vault, kdbx()).expect("write");
            let current = Current::examine(&vault).expect("examined");
            let staged = Staged::write(&vault, b"the backup").expect("staged");
            change(&vault);
            let left = fs::read(&vault).ok();
            let there = usize::from(vault.exists());
            assert!(matches!(
                staged.put_in_place(&current, &kept),
                Err(ReplaceError::Changed)
            ));
            assert_eq!(fs::read(&vault).ok(), left);
            assert_eq!(names().len(), there);
            if vault.is_dir() {
                fs::remove_dir(&vault).expect("rmdir");
            }
        }
        // Gone or changed between that check and the second name.
        fs::write(&vault, kdbx()).expect("write");
        let current = Current::examine(&vault).expect("examined");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        fs::remove_file(&vault).expect("remove");
        let gone = io::Error::from(io::ErrorKind::NotFound);
        assert!(matches!(
            staged.stopped(gone, &current, &kept),
            ReplaceError::Changed
        ));
        drop(staged);
        // The name to keep it under is taken: a file's, a directory's.
        fs::write(&vault, kdbx()).expect("write");
        fs::write(&kept, "another").expect("write");
        let current = Current::examine(&vault).expect("examined");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        assert!(matches!(
            staged.put_in_place(&current, &kept),
            Err(ReplaceError::KeptNameTaken(_))
        ));
        fs::remove_file(&vault).expect("remove");
        fs::create_dir(&vault).expect("mkdir");
        let current = Current::examine(&vault).expect("examined");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        assert!(matches!(
            staged.put_in_place(&current, &kept),
            Err(ReplaceError::KeptNameTaken(_))
        ));
        assert!(vault.is_dir());
        assert_eq!(fs::read(&kept).expect("read"), b"another");
        assert_eq!(names().len(), 2);
        // An empty directory too, which a rename alone would replace.
        fs::remove_file(&kept).expect("remove");
        fs::create_dir(&kept).expect("mkdir");
        let inode = |p: &Path| std::os::unix::fs::MetadataExt::ino(&fs::metadata(p).expect("stat"));
        let was = inode(&kept);
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        assert!(matches!(
            staged.put_in_place(&current, &kept),
            Err(ReplaceError::KeptNameTaken(_))
        ));
        assert_eq!(inode(&kept), was);
        assert!(vault.is_dir());
    }

    /// A directory moved aside that cannot go back is not said to be where
    /// it was, and what took its place stays.
    #[test]
    fn a_directory_that_cannot_go_back_is_reported_where_it_is() {
        // An empty directory in its place, which a rename would replace.
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        fs::create_dir(&vault).expect("mkdir");
        fs::write(vault.join("inside"), "kept").expect("write");
        let kept = kept_name(&vault).expect("a name");
        let current = Current::examine(&vault).expect("examined");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        let other = vault.clone();
        MEANWHILE.set(Some(Box::new(move || {
            fs::create_dir(&other).expect("mkdir");
        })));
        let failure = staged.put_in_place(&current, &kept).expect_err("replaced");
        assert!(matches!(failure, ReplaceError::MovedAside { .. }));
        assert_eq!(fs::read_dir(&vault).expect("list").count(), 0);
        assert!(kept.join("inside").exists());

        // Nothing in its place, but the backup cannot go there: it returns.
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        fs::create_dir(&vault).expect("mkdir");
        fs::write(vault.join("inside"), "kept").expect("write");
        let kept = kept_name(&vault).expect("a name");
        let current = Current::examine(&vault).expect("examined");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        let tmp = staged.tmp.clone();
        MEANWHILE.set(Some(Box::new(move || {
            fs::remove_file(&tmp).expect("remove");
        })));
        let failure = staged.put_in_place(&current, &kept).expect_err("replaced");
        assert!(matches!(failure, ReplaceError::Io(_)));
        assert_eq!(fs::read(vault.join("inside")).expect("read"), b"kept");
        assert_eq!(fs::read_dir(dir.path()).expect("list").count(), 1);

        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        fs::create_dir(&vault).expect("mkdir");
        fs::write(vault.join("inside"), "kept").expect("write");
        let kept = kept_name(&vault).expect("a name");
        let current = Current::examine(&vault).expect("examined");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        let other = vault.clone();
        MEANWHILE.set(Some(Box::new(move || {
            fs::write(&other, "another program's").expect("write");
        })));
        let failure = staged.put_in_place(&current, &kept).expect_err("replaced");
        assert!(matches!(&failure, ReplaceError::MovedAside { kept: k, .. } if *k == kept));
        assert!(failure.to_string().contains(kept.to_str().expect("utf8")));
        assert_eq!(fs::read(&vault).expect("read"), b"another program's");
        assert_eq!(fs::read(kept.join("inside")).expect("read"), b"kept");
        assert_eq!(fs::read_dir(dir.path()).expect("list").count(), 2);
    }

    /// What an agent that was killed left behind does not stop the next
    /// restore, nor is it touched.
    #[test]
    fn a_new_file_left_behind_does_not_stop_a_restore() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        let left = Staged::write(&vault, b"left behind").expect("staged");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        staged
            .put_in_place(&Current::Absent, Path::new("unused"))
            .expect("in place");
        assert_eq!(fs::read(&vault).expect("read"), b"the backup");
        assert_eq!(fs::read(&left.tmp).expect("read"), b"left behind");
        assert_eq!(fs::read_dir(dir.path()).expect("list").count(), 2);
    }

    /// A vault that is a link: the link is kept, what it leads to is not
    /// touched, and the new vault is a file of its own.
    #[test]
    fn a_link_in_the_vaults_place_is_what_is_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        let target = dir.path().join("target.kdbx");
        fs::write(&target, kdbx()).expect("write");
        std::os::unix::fs::symlink(&target, &vault).expect("link");
        let kept = kept_name(&vault).expect("a name");
        let current = Current::examine(&vault).expect("examined");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        staged.put_in_place(&current, &kept).expect("in place");
        assert!(!vault.is_symlink());
        assert_eq!(fs::read(&vault).expect("read"), b"the backup");
        assert_eq!(fs::read_link(&kept).expect("a link"), target);
        assert_eq!(fs::read(&target).expect("read"), kdbx());

        // A link to a directory is a link as well: the directory stays.
        let vault = dir.path().join("other.kdbx");
        let target = dir.path().join("directory");
        fs::create_dir(&target).expect("mkdir");
        std::os::unix::fs::symlink(&target, &vault).expect("link");
        let kept = kept_name(&vault).expect("a name");
        let current = Current::examine(&vault).expect("examined");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        staged.put_in_place(&current, &kept).expect("in place");
        assert_eq!(fs::read(&vault).expect("read"), b"the backup");
        assert_eq!(fs::read_link(&kept).expect("a link"), target);
        assert!(target.is_dir());
    }

    /// A backup that is no KDBX 4 file of a size a vault may have is refused
    /// for what it is.
    #[test]
    fn a_backup_that_cannot_be_a_vault_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("backup.kdbx");
        let refused = |why: &str| {
            let said = read_backup(&path).expect_err(why);
            assert!(said.contains(why), "{said}");
        };
        refused("there is no file at");
        std::os::unix::fs::symlink("/nonexistent/backup", &path).expect("link");
        refused("there is no file at");
        fs::remove_file(&path).expect("remove");
        let mut newer = kdbx();
        newer[10] = 5;
        fs::write(&path, newer).expect("write");
        refused("is a KDBX 5 file");
        fs::write(&path, kdbx()).expect("write");
        assert_eq!(read_backup(&path).expect("read"), kdbx());
        let file = OpenOptions::new().write(true).open(&path).expect("open");
        file.set_len(MAX_VAULT_BYTES + 1).expect("grow");
        refused("is larger than 128 MiB");
        if !nix::unistd::geteuid().is_root() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).expect("chmod");
            refused("cannot read");
        }
    }

    /// Every name in use, a broken link's too: none is reused.
    #[test]
    fn a_name_in_use_is_never_the_one_to_keep_a_file_under() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        let first = kept_name(&vault).expect("a name");
        std::os::unix::fs::symlink("/nonexistent/file", &first).expect("link");
        assert!(
            kept_name(&vault)
                .expect("a name")
                .ends_with("vault.kdbx.before-restore-2")
        );
        for n in 2..=MAX_KEPT {
            fs::write(
                dir.path().join(format!("vault.kdbx.before-restore-{n}")),
                "",
            )
            .expect("write");
        }
        let said = kept_name(&vault).expect_err("none is free").to_string();
        assert!(said.contains("delete some"), "{said}");
    }

    /// Directories that are missing are made private; one that was there
    /// keeps its mode.
    #[test]
    fn only_the_directories_a_restore_makes_are_made_private() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mode = |p: &Path| fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        let open = dir.path().join("open");
        fs::create_dir(&open).expect("mkdir");
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).expect("chmod");
        let vault = open.join("made/too/vault.kdbx");
        let staged = Staged::write(&vault, b"the backup").expect("staged");
        let kept = kept_name(&vault).expect("a name");
        staged
            .put_in_place(&Current::Absent, &kept)
            .expect("in place");
        assert_eq!(mode(&open), 0o755);
        assert_eq!(mode(&open.join("made")), 0o700);
        assert_eq!(mode(&open.join("made/too")), 0o700);
        assert_eq!(mode(&vault), 0o600);
        assert_eq!(
            fs::read_dir(open.join("made/too")).expect("list").count(),
            1
        );
    }
}
