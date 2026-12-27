//! The manager's file dialogs: GTK's own, never the desktop portal's.
//!
//! `gtk::FileDialog` asks the desktop portal to show the dialog when there
//! is one. The portal looks at `/proc/<pid>/root` of who asks, and refuses
//! when it cannot: that is so for the manager, which is non-dumpable to keep
//! the values it shows out of the reach of the user's other programs
//! (`main`, ADR 0007 §2). GTK up to 4.16 then shows its own dialog; later
//! versions (seen with 4.18.5, 4.20.1 and 4.22.4) show nothing and never
//! call back, so there is no error to show either. GTK's own dialog lives in
//! this process and does not ask the portal. It is deprecated for
//! applications in favour of `gtk::FileDialog`, but every GTK 4 has it.
//!
//! It lists folders in this process: to choose a file's icon, GTK reads the
//! first bytes of the files whose names do not say their type, such as
//! `.env` (ADR 0012, note of 2026-12-27).
#![allow(deprecated)]

use std::cell::Cell;
use std::path::Path;

use adw::prelude::*;
use gtk::{gio, glib};

/// Where a file dialog starts.
pub(crate) enum Start<'a> {
    /// Open a file. It starts at this path when it is absolute, or else
    /// where GTK does.
    Open(&'a str),
    /// Name a file to write. It starts at `path` when that is absolute, or
    /// offers `name`.
    Save { path: &'a str, name: String },
}

/// What a file dialog gave, unless it was cancelled.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Picked {
    /// A local file, with a UTF-8 path.
    Path(String),
    /// A file without a local path, or whose path is not UTF-8.
    NotLocal,
    /// No file, although one was accepted: something is wrong.
    Nothing,
}

impl Picked {
    fn from(file: Option<gio::File>) -> Self {
        let Some(file) = file else {
            return Self::Nothing;
        };
        match file.path().as_deref().and_then(Path::to_str) {
            Some(path) => Self::Path(path.into()),
            None => Self::NotLocal,
        }
    }
}

/// Show a file dialog over `parent`, and call `picked` once with its answer.
/// Cancelled or closed, it calls nothing.
pub(crate) fn choose_file(
    parent: &impl IsA<gtk::Window>,
    title: &str,
    start: Start<'_>,
    picked: impl FnOnce(Picked) + 'static,
) {
    let (action, accept) = match start {
        Start::Open(_) => (gtk::FileChooserAction::Open, "_Open"),
        Start::Save { .. } => (gtk::FileChooserAction::Save, "_Save"),
    };
    // In the user's language, as the rest of the dialog: GTK's catalogue.
    let label = |text| glib::dgettext(Some("gtk40"), text);
    let dialog = gtk::FileChooserDialog::new(
        Some(title),
        Some(parent),
        action,
        &[
            (&label("_Cancel"), gtk::ResponseType::Cancel),
            (&label(accept), gtk::ResponseType::Accept),
        ],
    );
    dialog.set_modal(true);
    // `destroy-with-parent` waits for the parent's last reference, which the
    // manager may hold: closed is enough.
    let shown = dialog.downgrade();
    let closes = parent.as_ref().connect_unmap(move |_| {
        if let Some(dialog) = shown.upgrade() {
            dialog.destroy();
        }
    });
    let over = parent.as_ref().downgrade();
    let closes = Cell::new(Some(closes));
    dialog.connect_unmap(move |_| {
        if let (Some(parent), Some(closes)) = (over.upgrade(), closes.take()) {
            parent.disconnect(closes);
        }
    });
    dialog.set_default_response(gtk::ResponseType::Accept);
    // A place to start that GTK does not take is no reason not to open.
    match start {
        Start::Open(path) => {
            if let Some((path, ..)) = place(path) {
                let _ = dialog.set_file(&gio::File::for_path(path));
            }
        }
        Start::Save { path, name } => match place(path) {
            Some((_, folder, name)) => {
                let _ = dialog.set_current_folder(Some(&gio::File::for_path(folder)));
                // GTK takes a name to show, and makes a file name of it.
                dialog.set_current_name(&glib::filename_display_name(name));
            }
            None => dialog.set_current_name(&name),
        },
    }
    let picked = Cell::new(Some(picked));
    dialog.connect_response(move |dialog, response| {
        let Some(picked) = picked.take() else { return };
        // Asked only for an accepted one: GTK shows an error when it cannot
        // make a file of the name.
        let answer = (response == gtk::ResponseType::Accept).then(|| Picked::from(dialog.file()));
        dialog.destroy();
        if let Some(answer) = answer {
            picked(answer);
        }
    });
    dialog.present();
}

/// An absolute path that names a file, with its folder and its name.
fn place(typed: &str) -> Option<(&Path, &Path, &str)> {
    let path = Path::new(typed);
    if !path.is_absolute() {
        return None;
    }
    Some((path, path.parent()?, path.file_name()?.to_str()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dialog_starts_only_at_an_absolute_path_of_a_file() {
        let (path, folder, name) = place("/a/b.kdbx").expect("absolute");
        assert_eq!(
            (path, folder, name),
            (Path::new("/a/b.kdbx"), Path::new("/a"), "b.kdbx")
        );
        for typed in ["", "b.kdbx", "~/b.kdbx", "/", "/a/.."] {
            assert!(place(typed).is_none(), "{typed}");
        }
    }

    #[test]
    fn what_was_chosen_is_a_path_or_says_why_not() {
        use std::os::unix::ffi::OsStrExt;
        // The local files' own VFS: the default one may start a service.
        let vfs = gio::Vfs::local();
        let not_utf8 = std::ffi::OsStr::from_bytes(b"/a/\xff.kdbx");
        assert_eq!(
            Picked::from(Some(vfs.file_for_path("/a/b.kdbx"))),
            Picked::Path("/a/b.kdbx".into())
        );
        assert_eq!(
            Picked::from(Some(vfs.file_for_path(not_utf8))),
            Picked::NotLocal
        );
        assert_eq!(
            Picked::from(Some(vfs.file_for_uri("sftp://example.invalid/b.kdbx"))),
            Picked::NotLocal
        );
        assert_eq!(Picked::from(None), Picked::Nothing);
    }
}
