//! File writes that never lose data: backups that never overwrite each other,
//! and atomic replacement that refuses to discard lines Codex wrote meanwhile.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_NAME_ATTEMPTS: u32 = 1000;

pub fn is_compressed(name: &str) -> bool {
    name.ends_with(".jsonl.zst")
}

/// Run `create` on `<base>.<unix-seconds>[-n].<ext>` until it claims an unused
/// name. `create` must fail with `AlreadyExists` rather than overwrite.
fn create_unique(
    base: &Path,
    ext: &str,
    mut create: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<PathBuf> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for n in 0..MAX_NAME_ATTEMPTS {
        let mut name: OsString = base.as_os_str().to_os_string();
        name.push(match n {
            0 => format!(".{stamp}.{ext}"),
            _ => format!(".{stamp}-{n}.{ext}"),
        });
        let path = PathBuf::from(name);
        match create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no unused .{ext} name next to {}", base.display()),
    ))
}

/// Durably write a new private file, removing it again if the write fails.
fn write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

/// Write `contents` to a fresh `<base>.<timestamp>.<ext>` and return its path.
pub fn write_backup(base: &Path, ext: &str, contents: &[u8]) -> io::Result<PathBuf> {
    create_unique(base, ext, |path| write_new(path, contents))
}

/// A text file as it was read, so a later replacement can detect other writers.
pub struct Snapshot {
    path: PathBuf,
    pub text: String,
    len: u64,
    modified: SystemTime,
}

impl Snapshot {
    pub fn read(path: &str) -> io::Result<Snapshot> {
        if is_compressed(path) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "compressed .jsonl.zst rollouts are not supported",
            ));
        }
        // Resolve symlinks: replacing by rename must hit the real file.
        let path = std::fs::canonicalize(path)?;
        let mut file = File::open(&path)?;
        let meta = file.metadata()?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok(Snapshot {
            path,
            text,
            len: meta.len(),
            modified: meta.modified()?,
        })
    }

    fn matches(&self, path: &Path) -> io::Result<bool> {
        let meta = std::fs::metadata(path)?;
        Ok(meta.len() == self.len && meta.modified()? == self.modified)
    }

    /// Atomically replace the file with `output`, returning the backup if kept.
    ///
    /// The backup is a hard link to the original, so lines written through a
    /// handle Codex still holds land in the backup instead of disappearing.
    pub fn replace(&self, output: &str, keep_backup: bool) -> io::Result<Option<PathBuf>> {
        let temp = create_unique(&self.path, "tmp", |path| write_new(path, output.as_bytes()))?;
        let result = self.swap_in(&temp, keep_backup);
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        result
    }

    fn swap_in(&self, temp: &Path, keep_backup: bool) -> io::Result<Option<PathBuf>> {
        std::fs::set_permissions(temp, std::fs::metadata(&self.path)?.permissions())?;
        let backup = create_unique(&self.path, "bak", |path| {
            std::fs::hard_link(&self.path, path)
        })?;

        let swapped = match self.matches(&self.path) {
            Ok(true) => std::fs::rename(temp, &self.path),
            Ok(false) => Err(io::Error::other(
                "file changed while it was being cleaned; exit Codex and try again",
            )),
            Err(e) => Err(e),
        };
        if let Err(e) = swapped {
            let _ = std::fs::remove_file(&backup);
            return Err(e);
        }

        if !self.matches(&backup)? {
            return Err(io::Error::other(format!(
                "Codex wrote to the file during the replacement; the newer lines are in {}",
                backup.display()
            )));
        }
        if keep_backup {
            return Ok(Some(backup));
        }
        std::fs::remove_file(&backup)?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let dir = std::env::temp_dir().join(format!(
                "codex-cyber-safe-file-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn file(&self, contents: &str) -> String {
            let path = self.0.join("rollout.jsonl");
            std::fs::write(&path, contents).unwrap();
            path.to_string_lossy().into_owned()
        }

        fn entries(&self) -> usize {
            std::fs::read_dir(&self.0).unwrap().count()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn backups_never_overwrite_each_other() {
        let dir = TempDir::new();
        let base = dir.0.join("db");
        let first = write_backup(&base, "json", b"first").unwrap();
        let second = write_backup(&base, "json", b"second").unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read(first).unwrap(), b"first");
        assert_eq!(std::fs::read(second).unwrap(), b"second");
    }

    #[test]
    fn replace_keeps_the_original_as_backup() {
        let dir = TempDir::new();
        let file = dir.file("old");
        let backup = Snapshot::read(&file)
            .unwrap()
            .replace("new", true)
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(backup).unwrap(), "old");
        assert_eq!(dir.entries(), 2);
    }

    #[test]
    fn replace_without_backup_leaves_only_the_file() {
        let dir = TempDir::new();
        let file = dir.file("old");
        let backup = Snapshot::read(&file)
            .unwrap()
            .replace("new", false)
            .unwrap();
        assert!(backup.is_none());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "new");
        assert_eq!(dir.entries(), 1);
    }

    #[test]
    fn replace_refuses_to_discard_lines_added_after_the_read() {
        let dir = TempDir::new();
        let file = dir.file("old\n");
        let snapshot = Snapshot::read(&file).unwrap();
        OpenOptions::new()
            .append(true)
            .open(&file)
            .unwrap()
            .write_all(b"live\n")
            .unwrap();
        assert!(snapshot.replace("new\n", true).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "old\nlive\n");
        assert_eq!(dir.entries(), 1);
    }

    #[test]
    fn writes_through_an_open_handle_survive_in_the_backup() {
        let dir = TempDir::new();
        let file = dir.file("old\n");
        let mut codex = OpenOptions::new().append(true).open(&file).unwrap();
        let backup = Snapshot::read(&file)
            .unwrap()
            .replace("new\n", true)
            .unwrap()
            .unwrap();
        codex.write_all(b"late\n").unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), "old\nlate\n");
    }
}
