//! Small filesystem helpers: atomic writes with a mode, change detection.

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result};

/// Create `dir` (and parents) with `mode` if missing; fix the mode if present.
pub fn ensure_dir(dir: &Path, mode: u32) -> Result<()> {
    ensure_dir_changed(dir, mode).map(|_| ())
}

/// Like [`ensure_dir`], but reports whether anything changed: the directory
/// was created, or an existing one had a different mode (e.g. a state
/// directory left at 0700 by an earlier installer, repaired on re-run).
pub fn ensure_dir_changed(dir: &Path, mode: u32) -> Result<bool> {
    if !dir.is_dir() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(dir)
            .with_context(|| format!("mkdir {}", dir.display()))?;
        // the umask may have narrowed the mode
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {}", dir.display()))?;
        return Ok(true);
    }
    let current = std::fs::metadata(dir)
        .with_context(|| format!("stat {}", dir.display()))?
        .permissions()
        .mode()
        & 0o7777;
    if current == mode {
        return Ok(false);
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {}", dir.display()))?;
    Ok(true)
}

/// Mode bits of an existing directory (`0o7777` mask), for reporting.
pub fn dir_mode(dir: &Path) -> Result<u32> {
    Ok(std::fs::metadata(dir)
        .with_context(|| format!("stat {}", dir.display()))?
        .permissions()
        .mode()
        & 0o7777)
}

/// Write `data` to `path` (atomically, via a temp file in the same directory)
/// unless the file already has exactly this content and mode. Returns true
/// when something changed.
pub fn write_if_changed(path: &Path, data: &[u8], mode: u32) -> Result<bool> {
    if let Some(parent) = path.parent() {
        if !parent.is_dir() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("mkdir {}", parent.display()))?;
        }
    }
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() && meta.permissions().mode() & 0o7777 == mode {
            if let Ok(cur) = std::fs::read(path) {
                if cur == data {
                    return Ok(false);
                }
            }
        }
    }
    let tmp = path.with_extension(format!(
        "{}.adctl-tmp",
        path.extension().and_then(|e| e.to_str()).unwrap_or("")
    ));
    {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        std::io::Write::write_all(&mut f, data)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(true)
}

/// Remove a file if present; true when it existed.
pub fn remove_file(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

/// Remove a directory tree if present; true when it existed. If `path`
/// itself is a mount point (EBUSY), its contents are removed and the empty
/// directory is left in place.
pub fn remove_tree(path: &Path) -> Result<bool> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
            for entry in
                std::fs::read_dir(path).with_context(|| format!("read {}", path.display()))?
            {
                let p = entry?.path();
                if p.is_dir() && !p.is_symlink() {
                    std::fs::remove_dir_all(&p)
                        .with_context(|| format!("remove {}", p.display()))?;
                } else {
                    std::fs::remove_file(&p).with_context(|| format!("remove {}", p.display()))?;
                }
            }
            Ok(true)
        }
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_dir_changed_creates_then_repairs_mode() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a/b");
        assert!(ensure_dir_changed(&p, 0o755).unwrap());
        assert_eq!(dir_mode(&p).unwrap(), 0o755);
        assert!(!ensure_dir_changed(&p, 0o755).unwrap());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ensure_dir_changed(&p, 0o755).unwrap());
        assert_eq!(dir_mode(&p).unwrap(), 0o755);
    }

    #[test]
    fn write_if_changed_detects_content_and_mode() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub/f.txt");
        assert!(write_if_changed(&p, b"a", 0o600).unwrap());
        assert!(!write_if_changed(&p, b"a", 0o600).unwrap());
        assert!(write_if_changed(&p, b"a", 0o644).unwrap());
        assert!(write_if_changed(&p, b"b", 0o644).unwrap());
        assert_eq!(std::fs::read(&p).unwrap(), b"b");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
}
