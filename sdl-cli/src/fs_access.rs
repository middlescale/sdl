use std::io;
use std::path::Path;

#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

#[cfg(unix)]
fn private_parent(path: &Path) -> io::Result<(File, std::ffi::CString)> {
    use std::os::unix::ffi::OsStrExt;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing private file name"))?;
    let name = std::ffi::CString::new(name.as_bytes()).map_err(io::Error::other)?;
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "missing private file parent")
    })?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    Ok((directory, name))
}

#[cfg(unix)]
fn open_private_at(dir: &File, name: &std::ffi::CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: dir and name stay valid and the mode is specified for O_CREAT.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returned a new descriptor that we now own.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn trusted_dir(path: &Path, create_mode: Option<u32>) -> io::Result<()> {
    use std::path::{Component, PathBuf};
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service directory must be an absolute path without parent traversal",
        ));
    }
    let mut prefix = PathBuf::new();
    for part in path.components() {
        prefix.push(part);
        let meta = match fs::symlink_metadata(&prefix) {
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    && prefix == path
                    && create_mode.is_some() =>
            {
                fs::DirBuilder::new()
                    .mode(create_mode.unwrap())
                    .create(&prefix)?;
                fs::symlink_metadata(&prefix)?
            }
            result => result?,
        };
        if meta.uid() == 0 && meta.file_type().is_symlink() && prefix != path {
            // macOS /var is a root-owned link to /private/var.
            trusted_dir(&prefix.canonicalize()?, None)?;
            continue;
        }
        if !meta.is_dir()
            || meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || (prefix == path && create_mode == Some(0o700) && meta.mode() & 0o077 != 0)
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("untrusted SDL service directory {} (expected root ownership and restricted permissions)", prefix.display())));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_regular(file: &File, path: &Path, forbidden_mode: u32) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.nlink() != 1
        || meta.mode() & forbidden_mode != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing insecure SDL file {}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(all(unix, not(test)))]
pub(crate) fn validate_privileged_config(path: &Path) -> io::Result<()> {
    let path = std::path::absolute(path)?;
    trusted_dir(path.parent().unwrap_or(Path::new("/")), None)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    check_regular(&file, &path, 0o022)
}

#[cfg(unix)]
pub(crate) fn open_lock_file(path: &Path) -> io::Result<File> {
    let (dir, name) = private_parent(path)?;
    let file = open_private_at(&dir, &name, libc::O_RDWR | libc::O_CREAT)?;
    check_regular(&file, path, 0o077)?;
    Ok(file)
}

#[cfg(unix)]
pub(crate) fn read_private(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let (dir, name) = private_parent(path)?;
    let mut file = open_private_at(&dir, &name, libc::O_RDONLY)?;
    check_regular(&file, path, 0o077)?;
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    Ok(content)
}

#[cfg(unix)]
pub(crate) fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let (dir, name) = private_parent(path)?;
    let temporary = std::ffi::CString::new(format!(".sdl-{}.tmp", uuid::Uuid::new_v4()))
        .expect("generated filename");
    let mut file = open_private_at(
        &dir,
        &temporary,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
    )?;
    let fd = dir.as_raw_fd();
    let result = file
        .write_all(contents)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            // SAFETY: both names are single components within the opened directory.
            if unsafe { libc::renameat(fd, temporary.as_ptr(), fd, name.as_ptr()) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    if result.is_err() {
        // SAFETY: fd and temporary refer to the file opened above.
        unsafe {
            libc::unlinkat(fd, temporary.as_ptr(), 0);
        }
    }
    result
}

#[cfg(not(unix))]
pub(crate) fn read_private(path: &Path) -> io::Result<String> {
    std::fs::read_to_string(path)
}

#[cfg(not(unix))]
pub(crate) fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    std::fs::write(path, contents)
}

#[cfg(unix)]
#[test]
fn private_writes_replace_links_without_following_them() {
    use std::os::unix::fs::symlink;
    let dir = std::env::temp_dir().join(format!("sdl-fs-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    let target = dir.join("target");
    let link = dir.join("state");
    write_private(&target, b"unchanged").unwrap();
    symlink(&target, &link).unwrap();
    assert!(open_lock_file(&link).is_err());
    assert!(read_private(&link).is_err());
    write_private(&link, b"new state").unwrap();
    assert_eq!(read_private(&target).unwrap(), "unchanged");
    assert_eq!(read_private(&link).unwrap(), "new state");
    assert_eq!(fs::metadata(&link).unwrap().mode() & 0o777, 0o600);
    fs::remove_dir_all(dir).unwrap();
}
