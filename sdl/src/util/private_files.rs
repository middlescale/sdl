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
pub fn trusted_dir(path: &Path, create_mode: Option<u32>) -> io::Result<()> {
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

/// Ensures `path` exists as a non-symlink `0700` directory owned by the
/// current effective user. When running as root (`euid == 0`), it also
/// validates every ancestor directory via `trusted_dir`.
#[cfg(unix)]
pub fn ensure_owned_private_dir(path: &Path) -> io::Result<()> {
    use std::path::Component;
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "private directory must be an absolute path without parent traversal",
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return trusted_dir(path, Some(0o700));
    }
    let meta = match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            fs::symlink_metadata(path)?
        }
        result => result?,
    };
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != euid
        || meta.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("untrusted private directory {}", path.display()),
        ));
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

#[cfg(unix)]
pub fn validate_privileged_config(path: &Path) -> io::Result<()> {
    let path = std::path::absolute(path)?;
    trusted_dir(path.parent().unwrap_or(Path::new("/")), None)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    check_regular(&file, &path, 0o022)
}

#[cfg(unix)]
pub fn open_lock_file(path: &Path) -> io::Result<File> {
    let (dir, name) = private_parent(path)?;
    let file = open_private_at(&dir, &name, libc::O_RDWR | libc::O_CREAT)?;
    check_regular(&file, path, 0o077)?;
    Ok(file)
}

#[cfg(unix)]
pub fn read_private(path: &Path) -> io::Result<String> {
    String::from_utf8(read_private_bytes(path, usize::MAX)?)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

#[cfg(unix)]
pub fn read_private_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let (dir, name) = private_parent(path)?;
    let file = open_private_at(&dir, &name, libc::O_RDONLY)?;
    check_regular(&file, path, 0o077)?;
    let mut content = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut content)?;
    if content.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private file exceeds size limit",
        ));
    }
    Ok(content)
}

#[cfg(unix)]
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let (dir, name) = private_parent(path)?;
    let temporary = std::ffi::CString::new(format!(".sdl-{:032x}.tmp", rand::random::<u128>()))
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

#[cfg(windows)]
mod win_impl {
    use std::ffi::OsStr;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        LocalFree, ERROR_ALREADY_EXISTS, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, DeleteFileW, FlushFileBuffers, GetFileAttributesW,
        MoveFileExW, CREATE_NEW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, INVALID_FILE_ATTRIBUTES,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, OPEN_EXISTING,
    };

    // Protected DACL: grant Full Access only to SYSTEM, Builtin Administrators,
    // and the file/directory creator-owner. Blocks standard users & Everyone.
    const PRIVATE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";

    fn wide_os(path: &OsStr) -> Vec<u16> {
        path.encode_wide().chain([0]).collect()
    }

    fn wide_str(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn restricted_security_descriptor() -> io::Result<SecurityDescriptor> {
        let sddl = wide_str(PRIVATE_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: sddl is NUL-terminated and sd is an output pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(SecurityDescriptor(sd))
    }

    pub fn ensure_owned_private_dir(path: &Path) -> io::Result<()> {
        let wide_path = wide_os(path.as_os_str());
        let sd = restricted_security_descriptor()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        // SAFETY: wide_path is NUL-terminated and sa stays valid for the call.
        if unsafe { CreateDirectoryW(wide_path.as_ptr(), &sa) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(err);
            }
        }
        let attrs = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(io::Error::last_os_error());
        }
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing insecure Windows directory {}", path.display()),
            ));
        }
        Ok(())
    }

    pub fn read_private_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        let wide_path = wide_os(path.as_os_str());
        let attrs = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err(io::Error::last_os_error());
        }
        if attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing insecure Windows file {}", path.display()),
            ));
        }
        // SAFETY: wide_path is NUL-terminated.
        let handle = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned an owned valid handle.
        let file = unsafe { File::from_raw_handle(handle as _) };
        let mut content = Vec::new();
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut content)?;
        if content.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private file exceeds size limit",
            ));
        }
        Ok(content)
    }

    pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing private file parent")
        })?;
        let tmp_path = parent.join(format!(".sdl-{:032x}.tmp", rand::random::<u128>()));
        let wide_tmp = wide_os(tmp_path.as_os_str());
        let wide_dst = wide_os(path.as_os_str());
        let sd = restricted_security_descriptor()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        // SAFETY: wide_tmp is NUL-terminated and sa stays valid during CreateFileW.
        let handle = unsafe {
            CreateFileW(
                wide_tmp.as_ptr(),
                FILE_GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let write_result = (|| -> io::Result<()> {
            // SAFETY: CreateFileW returned an owned valid handle.
            let mut file = unsafe { File::from_raw_handle(handle as _) };
            file.write_all(contents)?;
            if unsafe { FlushFileBuffers(file.as_raw_handle() as _) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if let Err(err) = write_result {
            unsafe {
                DeleteFileW(wide_tmp.as_ptr());
            }
            return Err(err);
        }
        // SAFETY: both paths are NUL-terminated in the same directory.
        if unsafe {
            MoveFileExW(
                wide_tmp.as_ptr(),
                wide_dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            let err = io::Error::last_os_error();
            unsafe {
                DeleteFileW(wide_tmp.as_ptr());
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn read_private(path: &Path) -> io::Result<String> {
        String::from_utf8(read_private_bytes(path, usize::MAX)?)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::env;

        #[test]
        fn windows_private_write_replaces_atomically_and_cleans_up_on_error() {
            let dir = env::temp_dir().join(format!("sdl-win-fs-{:032x}", rand::random::<u128>()));
            ensure_owned_private_dir(&dir).unwrap();
            let target = dir.join("manifest.pb");
            write_private(&target, b"first").unwrap();
            assert_eq!(read_private_bytes(&target, 1024).unwrap(), b"first");
            write_private(&target, b"second").unwrap();
            assert_eq!(read_private_bytes(&target, 1024).unwrap(), b"second");
            assert!(read_private_bytes(&target, 3).is_err());

            // Target is a directory -> MoveFileExW fails and temp file must be cleaned up.
            let blocked = dir.join("blocked-dir");
            ensure_owned_private_dir(&blocked).unwrap();
            assert!(write_private(&blocked, b"nope").is_err());
            let leftovers: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
                .collect();
            assert!(leftovers.is_empty(), "leftover temp files: {:?}", leftovers);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(windows)]
pub use win_impl::{ensure_owned_private_dir, read_private, read_private_bytes, write_private};

#[cfg(not(any(unix, windows)))]
pub fn ensure_owned_private_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)
}

#[cfg(not(any(unix, windows)))]
pub fn read_private(path: &Path) -> io::Result<String> {
    std::fs::read_to_string(path)
}

#[cfg(not(any(unix, windows)))]
pub fn read_private_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let data = std::fs::read(path)?;
    if data.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private file exceeds size limit",
        ));
    }
    Ok(data)
}

#[cfg(not(any(unix, windows)))]
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    std::fs::write(path, contents)
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn private_writes_replace_links_without_following_them() {
        let dir = std::env::temp_dir().join(format!("sdl-fs-{:032x}", rand::random::<u128>()));
        ensure_owned_private_dir(&dir).unwrap();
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

    #[test]
    fn private_reads_reject_insecure_mode_and_oversized_and_cleanup_failed_write() {
        let dir = std::env::temp_dir().join(format!("sdl-fs-{:032x}", rand::random::<u128>()));
        ensure_owned_private_dir(&dir).unwrap();
        let target = dir.join("manifest.pb");
        write_private(&target, b"123456").unwrap();
        assert!(read_private_bytes(&target, 4).is_err());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_private_bytes(&target, 100).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        // Attempting to atomically replace a non-empty directory fails and unlinks temp file.
        let blocked = dir.join("blocked");
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("keep"), b"x").unwrap();
        assert!(write_private(&blocked, b"fail").is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        fs::remove_dir_all(dir).unwrap();
    }
}
