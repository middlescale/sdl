use super::{read_frame, write_frame};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

const IO_TIMEOUT: Duration = Duration::from_secs(3);

pub fn bind_listener() -> io::Result<UnixListener> {
    use std::os::unix::ffi::OsStrExt;
    use std::{ffi::CString, fs};

    let dir = crate::cli::command_socket_dir();
    crate::fs_access::trusted_dir(&dir, Some(0o755))?;
    let mut query_gid = 0;
    if let Some(value) = std::env::var_os("SDL_IPC_QUERY_GID") {
        query_gid = value.to_str().and_then(|s| s.parse().ok()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid SDL_IPC_QUERY_GID")
        })?;
    }
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir)?;
    // SAFETY: this is the directory descriptor opened after checking root ownership.
    if unsafe { libc::fchown(directory.as_raw_fd(), 0, query_gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    directory.set_permissions(fs::Permissions::from_mode(0o750))?;
    let path = dir.join("command.sock");
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == 0 => {
            // The process holds the instance lock. Do not unlink an active listener.
            match UnixStream::connect(&path) {
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(&path)?
                }
                Err(err) => return Err(err),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "SDL command socket is already in use",
                    ))
                }
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to replace non-SDL socket entry",
            ))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    // Set permissions before publishing the pathname. No ordinary user can
    // connect via the staging directory, even with a permissive service umask.
    let staging = dir.join(format!(".bind-{:016x}", rand_suffix()));
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let staged_socket = staging.join("sock");
    let result = (|| {
        let listener = UnixListener::bind(&staged_socket)?;
        let c_path =
            CString::new(staged_socket.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // SAFETY: c_path is a valid C string in a root-only staging directory.
        if unsafe { libc::lchown(c_path.as_ptr(), 0, query_gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        fs::set_permissions(&staged_socket, fs::Permissions::from_mode(0o660))?;
        fs::rename(&staged_socket, &path)?;
        Ok(listener)
    })();
    let _ = fs::remove_file(&staged_socket);
    let _ = fs::remove_dir(&staging);
    result
}

fn rand_suffix() -> u64 {
    uuid::Uuid::new_v4().as_u128() as u64
}

pub fn connect_stream() -> io::Result<UnixStream> {
    let dir = crate::cli::command_socket_dir();
    crate::fs_access::trusted_dir(&dir, None)?;
    let stream = UnixStream::connect(dir.join("command.sock"))?;
    if peer_uid(&stream)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SDL command socket is not served by root",
        ));
    }
    Ok(stream)
}

pub(crate) fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let fd = stream.as_raw_fd();
    #[cfg(target_os = "linux")]
    {
        let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: the buffer and its length match SO_PEERCRED's result type.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                cred.as_mut_ptr().cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Unix peer credentials",
            ));
        }
        // SAFETY: getsockopt succeeded and filled the expected structure.
        Ok(unsafe { cred.assume_init() }.uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut uid = 0;
        let mut gid = 0;
        // SAFETY: both output pointers are valid for getpeereid.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

pub(crate) fn read_frame_with_deadline(
    stream: &UnixStream,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    stream.set_nonblocking(true)?;
    read_frame(&mut DeadlineIo {
        stream,
        deadline: Instant::now() + timeout,
    })
}

pub(crate) fn write_frame_with_deadline(stream: &UnixStream, payload: &[u8]) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    write_frame(
        &mut DeadlineIo {
            stream,
            deadline: Instant::now() + IO_TIMEOUT,
        },
        payload,
    )
}

struct DeadlineIo<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl DeadlineIo<'_> {
    fn remaining_ms(&self) -> io::Result<libc::c_int> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out());
        }
        Ok(remaining
            .as_millis()
            .max(1)
            .min(u128::from(libc::c_int::MAX as u32)) as libc::c_int)
    }

    fn wait_ready(&self, events: libc::c_short) -> io::Result<()> {
        loop {
            let timeout_ms = self.remaining_ms()?;
            let mut pollfd = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events,
                revents: 0,
            };
            // SAFETY: pollfd points to a single valid libc::pollfd struct.
            let rc = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
            if rc > 0 {
                if pollfd.revents & libc::POLLNVAL != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid SDL IPC socket descriptor",
                    ));
                }
                return Ok(());
            }
            if rc == 0 {
                return Err(timed_out());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn operation<T>(
        &mut self,
        events: libc::c_short,
        mut call: impl FnMut(&UnixStream) -> io::Result<T>,
    ) -> io::Result<T> {
        // Use non-blocking I/O + poll instead of SO_RCVTIMEO/SO_SNDTIMEO:
        // macOS returns EINVAL from setsockopt once the peer has closed its end,
        // even when unread response bytes are still buffered.
        loop {
            self.remaining_ms()?;
            match call(self.stream) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    self.wait_ready(events)?;
                }
                result => return result,
            }
        }
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "SDL IPC frame deadline exceeded")
}

impl Read for DeadlineIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.operation(libc::POLLIN, |mut stream| stream.read(buf))
    }
}

impl Write for DeadlineIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.operation(libc::POLLOUT, |mut stream| stream.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_frame_deadline_applies_to_incomplete_body() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&reader).unwrap(), unsafe { libc::geteuid() });
        writer.write_all(&[0, 0, 0, 5, b'a']).unwrap();
        let err = read_frame_with_deadline(&reader, Duration::from_millis(40)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let (reader, writer) = UnixStream::pair().unwrap();
        write_frame_with_deadline(&writer, b"status").unwrap();
        drop(writer);
        assert_eq!(
            read_frame_with_deadline(&reader, Duration::ZERO)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            read_frame_with_deadline(&reader, IO_TIMEOUT).unwrap(),
            b"status"
        );
    }

    #[test]
    fn unix_listener_accepts_after_socket_path_is_published() {
        let dir = std::env::temp_dir().join(format!("sdl-{:x}", rand_suffix()));
        std::fs::create_dir(&dir).unwrap();
        let staged = dir.join("stage");
        let published = dir.join("command.sock");
        let listener = UnixListener::bind(&staged).unwrap();
        std::fs::rename(&staged, &published).unwrap();
        let _client = UnixStream::connect(&published).unwrap();
        listener.accept().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
