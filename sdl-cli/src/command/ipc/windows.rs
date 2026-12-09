use super::{read_frame, write_frame};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Write};
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, IsWellKnownSid, RevertToSelf,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    READ_CONTROL, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient, WaitNamedPipeW,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, OpenThreadToken, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const IO_TIMEOUT: Duration = Duration::from_secs(3);
const CLIENT_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
// Do not grant GENERIC_WRITE to users: its mapped rights include creating
// additional server instances. The handle can only exchange request/response data.
const PIPE_SDDL: &str = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120083;;;AU)";

fn pipe_name() -> io::Result<Vec<u16>> {
    let mut hasher = DefaultHasher::new();
    crate::cli::install_root()?.join("env").hash(&mut hasher);
    Ok(wide(&format!(
        r"\\.\pipe\sdl-command-{:016x}",
        hasher.finish()
    )))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: both descriptor APIs below allocate with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

fn own_handle(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: callers pass a new Win32 handle with ownership.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

pub struct PipeListener {
    name: Vec<u16>,
    waiting: OwnedHandle,
}

impl PipeListener {
    pub(crate) fn accept(&mut self) -> io::Result<PipeStream> {
        let handle = self.waiting.as_raw_handle();
        match overlapped(handle, None, |overlapped| {
            // SAFETY: this is an overlapped server pipe and the I/O state stays alive.
            unsafe { ConnectNamedPipe(handle, overlapped) }
        }) {
            // A client can arrive between CreateNamedPipeW and ConnectNamedPipe.
            Err(err) if win32_error(&err, ERROR_PIPE_CONNECTED) => {}
            Err(err)
                if win32_error(&err, ERROR_NO_DATA)
                    || win32_error(&err, ERROR_PIPE_NOT_CONNECTED) =>
            {
                self.waiting = create_instance(&self.name, false)?;
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, err));
            }
            result => {
                result?;
            }
        }
        let next = create_instance(&self.name, false)?;
        Ok(PipeStream(std::mem::replace(&mut self.waiting, next)))
    }
}

pub fn bind_listener() -> io::Result<PipeListener> {
    let name = pipe_name()?;
    let waiting = create_instance(&name, true)?;
    Ok(PipeListener { name, waiting })
}

fn create_instance(name: &[u16], first: bool) -> io::Result<OwnedHandle> {
    let mut descriptor = null_mut();
    let sddl = wide(PIPE_SDDL);
    // SAFETY: sddl is NUL-terminated, and descriptor is an output pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = SecurityDescriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let open_mode = PIPE_ACCESS_DUPLEX
        | FILE_FLAG_OVERLAPPED
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    // SAFETY: name is NUL-terminated; the security descriptor is valid for the call.
    own_handle(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            32,
            65_536,
            65_536,
            0,
            &attributes,
        )
    })
}

pub struct PipeStream(OwnedHandle);

pub fn connect_stream() -> io::Result<PipeStream> {
    let name = pipe_name()?;
    connect_pipe(&name)
}

fn connect_pipe(name: &[u16]) -> io::Result<PipeStream> {
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        // SAFETY: name is a local NUL-terminated pipe path. The server may
        // identify the client but may not act using the client's credentials.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                CLIENT_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        match own_handle(handle) {
            Ok(handle) => {
                verify_server_owner(handle.as_raw_handle())?;
                return Ok(PipeStream(handle));
            }
            Err(err) if win32_error(&err, ERROR_PIPE_BUSY) => {
                let wait = remaining_ms(deadline)?;
                // SAFETY: name remains valid for the duration of the wait.
                if unsafe { WaitNamedPipeW(name.as_ptr(), wait) } == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Err(err) => return Err(err),
        }
    }
}

fn verify_server_owner(handle: HANDLE) -> io::Result<()> {
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: outputs refer to local variables; owner is backed by descriptor.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = SecurityDescriptor(descriptor);
    if owner.is_null()
        || unsafe {
            IsWellKnownSid(owner, WinLocalSystemSid) == 0
                && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0
        }
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SDL command pipe has an untrusted owner",
        ));
    }
    Ok(())
}

impl PipeStream {
    pub(crate) fn client_is_admin(&self) -> io::Result<bool> {
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                // SAFETY: this guard exists only after successful impersonation.
                if unsafe { RevertToSelf() } == 0 {
                    // Do not keep running with an unexpected security context.
                    std::process::abort();
                }
            }
        }
        // SAFETY: the command frame has already been read from this server pipe.
        if unsafe { ImpersonateNamedPipeClient(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _revert = Revert;
        let mut token = null_mut();
        // SAFETY: token is a valid out pointer; OpenAsSelf permits querying an identification token.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = own_handle(token)?;
        // A SID buffer must be DWORD-aligned.
        let mut sid = [0u32; 17];
        let mut len = size_of::<[u32; 17]>() as u32;
        // SAFETY: the aligned SID storage is large enough for a well-known SID.
        if unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                null_mut(),
                sid.as_mut_ptr().cast(),
                &mut len,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut member = 0;
        // A filtered UAC token's deny-only Administrators SID does not pass this check.
        if unsafe {
            CheckTokenMembership(token.as_raw_handle(), sid.as_mut_ptr().cast(), &mut member)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(member != 0)
    }
}

pub(crate) fn read_frame_with_deadline(
    stream: &PipeStream,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    read_frame(&mut DeadlinePipe {
        stream,
        deadline: Instant::now() + timeout,
    })
}

pub(crate) fn write_frame_with_deadline(stream: &PipeStream, payload: &[u8]) -> io::Result<()> {
    write_frame(
        &mut DeadlinePipe {
            stream,
            deadline: Instant::now() + IO_TIMEOUT,
        },
        payload,
    )
}

pub(crate) fn write_response(stream: &PipeStream, payload: &[u8]) -> io::Result<()> {
    let mut io = DeadlinePipe {
        stream,
        deadline: Instant::now() + IO_TIMEOUT,
    };
    write_frame(&mut io, payload)?;
    // The one-request client closes after reading its reply. Wait only within the
    // response deadline, instead of calling unbounded FlushFileBuffers.
    let _ = io.read(&mut [0; 1]);
    Ok(())
}

struct DeadlinePipe<'a> {
    stream: &'a PipeStream,
    deadline: Instant,
}

impl Read for DeadlinePipe<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let handle = self.stream.0.as_raw_handle();
        match overlapped(handle, Some(self.deadline), |pending| {
            // SAFETY: buffer and OVERLAPPED are valid until the I/O completes.
            unsafe {
                ReadFile(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    null_mut(),
                    pending,
                )
            }
        }) {
            Err(err) if win32_error(&err, ERROR_BROKEN_PIPE) => Ok(0),
            result => result.map(|size| size as usize),
        }
    }
}

impl Write for DeadlinePipe<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let handle = self.stream.0.as_raw_handle();
        overlapped(handle, Some(self.deadline), |pending| {
            // SAFETY: buffer and OVERLAPPED are valid until the I/O completes.
            unsafe { WriteFile(handle, buf.as_ptr(), buf.len() as u32, null_mut(), pending) }
        })
        .map(|size| size as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "SDL IPC frame deadline exceeded")
}

fn remaining_ms(deadline: Instant) -> io::Result<u32> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timed_out());
    }
    Ok(remaining.as_millis().max(1).min(u128::from(INFINITE - 1)) as u32)
}

fn win32_error(err: &io::Error, code: u32) -> bool {
    err.raw_os_error() == Some(code as i32)
}

fn overlapped(
    handle: HANDLE,
    deadline: Option<Instant>,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> io::Result<u32> {
    if let Some(deadline) = deadline {
        remaining_ms(deadline)?;
    }
    // SAFETY: no security attributes, initially unset manual-reset event, no name.
    let event = own_handle(unsafe { CreateEventW(null(), 1, 0, null()) })?;
    let mut pending = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..Default::default()
    };
    if start(&mut pending) == 0 {
        let err = io::Error::last_os_error();
        if !win32_error(&err, ERROR_IO_PENDING) {
            return Err(err);
        }
        let wait = deadline
            .map(|deadline| remaining_ms(deadline).unwrap_or(0))
            .unwrap_or(INFINITE);
        // SAFETY: event belongs to this request and stays alive through completion.
        let status = unsafe { WaitForSingleObject(event.as_raw_handle(), wait) };
        if status != WAIT_OBJECT_0 {
            let err = if status == WAIT_TIMEOUT {
                timed_out()
            } else {
                io::Error::last_os_error()
            };
            // Cancellation is asynchronous. Drain completion before the stack
            // OVERLAPPED and the caller's I/O buffer go out of scope.
            unsafe {
                CancelIoEx(handle, &pending);
                GetOverlappedResult(handle, &pending, &mut 0, 1);
            }
            return Err(err);
        }
    }
    let mut bytes = 0;
    // SAFETY: the operation is complete and pending is the original OVERLAPPED.
    if unsafe { GetOverlappedResult(handle, &pending, &mut bytes, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_client_access_never_grants_pipe_instance_creation() {
        use windows_sys::Win32::Storage::FileSystem::FILE_CREATE_PIPE_INSTANCE;
        assert_eq!(CLIENT_ACCESS, 0x0012_0083);
        assert_eq!(CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
    }

    #[test]
    #[ignore = "requires a native Windows runner with an elevated test token"]
    fn elevated_native_pipe_checks_owner_token_and_frame_deadline() -> io::Result<()> {
        assert!(crate::root_check::is_app_elevated());
        let name = wide(&format!(r"\\.\pipe\sdl-ipc-test-{}", uuid::Uuid::new_v4()));
        let waiting = create_instance(&name, true)?;
        let client = connect_pipe(&name)?;
        let mut listener = PipeListener { name, waiting };
        let server = listener.accept()?;
        assert_eq!(
            read_frame_with_deadline(&server, Duration::from_millis(40))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        write_frame_with_deadline(&client, b"status")?;
        assert_eq!(read_frame_with_deadline(&server, IO_TIMEOUT)?, b"status");
        assert!(server.client_is_admin()?);
        let reply = std::thread::spawn(move || write_response(&server, b"ready"));
        assert_eq!(read_frame_with_deadline(&client, IO_TIMEOUT)?, b"ready");
        drop(client);
        reply.join().unwrap()?;
        Ok(())
    }
}
