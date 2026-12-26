use crate::command::entity::{
    DeviceItem, ExitNodeItem, ExitNodeStatus, GatewayItem, Info, RouteItem, TrafficSummary,
};
use crate::command::ipc;
#[cfg(not(any(unix, windows)))]
use interprocess::local_socket::traits::ListenerExt;
use sdl::data_plane::use_channel_type::UseChannelType;
use serde::Deserialize;
use std::io;
#[cfg(any(test, not(any(unix, windows))))]
use std::io::{Read, Write};
use std::str::FromStr;

#[derive(Deserialize)]
pub struct AuthCommand {
    pub user_id: String,
    pub group: String,
    pub ticket: String,
}

#[derive(Deserialize)]
pub struct SwitchCommand {
    pub user_id: String,
}

#[derive(Deserialize)]
pub struct ExitNodeEnableCommand {
    pub egress_interface: String,
    pub tun_name: Option<String>,
}

#[derive(Deserialize)]
pub struct ExitNodeDisableCommand {
    #[serde(default)]
    pub tun_name: Option<String>,
}

#[derive(Deserialize)]
pub struct ExitNodeUseCommand {
    pub target: String,
    #[serde(default)]
    pub tun_name: Option<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
}

pub struct CommandServer {}

impl CommandServer {
    pub fn new() -> Self {
        Self {}
    }
}

pub trait CommandHandler: Send + Sync + 'static {
    #[cfg(any(unix, windows))]
    fn auth_state(&self) -> io::Result<crate::command::service_state::LocalServiceState> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "authentication state unavailable",
        ))
    }
    fn route(&self) -> io::Result<Vec<RouteItem>>;
    fn list(&self) -> io::Result<Vec<DeviceItem>>;
    fn info(&self) -> io::Result<Info>;
    fn gateway(&self) -> io::Result<Vec<GatewayItem>>;
    fn gateway_set(&self, gateway: Option<&str>) -> io::Result<String>;
    fn exit_node_list(&self) -> io::Result<Vec<ExitNodeItem>>;
    fn exit_node_status(&self) -> io::Result<ExitNodeStatus>;
    fn exit_node_enable(&self, enable: ExitNodeEnableCommand) -> io::Result<String>;
    fn exit_node_disable(&self, disable: ExitNodeDisableCommand) -> io::Result<String>;
    fn exit_node_use(&self, use_command: ExitNodeUseCommand) -> io::Result<String>;
    fn exit_node_clear(&self, clear: ExitNodeDisableCommand) -> io::Result<String>;
    fn traffic(&self) -> io::Result<TrafficSummary>;
    fn resume_runtime(&self) -> io::Result<String>;
    fn down_runtime(&self) -> io::Result<String>;
    fn suspend_runtime(&self) -> io::Result<String>;
    fn channel_change(&self, use_channel_type: UseChannelType) -> io::Result<String>;
    fn rename(&self, new_name: &str) -> io::Result<String>;
    fn auth(&self, auth: AuthCommand) -> io::Result<String>;
    fn switch_user(&self, switch: SwitchCommand) -> io::Result<String>;
}

impl CommandServer {
    pub fn start<H>(self, handler: H) -> io::Result<()>
    where
        H: CommandHandler,
    {
        let listener = ipc::bind_listener()?;
        self.serve(listener, handler)
    }

    #[cfg(not(any(unix, windows)))]
    fn serve<H: CommandHandler>(
        self,
        listener: interprocess::local_socket::Listener,
        handler: H,
    ) -> io::Result<()> {
        log::info!("启动后台本地命令socket");

        for conn in listener.incoming() {
            match conn {
                Ok(mut conn) => {
                    if let Err(e) = handle_connection(&mut conn, &handler) {
                        log::warn!("local command socket error: {:?}", e);
                    }
                }
                Err(e) => {
                    log::warn!("local command socket accept failed: {:?}", e);
                }
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn serve<H: CommandHandler>(
        self,
        listener: std::os::unix::net::UnixListener,
        handler: H,
    ) -> io::Result<()> {
        Self::serve_bounded(
            || listener.accept().map(|(stream, _)| stream),
            handler,
            handle_unix_connection,
        )
    }

    #[cfg(windows)]
    pub(crate) fn serve<H: CommandHandler>(
        self,
        mut listener: ipc::windows::PipeListener,
        handler: H,
    ) -> io::Result<()> {
        Self::serve_bounded(|| listener.accept(), handler, handle_windows_connection)
    }

    #[cfg(any(unix, windows))]
    fn serve_bounded<H, S>(
        mut accept: impl FnMut() -> io::Result<S>,
        handler: H,
        handle: fn(&S, &H, &std::sync::Mutex<()>) -> io::Result<()>,
    ) -> io::Result<()>
    where
        H: CommandHandler,
        S: Send + 'static,
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        const MAX_CONNECTIONS: usize = 16;
        struct Slot(Arc<AtomicUsize>);
        impl Drop for Slot {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Release);
            }
        }

        let connections = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        let mutations = Arc::new(Mutex::new(()));
        log::info!("local command socket listening");
        loop {
            let stream = accept_with_retry(&mut accept, std::thread::sleep)?;
            if connections.load(Ordering::Acquire) >= MAX_CONNECTIONS {
                continue;
            }
            connections.fetch_add(1, Ordering::AcqRel);
            let slot = Slot(connections.clone());
            let handler = handler.clone();
            let mutations = mutations.clone();
            if let Err(err) = std::thread::Builder::new()
                .name("sdl-ipc".into())
                .spawn(move || {
                    let _slot = slot;
                    // Timeouts, overload, and malformed input are not service errors.
                    if let Err(err) = handle(&stream, handler.as_ref(), &mutations) {
                        log::debug!("local command socket connection closed: {err}");
                    }
                })
            {
                log::warn!("could not start local command worker: {err}");
            }
        }
    }
}

#[cfg(any(unix, windows))]
fn accept_with_retry<S>(
    accept: &mut impl FnMut() -> io::Result<S>,
    mut sleep: impl FnMut(std::time::Duration),
) -> io::Result<S> {
    use std::time::Duration;

    const INITIAL_BACKOFF: Duration = Duration::from_millis(50);
    const MAX_BACKOFF: Duration = Duration::from_secs(2);
    let mut backoff = INITIAL_BACKOFF;
    loop {
        match accept() {
            Ok(stream) => return Ok(stream),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if is_invalid_listener(&err) => return Err(err),
            Err(err) => {
                if backoff == INITIAL_BACKOFF {
                    log::warn!("local command socket accept failed; retrying: {err}");
                } else {
                    log::debug!("local command socket accept still failing: {err}");
                }
                sleep(backoff);
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

#[cfg(any(unix, windows))]
fn is_invalid_listener(error: &io::Error) -> bool {
    #[cfg(unix)]
    return matches!(
        error.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::EINVAL)
    );
    #[cfg(windows)]
    return error.raw_os_error()
        == Some(windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE as i32);
}

#[cfg(unix)]
fn handle_unix_connection<H: CommandHandler>(
    stream: &std::os::unix::net::UnixStream,
    handler: &H,
    mutations: &std::sync::Mutex<()>,
) -> io::Result<()> {
    let uid = ipc::peer_uid(stream)?;
    let request = ipc::read_frame_with_deadline(stream, std::time::Duration::from_secs(3))?;
    let cmd = std::str::from_utf8(&request).map_err(io::Error::other)?;
    let out = encode_result(authorized_command(uid == 0, cmd, handler, mutations));
    ipc::write_frame_with_deadline(stream, out.as_bytes())
}

#[cfg(windows)]
fn handle_windows_connection<H: CommandHandler>(
    stream: &ipc::windows::PipeStream,
    handler: &H,
    mutations: &std::sync::Mutex<()>,
) -> io::Result<()> {
    let request = ipc::read_frame_with_deadline(stream, std::time::Duration::from_secs(3))?;
    let cmd = std::str::from_utf8(&request)
        .map_err(io::Error::other)?
        .trim();
    let authorized = !is_read_only_command(cmd) && stream.client_is_admin().unwrap_or(false);
    let out = encode_result(authorized_command(authorized, cmd, handler, mutations));
    ipc::windows::write_response(stream, out.as_bytes())
}

#[cfg(any(unix, windows))]
fn is_read_only_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "status"
            | "info"
            | "list"
            | "route"
            | "gateway"
            | "traffic"
            | "exit_node:status"
            | "exit_node:list"
    )
}

#[cfg(any(unix, windows))]
fn authorized_command<H: CommandHandler>(
    may_manage: bool,
    cmd: &str,
    handler: &H,
    mutations: &std::sync::Mutex<()>,
) -> io::Result<String> {
    let cmd = cmd.trim();
    if is_read_only_command(cmd) {
        return command(cmd, handler);
    }
    if !may_manage {
        #[cfg(unix)]
        let message = "SDL management command requires root; use sudo";
        #[cfg(windows)]
        let message = "SDL management command requires an elevated administrator; run PowerShell as administrator";
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
    }
    if cmd == "auth:state" {
        return serde_yaml::to_string(&handler.auth_state()?).map_err(io::Error::other);
    }
    let _guard = mutations.try_lock().map_err(|_| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "another SDL management command is running; retry shortly",
        )
    })?;
    command(cmd, handler)
}

fn encode_result(result: io::Result<String>) -> String {
    result.unwrap_or_else(|err| {
        serde_yaml::to_string(&format!("error {err}"))
            .unwrap_or_else(|ser_err| format!("error {ser_err:?}"))
    })
}

#[cfg(any(test, not(any(unix, windows))))]
fn handle_connection<S, H>(conn: &mut S, handler: &H) -> io::Result<()>
where
    S: Read + Write,
    H: CommandHandler,
{
    let frame = ipc::read_frame(conn)?;
    let cmd = std::str::from_utf8(&frame).map_err(io::Error::other)?;
    let out = encode_result(command(cmd, handler));
    ipc::write_frame(conn, out.as_bytes())
}

fn command<H>(cmd: &str, handler: &H) -> io::Result<String>
where
    H: CommandHandler,
{
    let cmd = cmd.trim();
    let out_str = match cmd {
        "route" => {
            serde_yaml::to_string(&handler.route()?).unwrap_or_else(|e| format!("error {:?}", e))
        }
        "list" => {
            serde_yaml::to_string(&handler.list()?).unwrap_or_else(|e| format!("error {:?}", e))
        }
        "status" | "info" => {
            serde_yaml::to_string(&handler.info()?).unwrap_or_else(|e| format!("error {:?}", e))
        }
        "gateway" => {
            serde_yaml::to_string(&handler.gateway()?).unwrap_or_else(|e| format!("error {:?}", e))
        }
        "exit_node:list" => serde_yaml::to_string(&handler.exit_node_list()?)
            .unwrap_or_else(|e| format!("error {:?}", e)),
        "exit_node:status" => serde_yaml::to_string(&handler.exit_node_status()?)
            .unwrap_or_else(|e| format!("error {:?}", e)),
        "exit_node:disable" => serde_yaml::to_string(
            &handler.exit_node_disable(ExitNodeDisableCommand { tun_name: None })?,
        )
        .unwrap_or_else(|e| format!("error {:?}", e)),
        "exit_node:clear" => serde_yaml::to_string(
            &handler.exit_node_clear(ExitNodeDisableCommand { tun_name: None })?,
        )
        .unwrap_or_else(|e| format!("error {:?}", e)),
        "traffic" => {
            serde_yaml::to_string(&handler.traffic()?).unwrap_or_else(|e| format!("error {:?}", e))
        }
        "up" | "resume" => serde_yaml::to_string(&handler.resume_runtime()?)
            .unwrap_or_else(|e| format!("error {:?}", e)),
        "down" => serde_yaml::to_string(&handler.down_runtime()?)
            .unwrap_or_else(|e| format!("error {:?}", e)),
        "suspend" => serde_yaml::to_string(&handler.suspend_runtime()?)
            .unwrap_or_else(|e| format!("error {:?}", e)),
        _ => {
            if let Some(value) = cmd.strip_prefix("channel_change:") {
                match UseChannelType::from_str(value.trim()) {
                    Ok(use_channel_type) => {
                        serde_yaml::to_string(&handler.channel_change(use_channel_type)?)
                            .unwrap_or_else(|e| format!("error {:?}", e))
                    }
                    Err(err) => serde_yaml::to_string(&format!("error {}", err))
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                }
            } else if let Some(value) = cmd.strip_prefix("rename:") {
                serde_yaml::to_string(&handler.rename(value)?)
                    .unwrap_or_else(|e| format!("error {:?}", e))
            } else if let Some(value) = cmd.strip_prefix("gateway_set:") {
                let gateway = value.trim();
                let gateway = if gateway.is_empty() {
                    None
                } else {
                    Some(gateway)
                };
                serde_yaml::to_string(&handler.gateway_set(gateway)?)
                    .unwrap_or_else(|e| format!("error {:?}", e))
            } else if let Some(value) = cmd.strip_prefix("exit_node:enable:") {
                match serde_json::from_str::<ExitNodeEnableCommand>(value.trim()) {
                    Ok(enable) => serde_yaml::to_string(&handler.exit_node_enable(enable)?)
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                    Err(err) => serde_yaml::to_string(&format!("error {}", err))
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                }
            } else if let Some(value) = cmd.strip_prefix("exit_node:disable:") {
                match serde_json::from_str::<ExitNodeDisableCommand>(value.trim()) {
                    Ok(disable) => serde_yaml::to_string(&handler.exit_node_disable(disable)?)
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                    Err(err) => serde_yaml::to_string(&format!("error {}", err))
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                }
            } else if let Some(value) = cmd.strip_prefix("exit_node:clear:") {
                match serde_json::from_str::<ExitNodeDisableCommand>(value.trim()) {
                    Ok(clear) => serde_yaml::to_string(&handler.exit_node_clear(clear)?)
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                    Err(err) => serde_yaml::to_string(&format!("error {}", err))
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                }
            } else if let Some(value) = cmd.strip_prefix("exit_node:use:") {
                match serde_json::from_str::<ExitNodeUseCommand>(value.trim()) {
                    Ok(use_command) => serde_yaml::to_string(&handler.exit_node_use(use_command)?)
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                    Err(err) => serde_yaml::to_string(&format!("error {}", err))
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                }
            } else if let Some(value) = cmd.strip_prefix("auth:") {
                match serde_json::from_str::<AuthCommand>(value.trim()) {
                    Ok(auth) => {
                        #[cfg(not(any(unix, windows)))]
                        let _ = crate::command::service_state::clear_service_state();
                        serde_yaml::to_string(&handler.auth(auth)?)
                            .unwrap_or_else(|e| format!("error {:?}", e))
                    }
                    Err(err) => serde_yaml::to_string(&format!("error {}", err))
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                }
            } else if let Some(value) = cmd.strip_prefix("switch:") {
                match serde_json::from_str::<SwitchCommand>(value.trim()) {
                    Ok(switch) => {
                        #[cfg(not(any(unix, windows)))]
                        let _ = crate::command::service_state::clear_service_state();
                        serde_yaml::to_string(&handler.switch_user(switch)?)
                            .unwrap_or_else(|e| format!("error {:?}", e))
                    }
                    Err(err) => serde_yaml::to_string(&format!("error {}", err))
                        .unwrap_or_else(|e| format!("error {:?}", e)),
                }
            } else {
                format!(
                    "command '{}' not found.  Try to enter: 'route'/'list'/'up'/'down' \n",
                    cmd
                )
            }
        }
    };
    Ok(out_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubHandler;

    #[cfg(any(unix, windows))]
    #[test]
    fn ipc_accept_recovers_after_interrupted_and_transient_errors() {
        use std::time::Duration;

        #[cfg(unix)]
        let transient = io::Error::from_raw_os_error(libc::EMFILE);
        #[cfg(windows)]
        let transient =
            io::Error::from_raw_os_error(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32);
        let mut attempts = [
            Err(io::ErrorKind::Interrupted.into()),
            Err(io::ErrorKind::ConnectionAborted.into()),
            Err(transient),
            Ok(42),
        ]
        .into_iter();
        let mut delays = Vec::new();
        assert_eq!(
            accept_with_retry(&mut || attempts.next().unwrap(), |delay| delays.push(delay))
                .unwrap(),
            42
        );
        assert_eq!(
            delays,
            [Duration::from_millis(50), Duration::from_millis(100)]
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn ipc_accept_stops_if_the_listener_handle_is_invalid() {
        #[cfg(unix)]
        let code = libc::EBADF;
        #[cfg(windows)]
        let code = windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE as i32;
        let err = accept_with_retry::<()>(&mut || Err(io::Error::from_raw_os_error(code)), |_| {
            panic!("invalid listener must not retry")
        })
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(code));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn credentials_gate_commands_before_dispatch() {
        let lock = std::sync::Mutex::new(());
        assert!(authorized_command(false, "list", &StubHandler, &lock).is_ok());
        for cmd in [
            "auth:unparsed",
            "switch:unparsed",
            "down",
            "exit_node:clear",
            "gateway_set:auto",
        ] {
            let err = authorized_command(false, cmd, &StubHandler, &lock).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{cmd}");
        }
        let _held = lock.lock().unwrap();
        assert_eq!(
            authorized_command(true, "down", &StubHandler, &lock)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(authorized_command(false, "list", &StubHandler, &lock).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn idle_unix_client_does_not_block_a_read_only_request() {
        use std::os::unix::net::UnixStream;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let (idle_server, idle_client) = UnixStream::pair().unwrap();
        let (query_server, query_client) = UnixStream::pair().unwrap();
        let mutations = Arc::new(Mutex::new(()));
        let idle_worker = {
            let mutations = mutations.clone();
            std::thread::spawn(move || {
                handle_unix_connection(&idle_server, &StubHandler, &mutations)
            })
        };
        let query_worker = std::thread::spawn(move || {
            handle_unix_connection(&query_server, &StubHandler, &mutations)
        });
        ipc::write_frame_with_deadline(&query_client, b"list").unwrap();
        let response =
            ipc::read_frame_with_deadline(&query_client, Duration::from_secs(1)).unwrap();
        assert!(serde_yaml::from_slice::<Vec<DeviceItem>>(&response)
            .unwrap()
            .is_empty());
        drop(idle_client);
        assert_eq!(
            idle_worker.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        query_worker.join().unwrap().unwrap();
    }

    impl CommandHandler for StubHandler {
        fn route(&self) -> io::Result<Vec<RouteItem>> {
            Ok(Vec::new())
        }
        fn list(&self) -> io::Result<Vec<DeviceItem>> {
            Ok(Vec::new())
        }
        fn info(&self) -> io::Result<Info> {
            Err(io::Error::other("unused"))
        }
        fn gateway(&self) -> io::Result<Vec<GatewayItem>> {
            Ok(Vec::new())
        }
        fn gateway_set(&self, gateway: Option<&str>) -> io::Result<String> {
            Ok(gateway.unwrap_or("auto").to_string())
        }
        fn exit_node_list(&self) -> io::Result<Vec<ExitNodeItem>> {
            Ok(vec![ExitNodeItem {
                name: "node-b".to_string(),
                device_id: "dev-b".to_string(),
                virtual_ip: "10.26.0.4".to_string(),
                status: "Online".to_string(),
                approved: true,
                usable: true,
            }])
        }
        fn exit_node_status(&self) -> io::Result<ExitNodeStatus> {
            Ok(ExitNodeStatus::default())
        }
        fn exit_node_enable(&self, enable: ExitNodeEnableCommand) -> io::Result<String> {
            Ok(format!("exit-node:{}", enable.egress_interface))
        }
        fn exit_node_disable(&self, _disable: ExitNodeDisableCommand) -> io::Result<String> {
            Ok("exit-node disabled".to_string())
        }
        fn exit_node_use(&self, use_command: ExitNodeUseCommand) -> io::Result<String> {
            Ok(format!("exit-node use {}", use_command.target))
        }
        fn exit_node_clear(&self, _clear: ExitNodeDisableCommand) -> io::Result<String> {
            Ok("exit-node selection cleared".to_string())
        }
        fn traffic(&self) -> io::Result<TrafficSummary> {
            Ok(TrafficSummary::default())
        }
        fn resume_runtime(&self) -> io::Result<String> {
            Ok("up".to_string())
        }
        fn down_runtime(&self) -> io::Result<String> {
            Ok("down".to_string())
        }
        fn suspend_runtime(&self) -> io::Result<String> {
            Ok("suspend".to_string())
        }
        fn channel_change(&self, _use_channel_type: UseChannelType) -> io::Result<String> {
            Ok("ok".to_string())
        }
        fn rename(&self, new_name: &str) -> io::Result<String> {
            Ok(new_name.to_string())
        }
        fn auth(&self, auth: AuthCommand) -> io::Result<String> {
            Ok(format!(
                "{}:{}:{}",
                auth.user_id,
                auth.group,
                auth.ticket.len()
            ))
        }
        fn switch_user(&self, switch: SwitchCommand) -> io::Result<String> {
            Ok(format!("switch:{}", switch.user_id))
        }
    }

    #[test]
    fn auth_command_parses_long_json_payload() {
        let handler = StubHandler;
        let long_ticket = "x".repeat(256);
        let payload = serde_json::json!({
            "user_id": "user-1",
            "group": "sales.ms.net",
            "ticket": long_ticket,
        });
        let cmd = format!("auth:{}", serde_json::to_string(&payload).unwrap());

        let out = command(&cmd, &handler).unwrap();
        let parsed: String = serde_yaml::from_str(&out).unwrap();

        assert_eq!(parsed, "user-1:sales.ms.net:256");
        assert!(cmd.len() > 64);
    }

    #[test]
    fn rename_command_passes_raw_name() {
        let handler = StubHandler;
        let out = command("rename:desktop windows", &handler).unwrap();
        let parsed: String = serde_yaml::from_str(&out).unwrap();
        assert_eq!(parsed, "desktop windows");
    }

    #[test]
    fn switch_command_parses_json_payload() {
        let handler = StubHandler;
        let payload = serde_json::json!({
            "user_id": "sdl-user-1",
        });
        let cmd = format!("switch:{}", serde_json::to_string(&payload).unwrap());

        let out = command(&cmd, &handler).unwrap();
        let parsed: String = serde_yaml::from_str(&out).unwrap();

        assert_eq!(parsed, "switch:sdl-user-1");
    }

    #[test]
    fn gateway_set_command_passes_raw_value() {
        let handler = StubHandler;
        let out = command("gateway_set:gateway-west", &handler).unwrap();
        let parsed: String = serde_yaml::from_str(&out).unwrap();
        assert_eq!(parsed, "gateway-west");
    }

    #[test]
    fn exit_node_use_command_parses_json_payload() {
        let handler = StubHandler;
        let payload = serde_json::json!({
            "target": "node-b",
        });
        let cmd = format!("exit_node:use:{}", serde_json::to_string(&payload).unwrap());

        let out = command(&cmd, &handler).unwrap();
        let parsed: String = serde_yaml::from_str(&out).unwrap();

        assert_eq!(parsed, "exit-node use node-b");
    }

    #[test]
    fn exit_node_list_command_returns_items() {
        let handler = StubHandler;
        let out = command("exit_node:list", &handler).unwrap();
        let parsed: Vec<ExitNodeItem> = serde_yaml::from_str(&out).unwrap();

        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].device_id, "dev-b");
        assert!(parsed[0].usable);
    }

    #[test]
    fn lifecycle_commands_route_to_expected_runtime_actions() {
        let handler = StubHandler;

        let up: String = serde_yaml::from_str(&command("up", &handler).unwrap()).unwrap();
        let resume: String = serde_yaml::from_str(&command("resume", &handler).unwrap()).unwrap();
        let down: String = serde_yaml::from_str(&command("down", &handler).unwrap()).unwrap();
        let suspend: String = serde_yaml::from_str(&command("suspend", &handler).unwrap()).unwrap();

        assert_eq!(up, "up");
        assert_eq!(resume, "up");
        assert_eq!(down, "down");
        assert_eq!(suspend, "suspend");
    }

    #[test]
    fn status_command_reuses_info_handler() {
        struct StatusHandler;

        impl CommandHandler for StatusHandler {
            fn route(&self) -> io::Result<Vec<RouteItem>> {
                Err(io::Error::other("unused"))
            }
            fn list(&self) -> io::Result<Vec<DeviceItem>> {
                Err(io::Error::other("unused"))
            }
            fn info(&self) -> io::Result<Info> {
                Ok(Info {
                    name: "status-ok".to_string(),
                    runtime_name: String::new(),
                    runtime_status: String::new(),
                    restart_required: false,
                    device_id: String::new(),
                    virtual_ip: String::new(),
                    virtual_gateway: String::new(),
                    virtual_netmask: String::new(),
                    gateway_session_status: String::new(),
                    gateway_grant_state: String::new(),
                    gateway_endpoint: String::new(),
                    gateway_channel: String::new(),
                    gateway_relay_health: "unknown".to_string(),
                    gateway_last_probe_rtt_ms: None,
                    gateway_probe_failures: 0,
                    gateway_relay_send_failures: 0,
                    gateway_last_error: None,
                    control_traffic: Some(serde_json::json!({
                        "generation": "00000000000012e3",
                        "sampled_at_unix_ms": 1700000000000u64,
                        "counts": [
                            {
                                "outcome": "received",
                                "protocol": "control",
                                "subtype": null,
                                "frames": 2,
                                "bytes": 80
                            }
                        ]
                    })),
                    manifest_shadow: None,
                    control_sync_mode: None,
                    control_connection_state: None,
                    last_control_sync_unix_ms: None,
                    next_control_sync_unix_ms: None,
                    control_checkins_total: None,
                    control_connected_ms_total: None,
                    manifest_expires_at_unix_ms: None,
                    member_authorized_until_unix_ms: None,
                    earliest_gateway_ticket_hard_expire_unix_ms: None,
                    earliest_hard_deadline_unix_ms: None,
                    earliest_hard_deadline_source: None,
                    earliest_hard_deadline_impact: None,
                    manifest_sync_stats: None,
                    clock_status: None,
                    clock_offset_ms: None,
                    clock_source: None,
                    clock_anchor_age_secs: None,
                    upgrade_required: None,
                    upgrade_required_detail: None,
                    gateway_last_error_kind: None,
                    gateway_last_error_at_unix_ms: 0,
                    gateway_error_count: 0,
                    gateway_auth_rejected_count: 0,
                    gateway_configured_count: 0,
                    gateway_auth_status_detail: None,
                    connect_status: String::new(),
                    data_plane_status: String::new(),
                    auth_pending: false,
                    auth_status: String::new(),
                    auth_detail: None,
                    channel_policy: String::new(),
                    last_error: None,
                    nat_type: String::new(),
                    public_udp_endpoints: Vec::new(),
                    public_ips: String::new(),
                    local_addr: String::new(),
                    ipv6_addr: String::new(),
                    port_mapping_list: Vec::new(),
                    udp_listen_addr: Vec::new(),
                })
            }
            fn gateway(&self) -> io::Result<Vec<GatewayItem>> {
                Err(io::Error::other("unused"))
            }
            fn gateway_set(&self, _gateway: Option<&str>) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn exit_node_list(&self) -> io::Result<Vec<ExitNodeItem>> {
                Err(io::Error::other("unused"))
            }
            fn exit_node_status(&self) -> io::Result<ExitNodeStatus> {
                Err(io::Error::other("unused"))
            }
            fn exit_node_enable(&self, _enable: ExitNodeEnableCommand) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn exit_node_disable(&self, _disable: ExitNodeDisableCommand) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn exit_node_use(&self, _use_command: ExitNodeUseCommand) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn exit_node_clear(&self, _clear: ExitNodeDisableCommand) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn traffic(&self) -> io::Result<TrafficSummary> {
                Err(io::Error::other("unused"))
            }
            fn resume_runtime(&self) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn down_runtime(&self) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn suspend_runtime(&self) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn channel_change(&self, _use_channel_type: UseChannelType) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn rename(&self, _new_name: &str) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn auth(&self, _auth: AuthCommand) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
            fn switch_user(&self, _switch: SwitchCommand) -> io::Result<String> {
                Err(io::Error::other("unused"))
            }
        }

        let handler = StatusHandler;
        let out = command("status", &handler).unwrap();
        let parsed: Info = serde_yaml::from_str(&out).unwrap();
        assert_eq!(parsed.name, "status-ok");
        let traffic = parsed
            .control_traffic
            .expect("control_traffic should round-trip through YAML IPC");
        assert_eq!(traffic["generation"], "00000000000012e3");
        assert_eq!(traffic["counts"][0]["subtype"], serde_json::Value::Null);
        assert_eq!(traffic["counts"][0]["frames"], 2);
        assert_eq!(traffic["counts"][0]["bytes"], 80);
    }

    struct FailingRenameHandler;

    impl CommandHandler for FailingRenameHandler {
        fn route(&self) -> io::Result<Vec<RouteItem>> {
            Err(io::Error::other("unused"))
        }
        fn list(&self) -> io::Result<Vec<DeviceItem>> {
            Err(io::Error::other("unused"))
        }
        fn info(&self) -> io::Result<Info> {
            Err(io::Error::other("unused"))
        }
        fn gateway(&self) -> io::Result<Vec<GatewayItem>> {
            Err(io::Error::other("unused"))
        }
        fn gateway_set(&self, _gateway: Option<&str>) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn exit_node_list(&self) -> io::Result<Vec<ExitNodeItem>> {
            Err(io::Error::other("unused"))
        }
        fn exit_node_status(&self) -> io::Result<ExitNodeStatus> {
            Err(io::Error::other("unused"))
        }
        fn exit_node_enable(&self, _enable: ExitNodeEnableCommand) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn exit_node_disable(&self, _disable: ExitNodeDisableCommand) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn exit_node_use(&self, _use_command: ExitNodeUseCommand) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn exit_node_clear(&self, _clear: ExitNodeDisableCommand) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn traffic(&self) -> io::Result<TrafficSummary> {
            Err(io::Error::other("unused"))
        }
        fn resume_runtime(&self) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn down_runtime(&self) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn suspend_runtime(&self) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn channel_change(&self, _use_channel_type: UseChannelType) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn rename(&self, _new_name: &str) -> io::Result<String> {
            Err(io::Error::other("rename failed: timed out"))
        }
        fn auth(&self, _auth: AuthCommand) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
        fn switch_user(&self, _switch: SwitchCommand) -> io::Result<String> {
            Err(io::Error::other("unused"))
        }
    }

    #[test]
    fn handle_connection_yaml_encodes_command_errors() {
        let handler = FailingRenameHandler;
        let mut conn = std::io::Cursor::new(Vec::new());
        ipc::write_frame(&mut conn, b"rename:new-name").unwrap();
        conn.set_position(0);

        handle_connection(&mut conn, &handler).unwrap();

        let written = conn.into_inner();
        let mut reader = std::io::Cursor::new(written);
        let _ = ipc::read_frame(&mut reader).unwrap();
        let response = ipc::read_frame(&mut reader).unwrap();
        let parsed: String = serde_yaml::from_slice(&response).unwrap();
        assert_eq!(parsed, "error rename failed: timed out");
    }
}
