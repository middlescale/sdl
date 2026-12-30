use crate::config;
use anyhow::anyhow;
use console::style;
use getopts::{Matches, Options};
use sdl::compression::Compressor;
use sdl::core::Config;
use sdl::data_plane::use_channel_type::UseChannelType;
use sdl::nat::punch::PunchModel;
use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::str::FromStr;
use sys_locale::get_locale;

fn executable_root_from(path: PathBuf) -> PathBuf {
    let path = std::fs::canonicalize(&path).unwrap_or(path);
    if let Some(v) = path.as_path().parent() {
        v.to_path_buf()
    } else {
        log::warn!("current_exe parent none:{:?}", path);
        PathBuf::new()
    }
}

pub(crate) fn install_root() -> io::Result<PathBuf> {
    match std::env::current_exe() {
        Ok(path) => Ok(executable_root_from(path)),
        Err(e) => {
            log::warn!("current_exe err:{:?}", e);
            Ok(PathBuf::new())
        }
    }
}

pub fn app_home() -> io::Result<PathBuf> {
    #[cfg(unix)]
    return Ok(unix_state_root()?.join("env"));
    #[cfg(not(unix))]
    {
        let path = install_root()?.join("env");
        if !path.exists() {
            std::fs::create_dir_all(&path)?;
        }
        Ok(path)
    }
}

pub(crate) fn profiles_home() -> io::Result<PathBuf> {
    #[cfg(unix)]
    return Ok(unix_state_root()?.join("profiles"));
    #[cfg(not(unix))]
    {
        let path = install_root()?.join("profiles");
        if !path.exists() {
            std::fs::create_dir_all(&path)?;
        }
        Ok(path)
    }
}

#[cfg(unix)]
fn unix_state_root() -> io::Result<PathBuf> {
    match std::env::var_os("SDL_STATE_ROOT") {
        Some(path) => Ok(PathBuf::from(path)),
        None => install_root(),
    }
}

#[cfg(unix)]
pub(crate) fn command_socket_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    // /private/var/run can be group-writable on macOS. Keep the IPC
    // trust checks strict and use SDL's own directory under /private/var/db.
    return PathBuf::from("/private/var/db/sdl-ipc");
    #[cfg(not(target_os = "macos"))]
    PathBuf::from("/run/sdl")
}

#[cfg(unix)]
pub(crate) fn prepare_unix_service_dirs() -> io::Result<()> {
    crate::fs_access::trusted_dir(&unix_state_root()?, None)?;
    crate::fs_access::trusted_dir(&app_home()?, Some(0o700))?;
    crate::fs_access::trusted_dir(&profiles_home()?, Some(0o700))?;
    match crate::fs_access::read_private(&app_home()?.join("device-id")) {
        Ok(id) if !id.trim().is_empty() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty SDL device-id; restore the original identity before starting the service",
            ))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    if let Some(path) = std::env::var_os("SDL_DEVICE_KEY_PATH").filter(|path| !path.is_empty()) {
        let path = PathBuf::from(path);
        let parent = path.parent().unwrap_or_else(|| std::path::Path::new(""));
        crate::fs_access::trusted_dir(parent, None).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "SDL_DEVICE_KEY_PATH requires an existing trusted parent directory {}: {err}",
                    parent.display()
                ),
            )
        })?;
    }
    Ok(())
}

pub fn parse_args_config() -> anyhow::Result<Option<(Config, config::FileConfig)>> {
    parse_args_config_from(std::env::args().collect())
}

pub(crate) fn ensure_service_device_key_path() -> io::Result<()> {
    if std::env::var_os("SDL_DEVICE_KEY_PATH")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
    {
        return Ok(());
    }
    let path = app_home()?.join("device.key");
    std::env::set_var("SDL_DEVICE_KEY_PATH", path);
    Ok(())
}

pub(crate) fn ensure_service_manifest_cache_dir() -> io::Result<()> {
    let has_dir = std::env::var_os("SDL_MANIFEST_SHADOW_CACHE_DIR")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let has_file = std::env::var_os("SDL_MANIFEST_SHADOW_CACHE")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    if has_dir || has_file {
        return Ok(());
    }
    let dir = app_home()?.join("manifest-cache");
    #[cfg(unix)]
    crate::fs_access::trusted_dir(&dir, Some(0o700))?;
    #[cfg(not(unix))]
    if !dir.exists() {
        std::fs::create_dir_all(&dir)?;
    }
    std::env::set_var("SDL_MANIFEST_SHADOW_CACHE_DIR", dir);
    Ok(())
}

fn default_service_file_config() -> config::FileConfig {
    let mut file_conf = config::FileConfig::default();
    file_conf.normalize_defaults();
    file_conf
}

fn load_service_file_config(conf: Option<&str>) -> anyhow::Result<config::FileConfig> {
    if let Some(path) = conf {
        #[cfg(all(unix, not(test)))]
        if crate::root_check::is_app_elevated() {
            crate::fs_access::validate_privileged_config(std::path::Path::new(path))?;
        }
        return config::read_file_config(path).map_err(|e| anyhow!("conf err {}", e));
    }
    if let Some(saved) = config::read_saved_file_config()? {
        return Ok(saved);
    }
    Ok(default_service_file_config())
}

fn saved_client_dns_state(
    file_conf: &config::FileConfig,
) -> Option<sdl::net::exit_node::ClientDnsState> {
    if file_conf.exit_node.original_dns.is_empty() {
        return None;
    }
    Some(
        file_conf
            .exit_node
            .original_dns
            .iter()
            .map(|service| sdl::net::exit_node::ClientDnsServiceState {
                service: service.service.clone(),
                restore_servers: service.restore_servers.clone(),
                restore_metric: service.restore_metric,
                restore_automatic_metric: service.restore_automatic_metric,
            })
            .collect(),
    )
}

fn restore_stale_exit_node_dns_before_config_build(file_conf: &mut config::FileConfig) {
    let dns_state = saved_client_dns_state(file_conf);
    if dns_state.is_none() {
        return;
    }
    match sdl::net::exit_node::teardown_client_dns(dns_state.as_ref()) {
        Ok(note) => log::info!(
            "restored stale exit-node DNS before building runtime config: {}",
            note
        ),
        Err(err) => {
            log::warn!(
                "failed to restore stale exit-node DNS before building runtime config: {:?}",
                err
            );
            return;
        }
    }
    file_conf.exit_node.original_dns.clear();
    if let Err(err) = config::write_saved_config(file_conf) {
        log::warn!("failed to persist stale exit-node DNS cleanup: {:?}", err);
    }
}

fn parse_virtual_ip(ip: &str) -> anyhow::Result<Ipv4Addr> {
    let virtual_ip = Ipv4Addr::from_str(ip).map_err(|_| anyhow!("'--ip {}' error", ip))?;
    if virtual_ip.is_unspecified() || virtual_ip.is_broadcast() || virtual_ip.is_multicast() {
        return Err(anyhow!("'--ip {}' invalid", virtual_ip));
    }
    Ok(virtual_ip)
}

fn parse_ports(raw: &str) -> Vec<u16> {
    raw.split(',').map(|x| x.parse().unwrap_or(0)).collect()
}

fn use_channel_to_str(use_channel: UseChannelType) -> &'static str {
    match use_channel {
        UseChannelType::Relay => "relay",
        UseChannelType::P2p => "p2p",
        UseChannelType::Auto => "auto",
    }
}

fn punch_model_to_str(punch_model: PunchModel) -> &'static str {
    match punch_model {
        PunchModel::All => "all",
        PunchModel::IPv4 => "ipv4",
        PunchModel::IPv6 => "ipv6",
        PunchModel::IPv4Udp => "ipv4-udp",
        PunchModel::IPv6Udp => "ipv6-udp",
    }
}

fn override_service_file_config(
    mut file_conf: config::FileConfig,
    matches: &Matches,
    program: &str,
    opts: &Options,
) -> anyhow::Result<config::FileConfig> {
    if let Some(group) = matches.opt_str("g").or_else(|| matches.opt_str("group")) {
        file_conf.group = group;
    }
    if let Some(device_id) = matches.opt_str("d") {
        file_conf.device_id = device_id;
    }
    if file_conf.device_id.is_empty() {
        file_conf.device_id = config::get_device_id();
    }
    if file_conf.device_id.is_empty() {
        print_usage(program, opts.clone());
        return Err(anyhow!("parameter -d not found ."));
    }
    if let Some(name) = matches.opt_str("n") {
        file_conf.name = name;
    }
    if let Some(server_address) = matches.opt_str("s") {
        file_conf.server_address = server_address;
    }
    if matches.opt_present("e") {
        file_conf.stun_server = matches.opt_strs("e");
    }
    if let Some(mtu) = matches.opt_str("u") {
        file_conf.mtu = Some(u32::from_str(&mtu).map_err(|e| {
            print_usage(program, opts.clone());
            println!();
            println!("'-u {}' {}", mtu, e);
            anyhow!("'-u {}' {}", mtu, e)
        })?);
    }
    if let Some(virtual_ip) = matches.opt_str("ip") {
        file_conf.ip = Some(parse_virtual_ip(&virtual_ip)?.to_string());
    }
    if let Some(punch_model) = matches.opt_str("punch") {
        let punch_model = PunchModel::from_str(&punch_model).map_err(|e| anyhow!("{}", e))?;
        file_conf.punch_model = punch_model_to_str(punch_model).to_string();
    }
    if let Some(use_channel) = matches.opt_str("use-channel") {
        let use_channel = UseChannelType::from_str(&use_channel).map_err(|e| anyhow!("{}", e))?;
        file_conf.use_channel = use_channel_to_str(use_channel).to_string();
    } else if matches.opt_present("relay") {
        file_conf.use_channel = use_channel_to_str(UseChannelType::Relay).to_string();
    }
    if let Some(ports) = matches.opt_str("ports") {
        file_conf.ports = Some(parse_ports(&ports));
    }
    if matches.opt_present("latency-first") {
        file_conf.latency_first = true;
    }
    if let Some(v) = matches
        .opt_get::<u64>("p2p-heartbeat-sec")
        .expect("--p2p-heartbeat-sec")
    {
        file_conf.p2p_heartbeat_interval_sec = v;
    }
    if let Some(v) = matches
        .opt_get::<u64>("p2p-route-idle-sec")
        .expect("--p2p-route-idle-sec")
    {
        file_conf.p2p_route_idle_timeout_sec = v;
    }
    if let Some(packet_loss) = matches
        .opt_get::<f64>("packet-loss")
        .expect("--packet-loss")
    {
        file_conf.packet_loss = Some(packet_loss);
    }
    if let Some(packet_delay) = matches
        .opt_get::<u32>("packet-delay")
        .expect("--packet-delay")
    {
        file_conf.packet_delay = packet_delay;
    }
    if let Some(device_name) = matches
        .opt_str("tun_name")
        .or_else(|| matches.opt_str("nic"))
    {
        file_conf.device_name = Some(device_name);
    }
    #[cfg(feature = "port_mapping")]
    if matches.opt_present("mapping") {
        file_conf.mapping = matches.opt_strs("mapping");
    }
    if let Some(compressor) = matches.opt_str("compressor") {
        Compressor::from_str(&compressor).map_err(|e| anyhow!("{}", e))?;
        file_conf.compressor = Some(compressor);
    }
    if matches.opt_present("disable-stats") {
        file_conf.disable_stats = true;
    }
    if let Some(local_dev) = matches.opt_str("local-dev") {
        file_conf.local_dev = Some(local_dev);
    }
    Ok(file_conf)
}

/// Initialize the logging backend.
///
/// Platform split:
/// - Linux: env_logger to stderr. systemd captures stderr into journald, so
///   `journalctl -u sdl-service` works and we do NOT double-write to a file.
/// - macOS / Windows: a log4rs RollingFileAppender writes to
///   `<install_dir>/log/sdl-service.log` (10MB x 5 archives), because launchd's
///   stdout/stderr redirection is plist-dependent and the Windows SCM does not
///   redirect a service's stdout/stderr at all.
///
/// An optional `log4rs.yaml` placed next to the binary (under `app_home()` /
/// the exe directory) is honored first on every platform as an advanced
/// override. `RUST_LOG` sets the level (default info) on non-Linux platforms
/// and is the env_logger level on Linux.
#[cfg(feature = "log")]
fn init_logging() {
    // Honor an explicit log4rs.yaml placed under app_home() (absolute path, so
    // it works even when the service CWD is not the install dir, e.g. Windows
    // services start with CWD = System32).
    #[cfg(unix)]
    if let Ok(path) = app_home().map(|path| path.join("log4rs.yaml")) {
        if let Ok(config) = crate::fs_access::read_private(&path) {
            // The root-owned directory and private file were checked before loading.
            if !config.is_empty() && log4rs::init_file(&path, Default::default()).is_ok() {
                return;
            }
        }
    }
    #[cfg(not(unix))]
    let yaml_path = match app_home() {
        Ok(p) => p.join("log4rs.yaml"),
        Err(_) => PathBuf::from("log4rs.yaml"),
    };
    #[cfg(not(unix))]
    if yaml_path.exists() {
        if log4rs::init_file(&yaml_path, Default::default()).is_ok() {
            return;
        }
    }

    #[cfg(target_os = "linux")]
    {
        // journald captures stderr; no file appender, no double-write.
        let _ = env_logger::builder().is_test(false).try_init();
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !init_file_logger() {
            // Fallback so logs are at least visible on stderr during manual runs.
            let _ = env_logger::builder().is_test(false).try_init();
        }
    }
}

#[cfg(all(feature = "log", not(target_os = "linux")))]
fn init_file_logger() -> bool {
    use log::LevelFilter;
    use log4rs::append::rolling_file::policy::compound::{
        roll::fixed_window::FixedWindowRoller, trigger::size::SizeTrigger, CompoundPolicy,
    };
    use log4rs::append::rolling_file::RollingFileAppender;
    use log4rs::config::{Appender, Config, Root};
    use log4rs::encode::pattern::PatternEncoder;

    // <install_dir>/log  (app_home() == <install_dir>/env)
    let log_dir = match app_home()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
    {
        Some(dir) => dir.join("log"),
        None => return false,
    };
    if std::fs::create_dir_all(&log_dir).is_err() {
        return false;
    }
    let log_path = log_dir.join("sdl-service.log");
    let archive_pattern = log_dir.join("sdl-service.log.{}");
    let archive_pattern = archive_pattern.to_string_lossy().into_owned();

    let trigger = SizeTrigger::new(10 * 1024 * 1024); // 10MB
    let roller = match FixedWindowRoller::builder()
        .base(0)
        .build(&archive_pattern, 5)
    {
        Ok(r) => r,
        Err(_) => return false,
    };
    let policy = CompoundPolicy::new(Box::new(trigger), Box::new(roller));

    let logfile = match RollingFileAppender::builder()
        .encoder(Box::new(PatternEncoder::new(
            "{d(%Y-%m-%d %H:%M:%S)} {l} {m}\n",
        )))
        .build(&log_path, Box::new(policy))
    {
        Ok(a) => a,
        Err(_) => return false,
    };

    let level = rust_log_level(LevelFilter::Info);
    let config = match Config::builder()
        .appender(Appender::builder().build("logfile", Box::new(logfile)))
        .build(Root::builder().appender("logfile").build(level))
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    log4rs::init_config(config).is_ok()
}

/// Parse RUST_LOG into a LevelFilter, defaulting to `default`. Only the simple
/// level form (info/debug/warn/error/trace/off) is honored; module=level syntax
/// falls back to the default.
#[cfg(all(feature = "log", not(target_os = "linux")))]
fn rust_log_level(default: log::LevelFilter) -> log::LevelFilter {
    use std::str::FromStr;
    let raw = match std::env::var("RUST_LOG") {
        Ok(v) => v,
        Err(_) => return default,
    };
    // Take the first comma-separated token's level part (after any `module=`).
    let token = raw.split(',').next().unwrap_or("").trim();
    let level_str = token.rsplit('=').next().unwrap_or("");
    log::LevelFilter::from_str(level_str).unwrap_or(default)
}

pub fn parse_args_config_from(
    args: Vec<String>,
) -> anyhow::Result<Option<(Config, config::FileConfig)>> {
    #[cfg(feature = "log")]
    {
        init_logging();
    }
    let program = args[0].clone();
    let mut opts = Options::new();
    opts.optopt("g", "group", "组网分组(FQDN)", "<group>");
    opts.optopt("n", "", "设备名称", "<name>");
    opts.optopt("d", "", "设备标识", "<id>");
    opts.optopt("s", "", "注册和中继服务器地址", "<server>");
    opts.optmulti("e", "", "stun服务器", "<stun-server>");
    opts.optopt("", "nic", "虚拟网卡名称", "<tun0>");
    opts.optopt("", "tun_name", "指定tun网卡名称", "<sdl-tun>");
    opts.optopt("u", "", "自定义mtu(默认为1380)", "<mtu>");
    opts.optopt("", "ip", "指定虚拟ip", "<ip>");
    opts.optflag("", "relay", "仅使用服务器转发");
    opts.optopt("", "par", "任务并行度(必须为正整数)", "<parallel>");
    opts.optopt("", "punch", "取值ipv4/ipv6", "<punch>");
    opts.optopt("", "ports", "监听的端口", "<port,port>");
    opts.optflag("", "latency-first", "优先延迟");
    opts.optopt("", "p2p-heartbeat-sec", "P2P心跳间隔秒数", "<sec>");
    opts.optopt(
        "",
        "p2p-route-idle-sec",
        "P2P直连路由 stale 维护及 peer 活动判定窗口秒数",
        "<sec>",
    );
    opts.optopt("", "use-channel", "使用通道 relay/p2p", "<use-channel>");
    opts.optopt("", "packet-loss", "丢包率", "<packet-loss>");
    opts.optopt("", "packet-delay", "延迟", "<packet-delay>");
    opts.optmulti("", "mapping", "mapping", "<mapping>");
    opts.optopt("f", "", "配置文件", "<conf>");
    opts.optopt("", "compressor", "压缩算法", "<lz4>");
    opts.optopt("", "local-dev", "指定本地ipv4网卡名称", "<NAME>");
    opts.optflag("", "disable-stats", "关闭流量统计");
    opts.optflag("h", "help", "帮助");
    let matches = match opts.parse(&args[1..]) {
        Ok(m) => m,
        Err(f) => {
            print_usage(&program, opts);
            return Err(anyhow::anyhow!("{}", f.to_string()));
        }
    };
    if matches.opt_present("h") {
        print_usage(&program, opts);
        return Ok(None);
    }
    if args.len() == 1 {
        if let Some(mut file_conf) = config::read_saved_file_config()? {
            restore_stale_exit_node_dns_before_config_build(&mut file_conf);
            let config = file_conf.clone().into_runtime_config()?;
            return Ok(Some((config, file_conf)));
        }
        let file_conf = default_service_file_config();
        let config = file_conf.clone().into_runtime_config()?;
        return Ok(Some((config, file_conf)));
    }

    let base_file_conf = load_service_file_config(matches.opt_str("f").as_deref())?;
    let mut file_conf = override_service_file_config(base_file_conf, &matches, &program, &opts)?;
    restore_stale_exit_node_dns_before_config_build(&mut file_conf);
    let config = file_conf.clone().into_runtime_config()?;
    let build_version = crate::build_version_string();
    println!("version {}", build_version);
    log::info!("version:{}", build_version);
    Ok(Some((config, file_conf)))
}

fn get_description(key: &str, language: &str) -> String {
    // 设置一个全局的映射来存储中英文对照
    let descriptions: HashMap<&str, (&str, &str)> = [
        ("-g <group>", ("使用相同的group(如 default.ms.net),就能组建一个局域网络", "Use the same group (for example default.ms.net) to form a local network")),
        ("-n <name>", ("给设备一个名字,便于区分不同设备,默认使用系统版本", "Give the device a name to distinguish it, defaults to system version")),
        ("-d <id>", ("设备唯一标识符,不使用--ip参数时,服务端凭此参数分配虚拟ip,注意不能重复", "Device unique identifier, used by the server to allocate virtual IP when --ip parameter is not used, must be unique")),
        ("-s <server>", ("注册和中继服务器地址,当前使用https://host[:port]/control", "Registration and relay server address, use https://host[:port]/control")),
        ("-e <stun-server>", ("stun服务器,用于探测NAT类型,可使用多个地址,如-e stun.miwifi.com -e turn.cloudflare.com", "STUN server for detecting NAT type, can specify multiple addresses, e.g., -e stun.miwifi.com -e turn.cloudflare.com")),
        ("-u <mtu>", ("自定义mtu(默认为1380)", "Customize MTU (default is 1380)")),
        ("-f <conf_file>", ("读取配置文件中的配置", "Read configuration from file")),
        ("--ip <ip>", ("指定虚拟ip,指定的ip不能和其他设备重复,必须有效并且在服务端所属网段下,默认情况由服务端分配", "Specify virtual IP, must be unique and valid within server subnet, by default allocated by server")),
        ("--punch <punch>", ("取值ipv4/ipv6/ipv4-udp/ipv6-udp/all,ipv4表示仅使用ipv4打洞", "Values ipv4/ipv6/ipv4-udp/ipv6-udp/all, ipv4 for IPv4 hole punching only")),
        ("--ports <port,port>", ("取值0~65535,指定本地监听的一组端口,默认监听29873,使用过多端口会增加网络负担", "Values 0~65535, specify a group of local listening ports, defaults to 29873, using many ports increases network load")),
        ("--latency-first", ("优先低延迟的通道,默认情况优先使用p2p通道", "Prioritize low-latency channels, defaults to prioritizing p2p channel")),
        ("--p2p-heartbeat-sec <sec>", ("P2P保活心跳间隔秒数,默认10秒", "P2P keepalive heartbeat interval in seconds, default 10s")),
        ("--p2p-route-idle-sec <sec>", ("P2P直连路由 stale 维护及 peer 活动判定窗口,默认30秒", "P2P direct-route stale maintenance and peer activity window in seconds, default 30s")),
        ("--use-channel <auto|p2p|relay>", ("使用通道 auto/p2p/relay,默认自动选择", "Use channel auto/p2p/relay, defaults to automatic selection")),
        ("--nic <tun0>", ("指定虚拟网卡名称, Windows 下对应 Wintun/TUN 名称", "Specify virtual network card name, on Windows this is the Wintun/TUN interface name")),
        ("--tun_name <sdl-tun>", ("指定tun网卡名称", "Specify TUN interface name")),
        ("--packet-loss <0>", ("模拟丢包,取值0~1之间的小数,程序会按设定的概率主动丢包,可用于模拟弱网", "Simulate packet loss, value between 0 and 1, program actively drops packets based on set probability, useful for simulating weak networks")),
        ("--packet-delay <0>", ("模拟延迟,正整数,单位毫秒,程序将根据设定值延迟发送数据包,可用于模拟弱网", "Simulate latency, integer, in milliseconds (ms). The program will delay sending packets according to the set value and can be used to simulate weak networks")),
        ("--mapping <mapping>", ("端口映射,例如 --mapping udp:0.0.0.0:80-domain:80 映射目标是本地路由能访问的设备", "Port mapping, e.g., --mapping udp:0.0.0.0:80-domain:80 maps to a device accessible by local routing")),
        ("--compressor-all <lz4>", ("启用压缩,可选值lz4/zstd<,level>,level为压缩级别,例如 --compressor lz4 或--compressor zstd,10", "Enable compression, options lz4/zstd<,level>, level is compression level, e.g., --compressor lz4 or --compressor zstd,10")),
        ("--compressor-lz4 <lz4>", ("启用压缩,可选值lz4,例如 --compressor lz4", "Enable compression, option lz4, e.g., --compressor lz4")),
        ("--compressor-zstd <zstd>", ("启用压缩,可选值zstd<,level>,level为压缩级别,例如 --compressor zstd,10", "Enable compression, options zstd<,level>, level is compression level, e.g., --compressor zstd,10")),
        ("--local-dev", ("本地出口网卡的名称", "name of local export network card")),
        ("--disable-stats", ("关闭流量统计", "Disable traffic statistics")),
        ("--list", ("后台运行时,查看其他设备列表", "View list of other devices when running in background")),
        ("--all", ("后台运行时,查看其他设备完整信息", "View complete information of other devices when running in background")),
        ("--status", ("后台运行时,查看当前设备状态", "View current device status when running in background")),
        ("--route", ("后台运行时,查看数据转发路径", "View data forwarding path when running in background")),
        ("--stop", ("停止后台运行", "Stop running in background"))
        // ... 其他选项
    ]
    .iter()
    .cloned()
    .collect();

    if let Some(&(zh, en)) = descriptions.get(key) {
        if language.starts_with("zh") {
            return zh.to_string(); // 返回 String 类型
        }
        // 默认返回英文
        return en.to_string(); // 返回 String 类型
    }
    // 如果没有找到对应的键，则返回空字符串
    String::new()
}

fn print_usage(program: &str, _opts: Options) {
    // 获取系统语言  Locale::user_default().unwrap_or_else(|_| Locale::default());
    let language = get_locale().unwrap_or_else(|| String::from("en-US"));
    println!("Usage: {} [options]", program);
    println!("version:{}", crate::build_version_string());
    println!("Options:");
    println!(
        "  -g, --group <group> {}",
        green(get_description("-g <group>", &language).to_string())
    );
    println!(
        "  -n <name>           {}",
        get_description("-n <name>", &language)
    );
    println!(
        "  -d <id>             {}",
        get_description("-d <id>", &language)
    );
    println!(
        "  -s <server>         {}",
        get_description("-s <server>", &language)
    );
    println!(
        "  -e <stun-server>    {}",
        get_description("-e <stun-server>", &language)
    );

    println!(
        "  -u <mtu>            {}",
        get_description("-u <mtu>", &language)
    );
    #[cfg(feature = "file_config")]
    println!(
        "  -f <conf_file>      {}",
        get_description("-f <conf_file>", &language)
    );

    println!(
        "  --ip <ip>           {}",
        get_description("--ip <ip>", &language)
    );
    println!(
        "  --punch <punch>     {}",
        get_description("--punch <punch>", &language)
    );
    println!(
        "  --ports <port,port> {}",
        get_description("--ports <port,port>", &language)
    );
    println!(
        "  --latency-first     {}",
        get_description("--first-latency", &language)
    );
    println!(
        "  --p2p-heartbeat-sec <sec> {}",
        get_description("--p2p-heartbeat-sec <sec>", &language)
    );
    println!(
        "  --p2p-route-idle-sec <sec> {}",
        get_description("--p2p-route-idle-sec <sec>", &language)
    );
    println!(
        "  --use-channel <p2p> {}",
        get_description("--use-channel <p2p>", &language)
    );
    println!(
        "  --nic <tun0>        {}",
        get_description("--nic <tun0>", &language)
    );
    println!(
        "  --tun_name <sdl-tun> {}",
        get_description("--tun_name <sdl-tun>", &language)
    );
    println!(
        "  --packet-loss <0>   {}",
        get_description("--packet-loss <0>", &language)
    );
    println!(
        "  --packet-delay <0>  {}",
        get_description("--packet-delay <0>", &language)
    );
    #[cfg(feature = "port_mapping")]
    println!(
        "  --mapping <mapping> {}",
        get_description("--mapping <mapping>", &language)
    );

    #[cfg(all(feature = "lz4", feature = "zstd"))]
    println!(
        "  --compressor <lz4>  {}",
        get_description("--compressor-all <lz4>", &language)
    );
    #[cfg(feature = "lz4")]
    #[cfg(not(feature = "zstd"))]
    println!(
        "  --compressor <lz4>  {}",
        get_description("--compressor-lz4 <lz4>", &language)
    );
    #[cfg(feature = "zstd")]
    #[cfg(not(feature = "lz4"))]
    println!(
        "  --compressor <zstd> {}",
        get_description("--compressor-zstd <zstd>", &language)
    );

    println!(
        "  --local-dev <NAME>  {}",
        get_description("--local-dev", &language)
    );
    println!(
        "  --disable-stats     {}",
        get_description("--disable-stats", &language)
    );
    println!();
    #[cfg(feature = "command")]
    {
        println!(
            "  --list              {}",
            yellow(get_description("--list", &language).to_string())
        );
        println!(
            "  --all               {}",
            yellow(get_description("--all", &language).to_string())
        );
        println!(
            "  --status            {}",
            yellow(get_description("--status", &language).to_string())
        );
        println!(
            "  --route             {}",
            yellow(get_description("--route", &language).to_string())
        );
        println!(
            "  --stop              {}",
            yellow(get_description("--stop", &language).to_string())
        );
    }
    println!("  -h, --help          display help information(显示帮助信息)");
}

#[cfg(test)]
mod tests {
    use super::{executable_root_from, parse_args_config_from};
    use crate::config::{DEFAULT_SERVICE_GROUP, DEFAULT_SERVICE_SERVER};
    use std::fs;

    fn write_temp_config(contents: &str, suffix: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "sdl-cli-args-{}-{}.yaml",
            std::process::id(),
            suffix
        ));
        fs::write(&path, contents).expect("write temp config");
        path
    }

    #[test]
    fn parse_args_uses_default_service_config_without_args() {
        let result = parse_args_config_from(vec!["sdl-service".to_string()])
            .expect("parse args should succeed")
            .expect("default config should be returned");

        let (config, _) = result;
        assert_eq!(config.token, DEFAULT_SERVICE_GROUP);
        assert_eq!(config.server_address_str, DEFAULT_SERVICE_SERVER);
    }

    #[test]
    fn parse_args_service_allows_ports_without_group() {
        let result = parse_args_config_from(vec![
            "sdl-service".to_string(),
            "--ports".to_string(),
            "41642".to_string(),
        ])
        .expect("parse args should succeed")
        .expect("config should be returned");

        let (config, _) = result;
        assert_eq!(config.ports, Some(vec![41642]));
    }

    #[test]
    fn parse_args_service_overrides_file_config() {
        let path = write_temp_config(
            r#"
group: test.ms.net
device_id: dev-1
name: test-node
server_address: https://control.middlescale.net/control
ports: [30001]
"#,
            "override-file",
        );
        let result = parse_args_config_from(vec![
            "sdl-service".to_string(),
            "-f".to_string(),
            path.to_str().unwrap().to_string(),
            "--ports".to_string(),
            "41642".to_string(),
        ])
        .expect("parse args should succeed")
        .expect("config should be returned");

        let (config, _) = result;
        assert_eq!(config.token, "test.ms.net");
        assert_eq!(
            config.server_address_str,
            "https://control.middlescale.net/control"
        );
        assert_eq!(config.ports, Some(vec![41642]));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn parse_args_service_rejects_removed_model_flag() {
        let err = parse_args_config_from(vec![
            "sdl-service".to_string(),
            "--model".to_string(),
            "aes_gcm".to_string(),
        ])
        .expect_err("--model should be rejected");

        assert!(err.to_string().contains("Unrecognized option: 'model'"));
    }

    #[test]
    fn parse_args_service_accepts_tun_name() {
        let result = parse_args_config_from(vec![
            "sdl-service".to_string(),
            "--tun_name".to_string(),
            "my-sdl-tun".to_string(),
        ])
        .expect("parse args should succeed")
        .expect("config should be returned");

        let (config, saved) = result;
        assert_eq!(config.device_name.as_deref(), Some("my-sdl-tun"));
        assert_eq!(saved.device_name.as_deref(), Some("my-sdl-tun"));
    }

    #[cfg(unix)]
    #[test]
    fn executable_root_from_resolves_symlink_parent() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let base = std::env::temp_dir().join(format!(
            "sdl-cli-app-home-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system time")
                .as_nanos()
        ));
        let real_dir = base.join("opt").join("sdl");
        let link_dir = base.join("usr").join("local").join("bin");
        fs::create_dir_all(&real_dir).expect("create real dir");
        fs::create_dir_all(&link_dir).expect("create link dir");
        let real_exe = real_dir.join("sdl");
        fs::write(&real_exe, b"").expect("create real exe");
        let link_exe = link_dir.join("sdl");
        symlink(&real_exe, &link_exe).expect("create symlink");

        let root = executable_root_from(link_exe);
        let expected_root = fs::canonicalize(&real_dir).expect("canonicalize real dir");

        assert_eq!(root, expected_root);

        let _ = fs::remove_dir_all(base);
    }
}

fn green(str: String) -> impl std::fmt::Display {
    style(str).green()
}

#[cfg(feature = "command")]
fn yellow(str: String) -> impl std::fmt::Display {
    style(str).yellow()
}
