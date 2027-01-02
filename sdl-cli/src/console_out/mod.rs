use console::{style, Style};

use crate::command::entity::{
    DeviceItem, ExitNodeItem, GatewayItem, Info, RouteItem, TrafficSummary,
};

pub mod table;

fn gateway_grant_state_rank(state: &str) -> u8 {
    match state {
        "active" => 1,
        "needs-refresh" => 0,
        _ => 0,
    }
}

pub fn console_info(status: Info) {
    println!("Name: {}", style(status.name).green());
    if !status.runtime_name.is_empty() {
        if status.restart_required {
            println!(
                "Runtime name: {}",
                style(format!("{} (restart required)", status.runtime_name)).yellow()
            );
        } else {
            println!("Runtime name: {}", style(status.runtime_name).green());
        }
    }
    let runtime_status = if status.runtime_status.eq_ignore_ascii_case("running") {
        style(status.runtime_status.clone()).green()
    } else if status.runtime_status.eq_ignore_ascii_case("starting")
        || status.runtime_status.eq_ignore_ascii_case("suspended")
    {
        style(status.runtime_status.clone()).yellow()
    } else {
        style(status.runtime_status.clone()).red()
    };
    println!("Runtime: {}", runtime_status);
    println!("Virtual ip: {}", style(status.virtual_ip).green());
    println!("Virtual gateway: {}", style(status.virtual_gateway).green());
    if status
        .gateway_session_status
        .eq_ignore_ascii_case("connected")
    {
        println!(
            "Gateway session: {}",
            style(status.gateway_session_status).green()
        );
    } else if status
        .gateway_session_status
        .eq_ignore_ascii_case("reauth-required")
    {
        println!(
            "Gateway session: {}",
            style(status.gateway_session_status).yellow()
        );
    } else {
        println!(
            "Gateway session: {}",
            style(status.gateway_session_status).red()
        );
    }
    if let Some(detail) = &status.gateway_auth_status_detail {
        println!("Gateway error: {}", style(detail).red());
    } else if let Some(error) = &status.gateway_last_error {
        println!("Gateway error: {}", style(error).red());
    }
    if !status.gateway_endpoint.is_empty() {
        println!(
            "Gateway endpoint: {}",
            style(status.gateway_endpoint).green()
        );
    }
    if !status.gateway_grant_state.is_empty() {
        let grant_style = if status.gateway_grant_state == "active" {
            style(status.gateway_grant_state.clone()).green()
        } else {
            style(status.gateway_grant_state.clone()).yellow()
        };
        println!("Gateway grant: {}", grant_style);
    }
    if !status.gateway_channel.is_empty() {
        println!("Gateway channel: {}", style(status.gateway_channel).green());
    }
    println!("Virtual netmask: {}", style(status.virtual_netmask).green());
    match status.control_connection_state.as_deref() {
        Some("dormant") => {
            println!(
                "Control session: {}",
                style("Dormant (on_demand)").green()
            );
        }
        Some("reconnecting") => {
            println!("Control session: {}", style("Reconnecting").yellow());
        }
        _ if status.connect_status.eq_ignore_ascii_case("Connected") => {
            println!("Control session: {}", style(status.connect_status).green());
        }
        _ => {
            println!("Control session: {}", style(status.connect_status).red());
        }
    }
    print_clock_status(
        status.clock_status.as_deref(),
        status.clock_offset_ms,
        status.clock_source.as_deref(),
    );
    if status
        .data_plane_status
        .eq_ignore_ascii_case("gateway-available")
        || status
            .data_plane_status
            .eq_ignore_ascii_case("p2p-available")
    {
        println!("Data plane: {}", style(status.data_plane_status).green());
    } else {
        println!("Data plane: {}", style(status.data_plane_status).yellow());
    }

    let auth_style = if status.auth_status.eq_ignore_ascii_case("authenticated") {
        style(status.auth_status.clone()).green()
    } else if status.auth_status.eq_ignore_ascii_case("unknown") {
        style(status.auth_status.clone()).yellow()
    } else {
        style(status.auth_status.clone()).red()
    };
    println!("Authentication: {}", auth_style);
    if let Some(auth_detail) = &status.auth_detail {
        println!("Authentication detail: {}", style(auth_detail).yellow());
    }
    println!("NAT type: {}", style(status.nat_type).green());
    println!("Channel policy: {}", style(status.channel_policy).green());
    if let Some(last_error) = &status.last_error {
        println!("Last error: {}", style(last_error).red());
    }
    println!(
        "UDP listen (local): {}",
        style(status.udp_listen_addr.join(", ")).green()
    );
    if !status.public_udp_endpoints.is_empty() {
        println!(
            "Public UDP endpoints (STUN): {}",
            style(status.public_udp_endpoints.join(", ")).green()
        );
    } else {
        println!("Public ips: {}", style(status.public_ips).green());
    }
    println!("Local addr: {}", style(status.local_addr).green());
    println!("IPv6: {}", style(status.ipv6_addr).green());

    if !status.port_mapping_list.is_empty() {
        println!("------------------------------------------");
        println!("Port mapping {}", status.port_mapping_list.len());
        for (is_tcp, addr, dest) in status.port_mapping_list {
            if is_tcp {
                println!("  TCP: {} -> {}", addr, dest)
            } else {
                println!("  UDP: {} -> {}", addr, dest)
            }
        }
    }
}

fn convert(num: u64) -> String {
    let gigabytes = num / (1024 * 1024 * 1024);
    let remaining_bytes = num % (1024 * 1024 * 1024);
    let megabytes = remaining_bytes / (1024 * 1024);
    let remaining_bytes = remaining_bytes % (1024 * 1024);
    let kilobytes = remaining_bytes / 1024;
    let remaining_bytes = remaining_bytes % 1024;
    let mut s = String::new();
    if gigabytes > 0 {
        s.push_str(&format!("{} GB ", gigabytes));
    }
    if megabytes > 0 {
        s.push_str(&format!("{} MB ", megabytes));
    }
    if kilobytes > 0 {
        s.push_str(&format!("{} KB ", kilobytes));
    }
    if remaining_bytes > 0 {
        s.push_str(&format!("{} bytes", remaining_bytes));
    }
    if s.is_empty() {
        "0 bytes".to_string()
    } else {
        s
    }
}

fn convert_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", convert(bytes_per_sec))
}

fn convert_connection_speed(bytes_per_sec: u64) -> String {
    if bytes_per_sec == 0 {
        return "-".to_string();
    }
    let bits_per_sec = bytes_per_sec.saturating_mul(8);
    if bits_per_sec >= 1_000_000 {
        format!("{:.2} Mbps", bits_per_sec as f64 / 1_000_000.0)
    } else if bits_per_sec >= 1_000 {
        format!("{:.0} Kbps", bits_per_sec as f64 / 1_000.0)
    } else {
        format!("{} bps", bits_per_sec)
    }
}

fn connection_speed(up_bytes_per_sec: u64, down_bytes_per_sec: u64) -> String {
    convert_connection_speed(up_bytes_per_sec.max(down_bytes_per_sec))
}

pub fn console_route_table(mut list: Vec<RouteItem>) {
    if list.is_empty() {
        println!("No route found");
        return;
    }
    list.sort_by(|t1, t2| t1.destination.cmp(&t2.destination));
    let mut out_list = Vec::with_capacity(list.len());

    out_list.push(vec![
        ("Name".to_string(), Style::new()),
        ("Destination".to_string(), Style::new()),
        ("Next Hop".to_string(), Style::new()),
        ("Metric".to_string(), Style::new()),
        ("Rt".to_string(), Style::new()),
        ("Interface".to_string(), Style::new()),
        ("Path".to_string(), Style::new()),
        ("Active".to_string(), Style::new()),
    ]);
    for item in list {
        let path_col = item.path_class.unwrap_or_else(|| "-".to_string());
        let active_col = match item.active {
            Some(true) => "yes".to_string(),
            Some(false) => String::new(),
            None => "-".to_string(),
        };
        let style = if item.active == Some(true) {
            Style::new().green()
        } else {
            Style::new().color256(102)
        };
        out_list.push(vec![
            (item.name, style.clone()),
            (item.destination, style.clone()),
            (item.next_hop, style.clone()),
            (item.metric, style.clone()),
            (item.rt, style.clone()),
            (item.interface, style.clone()),
            (path_col, style.clone()),
            (active_col, style),
        ]);
    }

    table::println_table(out_list)
}

pub fn console_gateway(mut list: Vec<GatewayItem>) {
    if list.is_empty() {
        println!("No gateway candidates found");
        return;
    }
    list.sort_by_key(|item| {
        (
            !item.active,
            item.status != "connected",
            std::cmp::Reverse(gateway_grant_state_rank(&item.grant_state)),
            item.rt_ms.parse::<i64>().unwrap_or(i64::MAX),
            item.gateway_id.clone(),
        )
    });
    let mut out_list = Vec::with_capacity(list.len() + 1);
    out_list.push(vec![
        ("Gateway".to_string(), Style::new()),
        ("Endpoint".to_string(), Style::new()),
        ("Channel".to_string(), Style::new()),
        ("Status".to_string(), Style::new()),
        ("Grant".to_string(), Style::new()),
        ("Error".to_string(), Style::new()),
        ("Rt(ms)".to_string(), Style::new()),
        ("Speed".to_string(), Style::new()),
        ("Active".to_string(), Style::new()),
    ]);
    for item in list {
        let style = if item.active {
            Style::new().green()
        } else if item.status == "connected" {
            Style::new().yellow()
        } else {
            Style::new().color256(102)
        };
        out_list.push(vec![
            (item.gateway_id, style.clone()),
            (item.endpoint, style.clone()),
            (item.channel, style.clone()),
            (item.status, style.clone()),
            (item.grant_state, style.clone()),
            (
                item.last_error
                    .map(|error| {
                        if item.error_count > 1 {
                            format!("{error} ({})", item.error_count)
                        } else {
                            error
                        }
                    })
                    .unwrap_or_else(|| "-".to_string()),
                style.clone(),
            ),
            (
                if item.rt_ms.is_empty() {
                    "-".to_string()
                } else {
                    item.rt_ms
                },
                style.clone(),
            ),
            (
                connection_speed(item.up_connection_speed, item.down_connection_speed),
                style.clone(),
            ),
            (
                if item.active {
                    "yes".to_string()
                } else {
                    "".to_string()
                },
                style,
            ),
        ]);
    }
    table::println_table(out_list)
}

pub fn console_exit_node_list(mut list: Vec<ExitNodeItem>) {
    if list.is_empty() {
        println!("No usable exit nodes found");
        return;
    }
    list.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.virtual_ip.cmp(&b.virtual_ip))
            .then_with(|| a.device_id.cmp(&b.device_id))
    });
    let mut out_list = Vec::with_capacity(list.len() + 1);
    out_list.push(vec![
        ("Name".to_string(), Style::new()),
        ("Virtual Ip".to_string(), Style::new()),
        ("Device ID".to_string(), Style::new()),
        ("Status".to_string(), Style::new()),
    ]);
    for item in list {
        out_list.push(vec![
            (item.name, Style::new().green()),
            (item.virtual_ip, Style::new().green()),
            (item.device_id, Style::new().green()),
            (item.status, Style::new().green()),
        ]);
    }
    table::println_table(out_list)
}

fn device_status_sort_rank(status: &str) -> u8 {
    match status {
        "Online" => 0,
        "Unknown" => 1,
        "Offline" => 2,
        _ => 3,
    }
}

fn compare_virtual_ip(a: &str, b: &str) -> std::cmp::Ordering {
    match (
        a.parse::<std::net::Ipv4Addr>(),
        b.parse::<std::net::Ipv4Addr>(),
    ) {
        (Ok(ip_a), Ok(ip_b)) => ip_a.cmp(&ip_b),
        _ => a.cmp(b),
    }
}

fn sort_device_list(list: &mut [DeviceItem]) {
    list.sort_by(|t1, t2| {
        let rank1 = device_status_sort_rank(&t1.status);
        let rank2 = device_status_sort_rank(&t2.status);
        if rank1 != rank2 {
            return rank1.cmp(&rank2);
        }
        if t1.status != "Online" {
            let age_ord = match (t1.last_seen_age_secs, t2.last_seen_age_secs) {
                (Some(a), Some(b)) => a.cmp(&b),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            };
            if age_ord != std::cmp::Ordering::Equal {
                return age_ord;
            }
        }
        compare_virtual_ip(&t1.virtual_ip, &t2.virtual_ip)
    });
}

fn format_last_seen(age_secs: Option<u64>) -> String {
    match age_secs {
        None => "-".to_string(),
        Some(s) if s < 5 => "just now".to_string(),
        Some(s) if s < 60 => format!("{s}s ago"),
        Some(s) if s < 3_600 => format!("{}m ago", s / 60),
        Some(s) if s < 86_400 => format!("{}h ago", s / 3_600),
        Some(s) => format!("{}d ago", s / 86_400),
    }
}

pub fn console_device_list(mut list: Vec<DeviceItem>) {
    if list.is_empty() {
        println!("No other devices found");
        return;
    }
    sort_device_list(&mut list);
    let mut out_list = Vec::with_capacity(list.len() + 1);
    //表头
    out_list.push(vec![
        ("Name".to_string(), Style::new()),
        ("Virtual Ip".to_string(), Style::new()),
        ("Status".to_string(), Style::new()),
        ("Last Seen".to_string(), Style::new()),
        ("P2P/Relay".to_string(), Style::new()),
        ("Rt".to_string(), Style::new()),
        ("Speed".to_string(), Style::new()),
    ]);
    for item in list {
        let name = item.name;
        let last_seen = format_last_seen(item.last_seen_age_secs);
        if &item.status == "Online" {
            if item.nat_traversal_type == "idle" {
                out_list.push(vec![
                    (name, Style::new().green()),
                    (item.virtual_ip, Style::new().green()),
                    (item.status, Style::new().green()),
                    (last_seen, Style::new().green()),
                    (item.nat_traversal_type, Style::new().color256(102)),
                    (item.rt, Style::new().color256(102)),
                    (
                        connection_speed(item.up_connection_speed, item.down_connection_speed),
                        Style::new().color256(102),
                    ),
                ]);
            } else if item.nat_traversal_type.contains("p2p") {
                out_list.push(vec![
                    (name, Style::new().green()),
                    (item.virtual_ip, Style::new().green()),
                    (item.status, Style::new().green()),
                    (last_seen, Style::new().green()),
                    (item.nat_traversal_type, Style::new().green()),
                    (item.rt, Style::new().green()),
                    (
                        connection_speed(item.up_connection_speed, item.down_connection_speed),
                        Style::new().green(),
                    ),
                ]);
            } else {
                out_list.push(vec![
                    (name, Style::new().yellow()),
                    (item.virtual_ip, Style::new().yellow()),
                    (item.status, Style::new().yellow()),
                    (last_seen, Style::new().yellow()),
                    (item.nat_traversal_type, Style::new().yellow()),
                    (item.rt, Style::new().yellow()),
                    (
                        connection_speed(item.up_connection_speed, item.down_connection_speed),
                        Style::new().yellow(),
                    ),
                ]);
            }
        } else {
            out_list.push(vec![
                (name, Style::new().color256(102)),
                (item.virtual_ip, Style::new().color256(102)),
                (item.status, Style::new().color256(102)),
                (last_seen, Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
            ]);
        }
    }
    table::println_table(out_list)
}

pub fn console_device_list_all(mut list: Vec<DeviceItem>) {
    if list.is_empty() {
        println!("No other devices found");
        return;
    }
    sort_device_list(&mut list);
    let mut out_list = Vec::with_capacity(list.len() + 1);
    //表头
    out_list.push(vec![
        ("Name".to_string(), Style::new()),
        ("Virtual Ip".to_string(), Style::new()),
        ("Status".to_string(), Style::new()),
        ("Last Seen".to_string(), Style::new()),
        ("P2P/Relay".to_string(), Style::new()),
        ("Rt".to_string(), Style::new()),
        ("Speed".to_string(), Style::new()),
        ("NAT Type".to_string(), Style::new()),
        ("Public Ips".to_string(), Style::new()),
        ("Local Ip".to_string(), Style::new()),
        ("IPv6".to_string(), Style::new()),
    ]);
    for item in list {
        let last_seen = format_last_seen(item.last_seen_age_secs);
        if &item.status == "Online" {
            if item.nat_traversal_type == "idle" {
                out_list.push(vec![
                    (item.name, Style::new().green()),
                    (item.virtual_ip, Style::new().green()),
                    (item.status, Style::new().green()),
                    (last_seen, Style::new().green()),
                    (item.nat_traversal_type, Style::new().color256(102)),
                    (item.rt, Style::new().color256(102)),
                    (
                        connection_speed(item.up_connection_speed, item.down_connection_speed),
                        Style::new().color256(102),
                    ),
                    (item.nat_type, Style::new().color256(102)),
                    (item.public_ips, Style::new().color256(102)),
                    (item.local_ip, Style::new().color256(102)),
                    (item.ipv6, Style::new().color256(102)),
                ]);
            } else if item.nat_traversal_type.contains("p2p") {
                out_list.push(vec![
                    (item.name, Style::new().green()),
                    (item.virtual_ip, Style::new().green()),
                    (item.status, Style::new().green()),
                    (last_seen, Style::new().green()),
                    (item.nat_traversal_type, Style::new().green()),
                    (item.rt, Style::new().green()),
                    (
                        connection_speed(item.up_connection_speed, item.down_connection_speed),
                        Style::new().green(),
                    ),
                    (item.nat_type, Style::new().green()),
                    (item.public_ips, Style::new().green()),
                    (item.local_ip, Style::new().green()),
                    (item.ipv6, Style::new().green()),
                ]);
            } else {
                out_list.push(vec![
                    (item.name, Style::new().yellow()),
                    (item.virtual_ip, Style::new().yellow()),
                    (item.status, Style::new().yellow()),
                    (last_seen, Style::new().yellow()),
                    (item.nat_traversal_type, Style::new().yellow()),
                    (item.rt, Style::new().yellow()),
                    (
                        connection_speed(item.up_connection_speed, item.down_connection_speed),
                        Style::new().yellow(),
                    ),
                    (item.nat_type, Style::new().yellow()),
                    (item.public_ips, Style::new().yellow()),
                    (item.local_ip, Style::new().yellow()),
                    (item.ipv6, Style::new().yellow()),
                ]);
            }
        } else {
            out_list.push(vec![
                (item.name, Style::new().color256(102)),
                (item.virtual_ip, Style::new().color256(102)),
                (item.status, Style::new().color256(102)),
                (last_seen, Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
                ("".to_string(), Style::new().color256(102)),
            ]);
        }
    }
    table::println_table(out_list)
}

pub fn console_traffic(mut summary: TrafficSummary) {
    if summary.disable_stats {
        println!("Traffic stats disabled");
        return;
    }
    if summary.peer_items.is_empty() && summary.transport_items.is_empty() {
        println!("No traffic data");
        return;
    }
    summary
        .peer_items
        .sort_by(|a, b| a.virtual_ip.cmp(&b.virtual_ip));
    println!("Peer traffic");
    let mut peer_list = Vec::with_capacity(summary.peer_items.len() + 2);
    peer_list.push(vec![
        ("Name".to_string(), Style::new()),
        ("Virtual Ip".to_string(), Style::new()),
        ("Status".to_string(), Style::new()),
        ("Up".to_string(), Style::new()),
        ("Down".to_string(), Style::new()),
        ("Up/s".to_string(), Style::new()),
        ("Down/s".to_string(), Style::new()),
    ]);
    for item in summary.peer_items {
        peer_list.push(vec![
            (item.name, Style::new().green()),
            (item.virtual_ip, Style::new().green()),
            (item.status, Style::new().green()),
            (convert(item.up_total), Style::new().green()),
            (convert(item.down_total), Style::new().green()),
            (convert_rate(item.up_rate), Style::new().green()),
            (convert_rate(item.down_rate), Style::new().green()),
        ]);
    }
    peer_list.push(vec![
        ("total".to_string(), Style::new().yellow()),
        ("".to_string(), Style::new().yellow()),
        ("".to_string(), Style::new().yellow()),
        (convert(summary.peer_up_total), Style::new().yellow()),
        (convert(summary.peer_down_total), Style::new().yellow()),
        ("".to_string(), Style::new().yellow()),
        ("".to_string(), Style::new().yellow()),
    ]);
    table::println_table(peer_list);

    println!();
    println!("Transport traffic");
    summary
        .transport_items
        .sort_by(|a, b| a.remote_ip.cmp(&b.remote_ip));
    let mut transport_list = Vec::with_capacity(summary.transport_items.len() + 2);
    transport_list.push(vec![
        ("Remote Ip".to_string(), Style::new()),
        ("Up".to_string(), Style::new()),
        ("Down".to_string(), Style::new()),
        ("Up/s".to_string(), Style::new()),
        ("Down/s".to_string(), Style::new()),
    ]);
    for item in summary.transport_items {
        transport_list.push(vec![
            (item.remote_ip, Style::new().green()),
            (convert(item.up_total), Style::new().green()),
            (convert(item.down_total), Style::new().green()),
            (convert_rate(item.up_rate), Style::new().green()),
            (convert_rate(item.down_rate), Style::new().green()),
        ]);
    }
    transport_list.push(vec![
        ("total".to_string(), Style::new().yellow()),
        (convert(summary.transport_up_total), Style::new().yellow()),
        (convert(summary.transport_down_total), Style::new().yellow()),
        ("".to_string(), Style::new().yellow()),
        ("".to_string(), Style::new().yellow()),
    ]);
    table::println_table(transport_list)
}

pub(crate) fn format_clock_status_lines(
    clock_status: Option<&str>,
    clock_offset_ms: Option<i64>,
    clock_source: Option<&str>,
) -> Vec<String> {
    let Some(clock_status) = clock_status else {
        return Vec::new();
    };
    if clock_status.eq_ignore_ascii_case("normal") {
        return Vec::new();
    }
    let offset_secs = clock_offset_ms.unwrap_or(0) / 1_000;
    let source = clock_source.unwrap_or("system");
    vec![
        format!("Clock status: {clock_status}"),
        format!("Clock offset: {:+}s", offset_secs),
        format!("Clock source: {source}"),
    ]
}

fn print_clock_status(
    clock_status: Option<&str>,
    clock_offset_ms: Option<i64>,
    clock_source: Option<&str>,
) {
    let lines = format_clock_status_lines(clock_status, clock_offset_ms, clock_source);
    if lines.is_empty() {
        return;
    }
    let is_untrusted = clock_status.is_some_and(|s| s.eq_ignore_ascii_case("untrusted"));
    for line in lines {
        if let Some((label, value)) = line.split_once(": ") {
            if is_untrusted {
                println!("{label}: {}", style(value).red());
            } else {
                println!("{label}: {}", style(value).yellow());
            }
        } else {
            println!("{line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_status_output_hidden_when_normal_and_shown_when_adjusted_or_untrusted() {
        assert!(format_clock_status_lines(Some("normal"), Some(12_000), Some("control")).is_empty());
        assert!(format_clock_status_lines(None, None, None).is_empty());

        assert_eq!(
            format_clock_status_lines(Some("adjusted"), Some(183_000), Some("control")),
            vec![
                "Clock status: adjusted",
                "Clock offset: +183s",
                "Clock source: control",
            ]
        );

        assert_eq!(
            format_clock_status_lines(Some("adjusted"), Some(-600_000), Some("control")),
            vec![
                "Clock status: adjusted",
                "Clock offset: -600s",
                "Clock source: control",
            ]
        );

        assert_eq!(
            format_clock_status_lines(Some("untrusted"), Some(0), Some("system")),
            vec![
                "Clock status: untrusted",
                "Clock offset: +0s",
                "Clock source: system",
            ]
        );
    }

    #[test]
    fn format_last_seen_covers_never_and_relative_units() {
        assert_eq!(format_last_seen(None), "-");
        assert_eq!(format_last_seen(Some(0)), "just now");
        assert_eq!(format_last_seen(Some(4)), "just now");
        assert_eq!(format_last_seen(Some(5)), "5s ago");
        assert_eq!(format_last_seen(Some(59)), "59s ago");
        assert_eq!(format_last_seen(Some(60)), "1m ago");
        assert_eq!(format_last_seen(Some(3_599)), "59m ago");
        assert_eq!(format_last_seen(Some(3_600)), "1h ago");
        assert_eq!(format_last_seen(Some(86_399)), "23h ago");
        assert_eq!(format_last_seen(Some(86_400)), "1d ago");
        assert_eq!(format_last_seen(Some(259_200)), "3d ago");
    }

    #[test]
    fn sort_device_list_orders_online_then_unknown_by_recency_then_offline() {
        let mk = |name: &str, ip: &str, status: &str, age: Option<u64>| DeviceItem {
            name: name.to_string(),
            virtual_ip: ip.to_string(),
            nat_type: String::new(),
            public_ips: String::new(),
            local_ip: String::new(),
            ipv6: String::new(),
            nat_traversal_type: String::new(),
            last_path: String::new(),
            rendezvous_status: String::new(),
            rt: String::new(),
            up_rate: 0,
            down_rate: 0,
            up_connection_speed: 0,
            down_connection_speed: 0,
            last_relay_receive_unix_ms: 0,
            last_relay_probe_unix_ms: 0,
            relay_probe_failures: 0,
            last_seen_age_secs: age,
            last_seen_unix_ms: None,
            status: status.to_string(),
        };

        let mut list = vec![
            mk("offline-never", "10.26.0.8", "Offline", None),
            mk("unknown-never", "10.26.0.7", "Unknown", None),
            mk("online-10", "10.26.0.10", "Online", Some(1)),
            mk("unknown-old", "10.26.0.6", "Unknown", Some(600)),
            mk("offline-recent", "10.26.0.5", "Offline", Some(120)),
            mk("online-2", "10.26.0.2", "Online", Some(20)),
            mk("unknown-recent", "10.26.0.4", "Unknown", Some(90)),
        ];
        sort_device_list(&mut list);
        let names: Vec<&str> = list.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "online-2",
                "online-10",
                "unknown-recent",
                "unknown-old",
                "unknown-never",
                "offline-recent",
                "offline-never",
            ]
        );
    }
}
