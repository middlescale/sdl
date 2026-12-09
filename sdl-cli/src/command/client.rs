use serde::de::DeserializeOwned;
use std::io;

use crate::command::entity::{
    DeviceItem, ExitNodeItem, ExitNodeStatus, GatewayItem, Info, RouteItem, TrafficSummary,
};
use crate::command::ipc;

pub struct CommandClient;

impl CommandClient {
    pub fn new() -> io::Result<Self> {
        Ok(Self)
    }
}

impl CommandClient {
    pub fn up(&mut self) -> io::Result<String> {
        self.send_string_cmd(b"up")
    }
    pub fn resume(&mut self) -> io::Result<String> {
        self.send_string_cmd(b"resume")
    }
    pub fn list(&mut self) -> io::Result<Vec<DeviceItem>> {
        self.send_cmd(b"list")
    }
    pub fn route(&mut self) -> io::Result<Vec<RouteItem>> {
        self.send_cmd(b"route")
    }
    pub fn status(&mut self) -> io::Result<Info> {
        self.send_cmd(b"status")
    }
    pub fn info(&mut self) -> io::Result<Info> {
        self.send_cmd(b"info")
    }
    pub fn gateway(&mut self) -> io::Result<Vec<GatewayItem>> {
        self.send_cmd(b"gateway")
    }
    pub fn gateway_set(&mut self, gateway: &str) -> io::Result<String> {
        let cmd = format!("gateway_set:{}", gateway.trim());
        self.send_string_cmd(cmd.as_bytes())
    }
    pub fn exit_node_status(&mut self) -> io::Result<ExitNodeStatus> {
        self.send_cmd(b"exit_node:status")
    }
    pub fn exit_node_list(&mut self) -> io::Result<Vec<ExitNodeItem>> {
        self.send_cmd(b"exit_node:list")
    }
    pub fn exit_node_enable(
        &mut self,
        egress_interface: &str,
        tun_name: Option<&str>,
    ) -> io::Result<String> {
        let cmd = serde_json::json!({
            "egress_interface": egress_interface,
            "tun_name": tun_name,
        });
        let cmd = format!("exit_node:enable:{}", serde_json::to_string(&cmd).unwrap());
        self.send_string_cmd(cmd.as_bytes())
    }
    pub fn exit_node_disable(&mut self, tun_name: Option<&str>) -> io::Result<String> {
        let cmd = serde_json::json!({
            "tun_name": tun_name,
        });
        let cmd = format!("exit_node:disable:{}", serde_json::to_string(&cmd).unwrap());
        self.send_string_cmd(cmd.as_bytes())
    }
    pub fn exit_node_use(
        &mut self,
        target: &str,
        tun_name: Option<&str>,
        excludes: &[String],
    ) -> io::Result<String> {
        let cmd = serde_json::json!({
            "target": target,
            "tun_name": tun_name,
            "excludes": excludes,
        });
        let cmd = format!("exit_node:use:{}", serde_json::to_string(&cmd).unwrap());
        self.send_string_cmd(cmd.as_bytes())
    }
    pub fn exit_node_clear(&mut self, tun_name: Option<&str>) -> io::Result<String> {
        let cmd = serde_json::json!({
            "tun_name": tun_name,
        });
        let cmd = format!("exit_node:clear:{}", serde_json::to_string(&cmd).unwrap());
        self.send_string_cmd(cmd.as_bytes())
    }
    pub fn traffic(&mut self) -> io::Result<TrafficSummary> {
        self.send_cmd(b"traffic")
    }
    pub fn down(&mut self) -> io::Result<String> {
        self.send_string_cmd(b"down")
    }
    pub fn channel_change(&mut self, input: &str) -> io::Result<String> {
        let cmd = format!("channel_change:{}", input.trim());
        self.send_string_cmd(cmd.as_bytes())
    }
    pub fn rename(&mut self, input: &str) -> io::Result<String> {
        let cmd = format!("rename:{}", input);
        self.send_string_cmd(cmd.as_bytes())
    }
    pub fn auth(&mut self, user_id: &str, group: &str, ticket: &str) -> io::Result<String> {
        let cmd = serde_json::json!({
            "user_id": user_id,
            "group": group,
            "ticket": ticket,
        });
        let cmd = format!("auth:{}", serde_json::to_string(&cmd).unwrap());
        self.send_string_cmd(cmd.as_bytes())
    }
    #[cfg(any(unix, windows))]
    pub(crate) fn auth_state(
        &mut self,
    ) -> io::Result<crate::command::service_state::LocalServiceState> {
        self.send_cmd_with_timeout(b"auth:state", std::time::Duration::from_secs(3))
    }
    pub fn switch_user(&mut self, user_id: &str) -> io::Result<String> {
        let cmd = serde_json::json!({
            "user_id": user_id,
        });
        let cmd = format!("switch:{}", serde_json::to_string(&cmd).unwrap());
        self.send_string_cmd(cmd.as_bytes())
    }
    fn send_cmd<V: DeserializeOwned>(&mut self, cmd: &[u8]) -> io::Result<V> {
        #[cfg(any(unix, windows))]
        return self.send_cmd_with_timeout(cmd, std::time::Duration::from_secs(120));
        #[cfg(not(any(unix, windows)))]
        {
            let mut stream = ipc::connect_stream()?;
            ipc::write_frame(&mut stream, cmd)?;
            let response = ipc::read_frame(&mut stream)?;
            decode_response(&response)
        }
    }
    #[cfg(any(unix, windows))]
    fn send_cmd_with_timeout<V: DeserializeOwned>(
        &mut self,
        cmd: &[u8],
        timeout: std::time::Duration,
    ) -> io::Result<V> {
        let stream = ipc::connect_stream()?;
        ipc::write_frame_with_deadline(&stream, cmd)?;
        let response = ipc::read_frame_with_deadline(&stream, timeout)?;
        decode_response(&response)
    }
    fn send_string_cmd(&mut self, cmd: &[u8]) -> io::Result<String> {
        let value: String = self.send_cmd(cmd)?;
        if value.starts_with("error ") {
            Err(io::Error::other(value))
        } else {
            Ok(value)
        }
    }
    pub fn suspend(&mut self) -> io::Result<String> {
        self.send_string_cmd(b"suspend")
    }
}

fn decode_response<V: DeserializeOwned>(response: &[u8]) -> io::Result<V> {
    match serde_yaml::from_slice::<V>(response) {
        Ok(val) => Ok(val),
        Err(e) => Err(io::Error::other(format!(
            "data error {:?} buf_len={}",
            e,
            response.len()
        ))),
    }
}
