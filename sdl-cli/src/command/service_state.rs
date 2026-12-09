use serde::{Deserialize, Serialize};
use std::io;

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct LocalServiceState {
    pub runtime_starting: bool,
    pub runtime_running: bool,
    pub runtime_suspended: bool,
    pub auth_pending: bool,
    pub auth_message: Option<String>,
    pub last_error: Option<String>,
    pub authenticated_user_id: Option<String>,
    pub authenticated_group: Option<String>,
}

fn state_path() -> io::Result<std::path::PathBuf> {
    Ok(crate::cli::app_home()?.join("service-state.json"))
}

pub fn read_service_state() -> io::Result<LocalServiceState> {
    let path = state_path()?;
    let contents = match crate::fs_access::read_private(&path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(LocalServiceState::default())
        }
        Err(err) => return Err(err),
    };
    serde_json::from_str(&contents)
        .map_err(|e| io::Error::other(format!("service-state parse error: {e}")))
}

pub fn write_service_state(state: &LocalServiceState) -> io::Result<()> {
    let path = state_path()?;
    #[cfg(unix)]
    return crate::fs_access::write_private(&path, &serde_json::to_vec_pretty(state)?);
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut file = std::fs::File::create(path)?;
        file.write_all(&serde_json::to_vec_pretty(state)?)?;
        file.sync_all()
    }
}

#[cfg(not(any(unix, windows)))]
pub fn clear_service_state() -> io::Result<()> {
    write_service_state(&LocalServiceState::default())
}
