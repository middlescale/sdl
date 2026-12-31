use serde::{Deserialize, Serialize};
use std::io;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceErrorCategory {
    RegistrationRejected,
    Other,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct LocalServiceState {
    pub runtime_starting: bool,
    pub runtime_running: bool,
    pub runtime_suspended: bool,
    pub auth_pending: bool,
    pub auth_message: Option<String>,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_category: Option<ServiceErrorCategory>,
    pub authenticated_user_id: Option<String>,
    pub authenticated_group: Option<String>,
}

impl LocalServiceState {
    pub fn set_last_error(&mut self, message: String, category: ServiceErrorCategory) {
        self.last_error = Some(message);
        self.last_error_category = Some(category);
    }

    pub fn clear_last_error(&mut self) {
        self.last_error = None;
        self.last_error_category = None;
    }

    pub fn clear_registration_error(&mut self) {
        let should_clear = match self.last_error_category {
            Some(ServiceErrorCategory::RegistrationRejected) => true,
            Some(ServiceErrorCategory::Other) => false,
            // Backwards compatibility with legacy persisted state written before
            // structured last_error_category existed (ErrorInfo::Display outputs
            // `ErrorType=Unknown ,msg="registration rejected: ..."`).
            None => self
                .last_error
                .as_deref()
                .is_some_and(|err| err.contains("registration rejected:")),
        };
        if should_clear {
            self.clear_last_error();
        }
    }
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

#[cfg(test)]
mod tests {
    use super::{LocalServiceState, ServiceErrorCategory};
    use sdl::{ErrorInfo, ErrorType};

    #[test]
    fn clear_registration_error_handles_structured_and_legacy_display_strings() {
        // 1. Structured RegistrationRejected error formatted via ErrorInfo::Display.
        let mut state = LocalServiceState::default();
        let formatted = format!(
            "{}",
            ErrorInfo::new_msg(
                ErrorType::RegistrationRejected,
                "registration rejected: code=1003, reason=invalid registration signature"
                    .to_string(),
            )
        );
        state.set_last_error(formatted, ServiceErrorCategory::RegistrationRejected);
        state.clear_registration_error();
        assert_eq!(state.last_error, None);
        assert_eq!(state.last_error_category, None);

        // 2. Legacy persisted state written before last_error_category existed
        // (matching actual ErrorInfo::Display output from 0.11.1/0.11.2).
        let legacy_json = r#"{
            "runtime_running": true,
            "last_error": "ErrorType=Unknown ,msg=\"registration rejected: code=1003, reason=invalid registration signature\" "
        }"#;
        let mut legacy_state: LocalServiceState =
            serde_json::from_str(legacy_json).expect("parse legacy service-state");
        assert_eq!(legacy_state.last_error_category, None);
        legacy_state.clear_registration_error();
        assert_eq!(legacy_state.last_error, None);

        // 3. Non-registration error must be preserved.
        let mut other_state = LocalServiceState::default();
        other_state.set_last_error(
            format!(
                "{}",
                ErrorInfo::new_msg(
                    ErrorType::FailedToCreateDevice,
                    "failed to open tun".to_string()
                )
            ),
            ServiceErrorCategory::Other,
        );
        other_state.clear_registration_error();
        assert!(other_state.last_error.is_some());
        assert_eq!(
            other_state.last_error_category,
            Some(ServiceErrorCategory::Other)
        );
    }
}
