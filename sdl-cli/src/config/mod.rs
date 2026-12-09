#[cfg(feature = "file_config")]
mod file_config;

#[cfg(feature = "file_config")]
pub use file_config::{
    read_config, read_file_config, read_saved_config, read_saved_file_config, read_user_config,
    read_user_file_config, save_current_user_config, saved_config_path,
    switch_saved_config_to_user, write_saved_config, write_user_config, FileConfig,
    OriginalDnsServiceFileConfig, DEFAULT_SERVICE_GROUP, DEFAULT_SERVICE_SERVER,
};

#[cfg(not(feature = "file_config"))]
pub fn read_config(_file_path: &str) -> anyhow::Result<(sdl::core::Config, UnavailableFileConfig)> {
    unimplemented!()
}

#[cfg(not(feature = "file_config"))]
pub struct UnavailableFileConfig;

pub fn get_device_id() -> String {
    let path_buf = match crate::cli::app_home() {
        Ok(path_buf) => path_buf.join("device-id"),
        Err(e) => {
            log::warn!("{:?}", e);
            return String::new();
        }
    };
    if let Ok(id) = crate::fs_access::read_private(&path_buf) {
        let id = id.trim();
        if !id.is_empty() {
            return id.to_string();
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    if let Err(e) = crate::fs_access::write_private(&path_buf, id.as_bytes()) {
        log::warn!("write device-id failed: {:?}", e);
    }
    id
}
