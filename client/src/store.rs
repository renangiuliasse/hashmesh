//! Saved connections, kept in the config dir of the user. Debug and release builds use different files,
//! so developing never touches the connections of an installed version.
//!
//! The shared key of a connection is stored in plain text, so the file is only readable by its owner.

use std::{
    fs,
    io::{Error, Write},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

use crate::model::{Arch, Connection};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Saved {
    pub name: String,
    pub arch: String,
    pub addr: String,
    pub key: String,
    #[serde(default)]
    pub listen: bool,
    #[serde(default)]
    pub my_id: Option<String>,
}

impl Saved {
    pub fn from_connection(conn: &Connection) -> Self {
        Saved {
            name: conn.name.clone(),
            arch: conn.arch.label().to_string(),
            addr: conn.addr.clone(),
            key: conn.key.clone(),
            listen: conn.listen,
            my_id: conn.my_id.clone(),
        }
    }

    pub fn arch(&self) -> Option<Arch> {
        Arch::from_label(&self.arch)
    }
}

pub fn path() -> Option<PathBuf> {
    // Windows has no HOME by default, its config dir is %APPDATA%
    let windows = cfg!(windows)
        .then(|| std::env::var_os("APPDATA"))
        .flatten()
        .map(PathBuf::from);
    let base = windows
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
    let file = if cfg!(debug_assertions) {
        "connections.dev.json"
    } else {
        "connections.json"
    };
    Some(base.join("hashmesh").join(file))
}

/// Saved connections, nothing if the file doesn't exist or can't be read.
pub fn load() -> Vec<Saved> {
    let Some(path) = path() else {
        return Vec::new();
    };
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
            eprintln!("ignoring {}: {e}", path.display());
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

/// Replaces the file with `saved`.
pub fn save(saved: &[Saved]) -> Result<(), Error> {
    let path = path().ok_or_else(|| Error::other("no config directory"))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let text = serde_json::to_string_pretty(saved).map_err(Error::other)?;

    // write beside it and rename, so a crash never leaves half a file
    let tmp = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_connections_roundtrip() {
        let saved = vec![Saved {
            name: "n".into(),
            arch: "Shout".into(),
            addr: "127.0.0.1:7777".into(),
            key: "k".into(),
            listen: false,
            my_id: Some("abc".into()),
        }];
        let text = serde_json::to_string(&saved).unwrap();
        assert_eq!(serde_json::from_str::<Vec<Saved>>(&text).unwrap(), saved);
        assert_eq!(saved[0].arch(), Some(Arch::Shout));
    }
}
