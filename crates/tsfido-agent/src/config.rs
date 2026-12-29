//! The configuration file, `~/.config/tsfido/config.toml`:
//!
//! ```toml
//! hosts = ["dev:7717", "build.example.ts.net"]
//! ```

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Deserialize;
use tsfido_proto::DEFAULT_PORT;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The file cannot be read.
    Read(PathBuf, String),
    /// The file is not valid.
    Parse(PathBuf, String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Read(path, error) => write!(f, "cannot read {}: {error}", path.display()),
            Error::Parse(path, error) => write!(f, "invalid {}: {error}", path.display()),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The hosts to lend the key to.
    pub hosts: Vec<HostAddress>,
}

impl Config {
    /// `~/.config/tsfido/config.toml`, unless there is no home directory.
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        std::env::home_dir().map(|home| home.join(".config/tsfido/config.toml"))
    }

    /// Reads a configuration file.
    ///
    /// # Errors
    ///
    /// The file cannot be read or is not valid.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Error::Read(path.to_owned(), error.to_string()))?;
        Self::parse(&text).map_err(|error| Error::Parse(path.to_owned(), error))
    }

    fn parse(text: &str) -> Result<Self, String> {
        let config: Config = toml::from_str(text).map_err(|error| error.to_string())?;
        for (index, host) in config.hosts.iter().enumerate() {
            // Two connections to one daemon would replace each other for ever.
            if config.hosts[..index].contains(host) {
                return Err(format!("host {host} is listed twice"));
            }
        }
        Ok(config)
    }
}

/// `host`, `host:port` or `[address]:port`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct HostAddress {
    pub host: String,
    pub port: u16,
}

/// The name that the person sees. The port is left out when it is the usual
/// one.
impl fmt::Display for HostAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.port == DEFAULT_PORT {
            f.write_str(&self.host)
        } else if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl FromStr for HostAddress {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || format!("{text:?} is not a host:port");
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (host, rest) = rest.split_once(']').ok_or_else(invalid)?;
            match rest.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None if rest.is_empty() => (host, None),
                None => return Err(invalid()),
            }
        } else {
            match text.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (text, None),
            }
        };
        let port = match port {
            Some(port) => port.parse().map_err(|_| invalid())?,
            None => DEFAULT_PORT,
        };
        if host.is_empty() || port == 0 {
            return Err(invalid());
        }
        Ok(HostAddress {
            host: host.to_owned(),
            port,
        })
    }
}

impl TryFrom<String> for HostAddress {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_addresses() {
        for (text, host, port, name) in [
            ("dev", "dev", 7717, "dev"),
            ("dev:7717", "dev", 7717, "dev"),
            (
                "dev.example.ts.net:80",
                "dev.example.ts.net",
                80,
                "dev.example.ts.net:80",
            ),
            ("100.64.0.1:7717", "100.64.0.1", 7717, "100.64.0.1"),
            (
                "[fd7a:115c:a1e0::1]",
                "fd7a:115c:a1e0::1",
                7717,
                "fd7a:115c:a1e0::1",
            ),
            (
                "[fd7a:115c:a1e0::1]:80",
                "fd7a:115c:a1e0::1",
                80,
                "[fd7a:115c:a1e0::1]:80",
            ),
        ] {
            let address: HostAddress = text.parse().unwrap();
            assert_eq!(
                (address.host.as_str(), address.port),
                (host, port),
                "{text}"
            );
            assert_eq!(address.to_string(), name);
        }
        for text in [
            "",
            ":7717",
            "dev:",
            "dev:0",
            "dev:70000",
            "dev:x",
            "fd7a::1",
            "[::1",
            "[::1]x",
        ] {
            assert!(text.parse::<HostAddress>().is_err(), "{text}");
        }
    }

    #[test]
    fn configuration() {
        let config = Config::parse(r#"hosts = ["dev:7717", "build"]"#).unwrap();
        let names: Vec<_> = config.hosts.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["dev", "build"]);
        assert_eq!(Config::parse("hosts = []").unwrap().hosts, []);

        for (text, error) in [
            ("", "missing field"),
            ("hosts = [\"dev:x\"]", "is not a host:port"),
            ("hosts = [\"dev\", \"dev:7717\"]", "listed twice"),
            ("hosts = []\nautoApprove = true", "unknown field"),
        ] {
            let message = Config::parse(text).unwrap_err();
            assert!(message.contains(error), "{text}: {message}");
        }
    }

    #[test]
    fn a_missing_file_is_named() {
        let error = Config::load(Path::new("/nonexistent/config.toml")).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("cannot read /nonexistent/config.toml: ")
        );
    }
}
