use std::path::PathBuf;
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;

/// Represents a single file or directory item on a remote SSH host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFileEntry {
    pub name: String,
    pub full_path: String,
    pub is_directory: bool,
    pub size_bytes: u64,
    pub modified_at: Option<DateTime<Utc>>,
    pub permissions: String,
}

/// Progress update reported while uploading or downloading a file over SCP or SFTP.
#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub file_name: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub is_upload: bool,
}

impl TransferProgress {
    /// Completion percentage clamped to `[0.0, 100.0]`.
    pub fn percentage(&self) -> f64 {
        if self.total_bytes > 0 {
            ((self.bytes_transferred as f64 / self.total_bytes as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        }
    }
}

/// Parses POSIX `ls -la` output as a fallback when a server allows SSH + SCP
/// but disables the SFTP subsystem.
pub fn parse_remote_ls(output: &str, parent_path: &str) -> Vec<RemoteFileEntry> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^([\-dlcbps][rwxstST\-]{9})\+?\s+\d+\s+\S+\s+\S+\s+(\d+)\s+([A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{2}:\d{2}|\d{4})|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}(?::\d{2})?)\s+([^\r\n]+)$",
        )
        .expect("valid ls regex")
    });

    if output.trim().is_empty() {
        return Vec::new();
    }

    let normalized_parent = {
        let trimmed = parent_path.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    };

    let mut entries = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.to_ascii_lowercase().starts_with("total ") {
            continue;
        }

        let Some(caps) = re.captures(line) else {
            continue;
        };

        let perms = caps[1].to_string();
        let size_bytes = caps[2].parse::<u64>().unwrap_or(0);
        let date_part = caps[3].trim();
        let mut name = caps[4].trim().to_string();

        if name == "." || name == ".." {
            continue;
        }

        if let Some(arrow_idx) = name.find(" -> ")
            && arrow_idx > 0
        {
            name.truncate(arrow_idx);
        }

        let is_directory = perms.starts_with('d');
        let full_path = if normalized_parent == "/" {
            format!("/{name}")
        } else {
            format!("{normalized_parent}/{name}")
        };

        let modified_at = NaiveDateTime::parse_from_str(date_part, "%Y-%m-%d %H:%M:%S")
            .or_else(|_| NaiveDateTime::parse_from_str(date_part, "%Y-%m-%d %H:%M"))
            .ok()
            .map(|ndt| ndt.and_utc());

        entries.push(RemoteFileEntry {
            name,
            full_path,
            is_directory,
            size_bytes,
            modified_at,
            permissions: perms,
        });
    }

    entries.sort_by(|a, b| {
        b.is_directory
            .cmp(&a.is_directory)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    entries
}

pub fn combine_remote_path(dir: &str, name: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

pub fn get_parent_remote_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        Some(idx) if idx > 0 => trimmed[..idx].to_string(),
        _ => "/".to_string(),
    }
}

pub fn escape_posix_arg(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Resolves the initial local directory for SCP: uses `configured_path` if valid and existing,
/// otherwise falls back to the current user's home folder.
pub fn resolve_default_local_directory(configured_path: Option<&str>) -> PathBuf {
    if let Some(raw) = configured_path {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_dir() {
                return std::fs::canonicalize(&p)
                    .map(strip_windows_verbatim_prefix)
                    .unwrap_or(p);
            }
        }
    }

    if let Some(home) = dirs::home_dir()
        && home.is_dir()
    {
        return home;
    }

    #[cfg(windows)]
    {
        PathBuf::from("C:\\")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/")
    }
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str()
            && let Some(stripped) = s.strip_prefix(r"\\?\")
        {
            return PathBuf::from(stripped);
        }
    }
    path
}

pub fn format_file_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}
