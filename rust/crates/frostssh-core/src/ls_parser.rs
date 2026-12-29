//! POSIX `ls -la` output parser, remote path helpers, and file-transfer UI utilities.
//!
//! When an SSH server permits shell/exec commands and SCP but disables the SFTP subsystem,
//! [`crate::scp_sftp::ScpTransferService`] executes `LC_ALL=C ls -la <dir>` and feeds stdout to
//! [`parse_remote_ls`]. This module also hosts shared POSIX path manipulation, single-quote shell
//! escaping, local directory resolution, and human-readable byte-size formatting.

use std::path::PathBuf;
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;

/// Represents a single file, symlink, or directory item on a remote SSH host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFileEntry {
    /// Entry base name (with symlink ` -> target` suffixes stripped).
    pub name: String,
    /// Absolute POSIX path on the remote host.
    pub full_path: String,
    /// `true` when the entry is a directory (`d` file type in `ls` or SFTP directory metadata).
    pub is_directory: bool,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Last modification timestamp in UTC when parseable from SFTP or ISO-8601 `ls` output.
    pub modified_at: Option<DateTime<Utc>>,
    /// 10-character Unix mode string (e.g., `"-rw-r--r--"` or `"drwxr-xr-x"`).
    pub permissions: String,
}

/// Progress update reported while uploading or downloading a file over SCP or SFTP.
#[derive(Debug, Clone)]
pub struct TransferProgress {
    /// Base name of the file currently being transferred.
    pub file_name: String,
    /// Cumulative payload bytes transferred so far.
    pub bytes_transferred: u64,
    /// Expected total file size in bytes.
    pub total_bytes: u64,
    /// `true` for local-to-remote uploads, `false` for remote-to-local downloads.
    pub is_upload: bool,
}

impl TransferProgress {
    /// Returns the completion percentage clamped to `[0.0, 100.0]` (`0.0` when `total_bytes == 0`).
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
///
/// Handles both traditional `Mon DD HH:MM` / `Mon DD YYYY` timestamps and ISO-8601
/// `YYYY-MM-DD HH:MM[:SS]` formats, preserves filenames containing spaces, strips ` -> <target>`
/// symlink suffixes, filters out `.` and `..`, and sorts directories before files (case-insensitive).
pub fn parse_remote_ls(output: &str, parent_path: &str) -> Vec<RemoteFileEntry> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        // Capture groups:
        // 1: 10-char Unix permissions (optional trailing '+' ACL indicator ignored)
        // 2: file size in bytes
        // 3: POSIX ("Jan 10 12:30" / "Jan 10 2025") or ISO ("2025-01-10 12:30[:00]") timestamp
        // 4: remainder of line — preserves filenames with embedded spaces and symlink targets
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

        // For symbolic links ("link_name -> target/path"), keep only the link name itself.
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

    // Display directories first, then sort alphabetically (case-insensitive) within each group.
    entries.sort_by(|a, b| {
        b.is_directory
            .cmp(&a.is_directory)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    entries
}

/// Joins a remote POSIX directory `dir` and child `name`, avoiding duplicate `/` separators.
pub fn combine_remote_path(dir: &str, name: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

/// Returns the parent POSIX directory of `path`, clamping at `"/"` for root or top-level paths.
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

/// Wraps `value` in POSIX single quotes, escaping embedded single quotes as `'\''`.
///
/// Safe for passing arbitrary filenames/paths to remote `/bin/sh` commands (`scp`, `ls`, `mkdir`,
/// `mv`, `rm`, `chmod`) without risk of shell metacharacter expansion.
pub fn escape_posix_arg(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Resolves the initial local directory for SCP/SFTP browsing: uses `configured_path` if it is
/// non-empty and points to an existing directory, otherwise falls back to the current user's home
/// folder (or the platform filesystem root).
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

/// Removes the Windows extended-length verbatim path prefix (`\\?\`) produced by
/// `std::fs::canonicalize` so paths render cleanly in the local directory breadcrumb UI.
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

/// Formats a byte count into a human-readable binary-unit string (`B`, `KB`, `MB`, `GB`, `TB`).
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
