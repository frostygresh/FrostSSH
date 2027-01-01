//! Lightweight, zero-dependency remote Linux resource telemetry parser for the terminal status bar.
//!
//! # Collection Design
//!
//! [`REMOTE_RESOURCE_POLL_SCRIPT`] runs on a single multiplexed SSH `exec` channel over the active
//! terminal's existing `russh` session (no second login or PTY pollution). It reads `/proc/stat`,
//! `/proc/meminfo`, `/proc/loadavg`, `/proc/uptime`, and `/proc/net/dev` using only POSIX shell
//! builtins (`read`, `case`, `printf`) so each 2-second sampling tick avoids spawning `awk`,
//! `grep`, `free`, or `top`.
//!
//! On non-Linux servers (macOS, BSD, Windows OpenSSH, network appliances) where `/proc/stat` or
//! `/proc/meminfo` is absent, the script prints `UNSUPPORTED` once and exits immediately so the
//! UI degrades gracefully without retrying or interfering with the interactive shell.

use std::collections::HashMap;
use std::time::Instant;

/// POSIX shell loop executed over a dedicated SSH `exec` channel to stream `/proc` telemetry.
///
/// The first sleep interval is 1 second so the initial CPU and network deltas arrive quickly after
/// connect; subsequent ticks settle to 2 seconds. Closing the SSH channel triggers `SIGPIPE` /
/// `|| break` on the next `printf` so the remote shell exits cleanly.
pub const REMOTE_RESOURCE_POLL_SCRIPT: &str = concat!(
    "if [ -r /proc/stat ] && [ -r /proc/meminfo ]; then ",
    "d=1; ",
    "while :; do ",
    "printf 'BEGIN\\n'; ",
    "while IFS= read -r l; do ",
    "case \"$l\" in 'cpu '*) printf 'CPU:%s\\n' \"$l\"; break ;; esac; ",
    "done < /proc/stat; ",
    "while IFS= read -r l; do ",
    "case \"$l\" in ",
    "MemTotal:*|MemFree:*|MemAvailable:*|Buffers:*|Cached:*|SReclaimable:*|SwapTotal:*|SwapFree:*) ",
    "printf 'MEM:%s\\n' \"$l\" ;; ",
    "esac; ",
    "done < /proc/meminfo; ",
    "if [ -r /proc/loadavg ] && IFS= read -r l < /proc/loadavg; then ",
    "printf 'LOAD:%s\\n' \"$l\"; ",
    "fi; ",
    "if [ -r /proc/uptime ] && IFS= read -r l < /proc/uptime; then ",
    "printf 'UPTIME:%s\\n' \"$l\"; ",
    "fi; ",
    "if [ -r /proc/net/dev ]; then ",
    "while IFS= read -r l; do ",
    "case \"$l\" in *:*) printf 'NET:%s\\n' \"$l\" ;; esac; ",
    "done < /proc/net/dev; ",
    "fi; ",
    "printf 'END\\n' || break; ",
    "sleep \"$d\" || break; ",
    "d=2; ",
    "done; ",
    "else printf 'UNSUPPORTED\\n'; fi"
);

/// Point-in-time CPU, memory, swap, network throughput, and load-average snapshot from a remote Linux host.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteResourceSnapshot {
    /// Aggregate CPU utilization percentage (`0.0..=100.0`), or `None` on the very first sample
    /// before two `/proc/stat` snapshots exist to form a delta.
    pub cpu_percent: Option<f32>,
    /// RAM currently in use in bytes (`MemTotal - MemAvailable`, with fallback for older kernels).
    pub mem_used_bytes: u64,
    /// Total installed RAM in bytes.
    pub mem_total_bytes: u64,
    /// Swap space currently in use in bytes (`SwapTotal - SwapFree`).
    pub swap_used_bytes: u64,
    /// Total configured swap space in bytes (`0` when swap is not configured).
    pub swap_total_bytes: u64,
    /// Aggregate inbound network rate across all non-loopback interfaces in bytes/sec,
    /// or `None` until two `/proc/net/dev` snapshots exist.
    pub net_rx_bytes_per_sec: Option<u64>,
    /// Aggregate outbound network rate across all non-loopback interfaces in bytes/sec,
    /// or `None` until two `/proc/net/dev` snapshots exist.
    pub net_tx_bytes_per_sec: Option<u64>,
    /// Optional 1-, 5-, and 15-minute load averages parsed from `/proc/loadavg`.
    pub load_average: Option<(f32, f32, f32)>,
}

impl RemoteResourceSnapshot {
    /// Returns RAM usage as a percentage in `0.0..=100.0` (or `0.0` if total RAM is zero).
    pub fn mem_percent(&self) -> f32 {
        if self.mem_total_bytes == 0 {
            return 0.0;
        }
        ((self.mem_used_bytes as f64 / self.mem_total_bytes as f64) * 100.0).clamp(0.0, 100.0)
            as f32
    }

    /// Returns swap usage as a percentage in `0.0..=100.0`, or `None` when swap is disabled (`0` bytes).
    pub fn swap_percent(&self) -> Option<f32> {
        if self.swap_total_bytes == 0 {
            return None;
        }
        let pct =
            ((self.swap_used_bytes as f64 / self.swap_total_bytes as f64) * 100.0).clamp(0.0, 100.0);
        Some(pct as f32)
    }
}

/// Lifecycle and latest telemetry state for a terminal tab's remote resource monitor.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum ResourceMonitorStatus {
    /// Monitor is disabled or the SSH session is not currently connected.
    #[default]
    Disabled,
    /// Monitor channel has been requested and is awaiting the first telemetry frame.
    Connecting,
    /// Live telemetry is streaming from the remote host.
    Active(RemoteResourceSnapshot),
    /// Remote host does not expose Linux `/proc` stats or refused the exec channel.
    Unsupported,
}

/// Cumulative CPU jiffy counters parsed from the aggregate `cpu` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CpuJiffies {
    idle: u64,
    total: u64,
}

impl CpuJiffies {
    /// Computes aggregate busy CPU percentage between `self` (previous) and `next` (current).
    fn percent_since(self, next: Self) -> f32 {
        let total_delta = next.total.saturating_sub(self.total);
        if total_delta == 0 {
            return 0.0;
        }
        let idle_delta = next.idle.saturating_sub(self.idle).min(total_delta);
        let busy_delta = total_delta - idle_delta;
        ((busy_delta as f64 / total_delta as f64) * 100.0).clamp(0.0, 100.0) as f32
    }
}

/// Output produced by [`ResourceStreamParser::push_bytes`] as framed telemetry arrives.
#[derive(Debug, Clone, PartialEq)]
pub enum ResourceParseOutput {
    /// A complete `BEGIN`..`END` telemetry frame was decoded.
    Snapshot(RemoteResourceSnapshot),
    /// The remote host reported `UNSUPPORTED` (missing `/proc/stat` or `/proc/meminfo`).
    Unsupported,
}

/// Incremental, packet-boundary-safe parser for stdout emitted by [`REMOTE_RESOURCE_POLL_SCRIPT`].
#[derive(Debug, Default)]
pub struct ResourceStreamParser {
    line_buf: Vec<u8>,
    in_frame: bool,
    prev_cpu: Option<CpuJiffies>,
    prev_net: Option<(u64, u64)>,
    prev_uptime_secs: Option<f64>,
    prev_instant: Option<Instant>,
    frame_cpu: Option<CpuJiffies>,
    frame_mem_kb: HashMap<String, u64>,
    frame_load: Option<(f32, f32, f32)>,
    frame_uptime_secs: Option<f64>,
    frame_net_seen: bool,
    frame_net_rx_bytes: u64,
    frame_net_tx_bytes: u64,
}

impl ResourceStreamParser {
    /// Creates a fresh streaming parser with no prior CPU baseline.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds raw stdout bytes from the remote monitor exec channel, returning any completed
    /// [`ResourceParseOutput`] items decoded from complete newline-terminated lines.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Vec<ResourceParseOutput> {
        let mut outputs = Vec::new();
        for &b in bytes {
            if b == b'\n' {
                let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                self.line_buf.clear();
                let trimmed = line.trim_end_matches('\r').trim();
                if let Some(out) = self.process_line(trimmed) {
                    outputs.push(out);
                }
            } else if self.line_buf.len() < 4096 {
                // Guard against malformed unbounded lines on non-standard shells.
                self.line_buf.push(b);
            }
        }
        outputs
    }

    /// Processes a single trimmed telemetry line.
    fn process_line(&mut self, line: &str) -> Option<ResourceParseOutput> {
        if line == "UNSUPPORTED" {
            self.reset_frame();
            return Some(ResourceParseOutput::Unsupported);
        }
        if line == "BEGIN" {
            self.reset_frame();
            self.in_frame = true;
            return None;
        }
        if line == "END" {
            if !self.in_frame {
                return None;
            }
            self.in_frame = false;
            return self.finalize_frame().map(ResourceParseOutput::Snapshot);
        }
        if !self.in_frame {
            return None;
        }

        if let Some(rest) = line.strip_prefix("CPU:") {
            self.frame_cpu = parse_cpu_line(rest);
        } else if let Some(rest) = line.strip_prefix("MEM:") {
            if let Some((key, kb)) = parse_meminfo_line(rest) {
                self.frame_mem_kb.insert(key.to_string(), kb);
            }
        } else if let Some(rest) = line.strip_prefix("LOAD:") {
            self.frame_load = parse_loadavg_line(rest);
        } else if let Some(rest) = line.strip_prefix("UPTIME:") {
            self.frame_uptime_secs = parse_uptime_line(rest);
        } else if let Some(rest) = line.strip_prefix("NET:") {
            if let Some((rx, tx)) = parse_net_dev_line(rest) {
                self.frame_net_seen = true;
                self.frame_net_rx_bytes = self.frame_net_rx_bytes.saturating_add(rx);
                self.frame_net_tx_bytes = self.frame_net_tx_bytes.saturating_add(tx);
            }
        }
        None
    }

    /// Clears per-frame accumulator buffers while preserving cross-frame baselines.
    fn reset_frame(&mut self) {
        self.in_frame = false;
        self.frame_cpu = None;
        self.frame_mem_kb.clear();
        self.frame_load = None;
        self.frame_uptime_secs = None;
        self.frame_net_seen = false;
        self.frame_net_rx_bytes = 0;
        self.frame_net_tx_bytes = 0;
    }

    /// Converts the accumulated `BEGIN`..`END` fields into a [`RemoteResourceSnapshot`].
    fn finalize_frame(&mut self) -> Option<RemoteResourceSnapshot> {
        let mem_total_kb = *self.frame_mem_kb.get("MemTotal")?;

        // Prefer `MemAvailable` (Linux 3.14+); fall back to `MemFree + Buffers + Cached + SReclaimable`.
        let mem_avail_kb = if let Some(&avail) = self.frame_mem_kb.get("MemAvailable") {
            avail
        } else {
            let free = self.frame_mem_kb.get("MemFree").copied().unwrap_or(0);
            let buffers = self.frame_mem_kb.get("Buffers").copied().unwrap_or(0);
            let cached = self.frame_mem_kb.get("Cached").copied().unwrap_or(0);
            let reclaim = self.frame_mem_kb.get("SReclaimable").copied().unwrap_or(0);
            free.saturating_add(buffers)
                .saturating_add(cached)
                .saturating_add(reclaim)
        };
        let mem_used_kb = mem_total_kb.saturating_sub(mem_avail_kb);

        let swap_total_kb = self.frame_mem_kb.get("SwapTotal").copied().unwrap_or(0);
        let swap_free_kb = self.frame_mem_kb.get("SwapFree").copied().unwrap_or(0);
        let swap_used_kb = swap_total_kb.saturating_sub(swap_free_kb);

        let cpu_percent = match (self.prev_cpu, self.frame_cpu) {
            (Some(prev), Some(curr)) => Some(prev.percent_since(curr)),
            _ => None,
        };
        if let Some(curr) = self.frame_cpu {
            self.prev_cpu = Some(curr);
        }

        let now = Instant::now();
        // Prefer remote `/proc/uptime` delta for jitter-free network rates; fall back to local monotonic clock.
        let elapsed_secs = match (self.prev_uptime_secs, self.frame_uptime_secs) {
            (Some(prev_u), Some(curr_u)) if curr_u > prev_u => Some(curr_u - prev_u),
            _ => self
                .prev_instant
                .map(|t| now.saturating_duration_since(t).as_secs_f64())
                .filter(|&dt| dt > 0.05),
        };

        let (net_rx_bytes_per_sec, net_tx_bytes_per_sec) = if self.frame_net_seen {
            let curr = (self.frame_net_rx_bytes, self.frame_net_tx_bytes);
            let rates = match (self.prev_net, elapsed_secs) {
                (Some((prev_rx, prev_tx)), Some(dt)) if dt > 0.05 => {
                    let rx_bps = (curr.0.saturating_sub(prev_rx) as f64 / dt).round() as u64;
                    let tx_bps = (curr.1.saturating_sub(prev_tx) as f64 / dt).round() as u64;
                    (Some(rx_bps), Some(tx_bps))
                }
                _ => (None, None),
            };
            self.prev_net = Some(curr);
            rates
        } else {
            (None, None)
        };

        if self.frame_uptime_secs.is_some() {
            self.prev_uptime_secs = self.frame_uptime_secs;
        }
        self.prev_instant = Some(now);

        let snapshot = RemoteResourceSnapshot {
            cpu_percent,
            mem_used_bytes: mem_used_kb.saturating_mul(1024),
            mem_total_bytes: mem_total_kb.saturating_mul(1024),
            swap_used_bytes: swap_used_kb.saturating_mul(1024),
            swap_total_bytes: swap_total_kb.saturating_mul(1024),
            net_rx_bytes_per_sec,
            net_tx_bytes_per_sec,
            load_average: self.frame_load,
        };

        self.reset_frame();
        Some(snapshot)
    }
}

/// Parses an aggregate `/proc/stat` `cpu ...` line into `(idle + iowait, total)` jiffies.
///
/// Field order per `proc(5)`:
/// `cpu user nice system idle [iowait [irq [softirq [steal [guest [guest_nice]]]]]]`.
/// `guest` and `guest_nice` are already accounted for inside `user` and `nice` by the kernel,
/// so only the first 8 columns are summed into `total`.
fn parse_cpu_line(line: &str) -> Option<CpuJiffies> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }

    let mut cols = [0u64; 8];
    let mut count = 0usize;
    for tok in parts.take(8) {
        cols[count] = tok.parse::<u64>().ok()?;
        count += 1;
    }
    if count < 4 {
        return None;
    }

    let idle = cols[3].saturating_add(cols[4]); // idle + iowait
    let total = cols.iter().copied().fold(0u64, u64::saturating_add);
    Some(CpuJiffies { idle, total })
}

/// Parses a single `/proc/meminfo` line (`"MemTotal:       16384000 kB"`) into `("MemTotal", 16384000)`.
fn parse_meminfo_line(line: &str) -> Option<(&str, u64)> {
    let (key, rest) = line.split_once(':')?;
    let value_str = rest.split_whitespace().next()?;
    let kb = value_str.parse::<u64>().ok()?;
    Some((key.trim(), kb))
}

/// Parses the 1-, 5-, and 15-minute load averages from `/proc/loadavg`.
fn parse_loadavg_line(line: &str) -> Option<(f32, f32, f32)> {
    let mut parts = line.split_whitespace();
    let m1 = parts.next()?.parse::<f32>().ok()?;
    let m5 = parts.next()?.parse::<f32>().ok()?;
    let m15 = parts.next()?.parse::<f32>().ok()?;
    Some((m1, m5, m15))
}

/// Parses the monotonic uptime in seconds (first token) from `/proc/uptime`.
fn parse_uptime_line(line: &str) -> Option<f64> {
    let secs = line.split_whitespace().next()?.parse::<f64>().ok()?;
    if secs.is_finite() && secs >= 0.0 {
        Some(secs)
    } else {
        None
    }
}

/// Parses a single interface line from `/proc/net/dev` into `(rx_bytes, tx_bytes)`, skipping
/// loopback (`lo`) and header lines.
///
/// Format per `proc(5)`:
/// `iface: rx_bytes rx_packets rx_errs rx_drop rx_fifo rx_frame rx_compressed rx_multicast tx_bytes ...`
fn parse_net_dev_line(line: &str) -> Option<(u64, u64)> {
    let (iface, rest) = line.split_once(':')?;
    let iface = iface.trim();
    if iface.is_empty() || iface == "lo" {
        return None;
    }
    let mut cols = rest.split_whitespace();
    let rx_bytes = cols.next()?.parse::<u64>().ok()?;
    // Skip 7 remaining RX columns (packets..multicast) to reach `tx_bytes` (column index 8).
    let tx_bytes = cols.nth(7)?.parse::<u64>().ok()?;
    Some((rx_bytes, tx_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_frames_and_computes_cpu_mem_swap_deltas() {
        let mut parser = ResourceStreamParser::new();

        let frame1 = concat!(
            "BEGIN\n",
            "CPU:cpu  1000 0 500 8000 500 0 0 0 0 0\n",
            "MEM:MemTotal:       8000000 kB\n",
            "MEM:MemFree:        1000000 kB\n",
            "MEM:MemAvailable:   6000000 kB\n",
            "MEM:SwapTotal:      2000000 kB\n",
            "MEM:SwapFree:       1500000 kB\n",
            "LOAD:0.42 0.35 0.28 1/312 12345\n",
            "UPTIME:1000.00 3900.00\n",
            "NET:    lo: 999999 100 0 0 0 0 0 0 999999 100 0 0 0 0 0 0\n",
            "NET:  eth0: 100000 100 0 0 0 0 0 0  50000 50 0 0 0 0 0 0\n",
            "NET: wlan0:200000 200 0 0 0 0 0 0 100000 80 0 0 0 0 0 0\n",
            "END\n",
        );

        // Feed in small irregular slices to exercise streaming line reassembly.
        let mut out1 = Vec::new();
        for chunk in frame1.as_bytes().chunks(13) {
            out1.extend(parser.push_bytes(chunk));
        }
        assert_eq!(out1.len(), 1);
        let ResourceParseOutput::Snapshot(s1) = &out1[0] else {
            panic!("expected Snapshot");
        };
        assert_eq!(s1.cpu_percent, None);
        assert_eq!(s1.net_rx_bytes_per_sec, None);
        assert_eq!(s1.net_tx_bytes_per_sec, None);
        assert_eq!(s1.mem_total_bytes, 8_000_000 * 1024);
        assert_eq!(s1.mem_used_bytes, 2_000_000 * 1024);
        assert!((s1.mem_percent() - 25.0).abs() < 0.01);
        assert_eq!(s1.swap_total_bytes, 2_000_000 * 1024);
        assert_eq!(s1.swap_used_bytes, 500_000 * 1024);
        assert!((s1.swap_percent().unwrap() - 25.0).abs() < 0.01);
        assert_eq!(s1.load_average, Some((0.42, 0.35, 0.28)));

        // Frame 2: +200 user, +50 sys, +750 idle -> 250 / 1000 = 25.0% CPU
        // Over 2.00s uptime delta: eth0+wlan0 RX +40000 B -> 20000 B/s, TX +10000 B -> 5000 B/s
        // (loopback `lo` traffic must be excluded).
        let frame2 = concat!(
            "BEGIN\n",
            "CPU:cpu  1200 0 550 8750 500 0 0 0 0 0\n",
            "MEM:MemTotal:       8000000 kB\n",
            "MEM:MemAvailable:   4000000 kB\n",
            "MEM:SwapTotal:            0 kB\n",
            "MEM:SwapFree:             0 kB\n",
            "UPTIME:1002.00 3906.00\n",
            "NET:    lo: 5000000 500 0 0 0 0 0 0 5000000 500 0 0 0 0 0 0\n",
            "NET:  eth0: 130000 120 0 0 0 0 0 0  56000 55 0 0 0 0 0 0\n",
            "NET: wlan0:210000 210 0 0 0 0 0 0 104000 84 0 0 0 0 0 0\n",
            "END\n",
        );
        let out2 = parser.push_bytes(frame2.as_bytes());
        assert_eq!(out2.len(), 1);
        let ResourceParseOutput::Snapshot(s2) = &out2[0] else {
            panic!("expected Snapshot");
        };
        assert!((s2.cpu_percent.unwrap() - 25.0).abs() < 0.01);
        assert!((s2.mem_percent() - 50.0).abs() < 0.01);
        assert_eq!(s2.swap_percent(), None);
        assert_eq!(s2.net_rx_bytes_per_sec, Some(20_000));
        assert_eq!(s2.net_tx_bytes_per_sec, Some(5_000));
    }

    #[test]
    fn falls_back_when_mem_available_missing_and_handles_unsupported() {
        let mut parser = ResourceStreamParser::new();

        let legacy_frame = concat!(
            "BEGIN\n",
            "CPU:cpu  100 0 100 800\n",
            "MEM:MemTotal:       4000 kB\n",
            "MEM:MemFree:        1000 kB\n",
            "MEM:Buffers:         500 kB\n",
            "MEM:Cached:          500 kB\n",
            "END\n",
        );
        let out = parser.push_bytes(legacy_frame.as_bytes());
        assert_eq!(out.len(), 1);
        let ResourceParseOutput::Snapshot(s) = &out[0] else {
            panic!("expected Snapshot");
        };
        assert_eq!(s.mem_used_bytes, 2000 * 1024);
        assert!((s.mem_percent() - 50.0).abs() < 0.01);

        let unsup = parser.push_bytes(b"UNSUPPORTED\n");
        assert_eq!(unsup, vec![ResourceParseOutput::Unsupported]);
    }

    #[test]
    fn handles_zero_cpu_delta_and_ignores_stray_lines_outside_frames() {
        let mut parser = ResourceStreamParser::new();

        // Stray noise outside BEGIN/END must be ignored cleanly.
        assert!(parser.push_bytes(b"motd noise\nEND\nCPU:cpu 1 2 3 4\n").is_empty());

        let identical = concat!(
            "BEGIN\n",
            "CPU:cpu 500 0 250 1000 0 0 0 0\n",
            "MEM:MemTotal: 1000 kB\n",
            "MEM:MemAvailable: 500 kB\n",
            "END\n",
        );
        let first = parser.push_bytes(identical.as_bytes());
        assert_eq!(first.len(), 1);
        let second = parser.push_bytes(identical.as_bytes());
        assert_eq!(second.len(), 1);
        let ResourceParseOutput::Snapshot(s2) = &second[0] else {
            panic!("expected Snapshot");
        };
        assert_eq!(s2.cpu_percent, Some(0.0));
    }
}
