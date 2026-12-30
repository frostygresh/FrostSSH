//! End-to-end async integration tests for pure-Rust SCP sink uploads (`scp_upload_file`) against
//! an in-process mock `russh` SSH server.
//!
//! Exercises subtle flow-control and concurrency edge cases:
//! - Multi-megabyte uploads across small SSH channel windows (128+ `WindowAdjusted` cycles) to
//!   ensure background `ChannelReadHalf` draining prevents queue deadlocks.
//! - Mid-transfer remote SCP error frames (`0x01`) + stderr + abrupt channel EOF/Close to verify
//!   fail-fast error surfacing instead of hanging.
//! - Cooperative cancellation via [`TransferCancelToken`] while the remote sink is throttled.
//! - Multiple mid-transfer SSH transport rekeys (`Limits::new`) without stalling or corrupting bytes.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use frostssh_core::scp_sftp::scp_upload_file;
use frostssh_core::{
    HostProfile, SshKeyAlgorithm, SshKeyGeneratorService, SshSessionProfile, TransferCancelToken,
    build_client_config,
};
use russh::keys::{PublicKeyOrCertificate, decode_secret_key};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Limits, client};
use tempfile::NamedTempFile;

/// Permissive `russh` client handler accepting the ephemeral test server host key.
struct AcceptAllClient;

impl client::Handler for AcceptAllClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// In-process mock SSH server implementing the `scp -t` sink protocol with injectable faults
/// (mid-transfer failure after `fail_after_bytes`, or per-packet artificial backpressure delay).
#[derive(Clone)]
struct MockScpServer {
    header_seen: Arc<AtomicBool>,
    payload_bytes_received: Arc<AtomicU64>,
    expected_payload_bytes: u64,
    fail_after_bytes: Option<u64>,
    failed: Arc<AtomicBool>,
    slow_delay: Option<Duration>,
}

impl server::Server for MockScpServer {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl server::Handler for MockScpServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        // Initial SCP sink ready ACK (0x00)
        session.data(channel, &[0u8][..])?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.header_seen.swap(true, Ordering::SeqCst) {
            // ACK the "C0644 <size> <name>\n" header
            session.data(channel, &[0u8][..])?;
            return Ok(());
        }

        let prev = self
            .payload_bytes_received
            .fetch_add(data.len() as u64, Ordering::SeqCst);
        let now = prev + data.len() as u64;

        if let Some(fail_at) = self.fail_after_bytes
            && now >= fail_at
            && !self.failed.swap(true, Ordering::SeqCst)
        {
            // Simulate remote `scp -t` returning a fatal SCP error and closing the channel mid-upload.
            let _ = session.extended_data(
                channel,
                1,
                &b"scp: /tmp/target: simulated write failure\n"[..],
            );
            let _ = session.data(channel, &b"\x01scp: simulated disk error\n"[..]);
            let _ = session.exit_status_request(channel, 1);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }

        if let Some(delay) = self.slow_delay {
            tokio::time::sleep(delay).await;
        }

        // Trailing NUL byte arrives after `expected_payload_bytes`; reply with final 0x00 ACK.
        if now >= self.expected_payload_bytes + 1 {
            session.data(channel, &[0u8][..])?;
        }
        Ok(())
    }
}

/// Spawns `srv` on an ephemeral loopback port with an ephemeral Ed25519 host key and the given
/// SSH initial channel `window_size`.
async fn start_mock_server(
    srv: MockScpServer,
    window_size: u32,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let pair = SshKeyGeneratorService::new()
        .generate(SshKeyAlgorithm::Ed25519, "mock@test", None)
        .unwrap();
    let key = decode_secret_key(&pair.private_key_open_ssh, None).unwrap();
    let mut cfg = server::Config::default();
    cfg.keys.push(key);
    cfg.inactivity_timeout = None;
    cfg.window_size = window_size;
    let cfg = Arc::new(cfg);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mut srv = srv;
    let task = tokio::spawn(async move {
        let _ = srv.run_on_socket(cfg, &listener).await;
    });
    (addr, task)
}

/// Connects and authenticates a `russh` client to `addr`, optionally configuring an aggressive
/// byte-count `rekey_write_limit` to force mid-transfer SSH rekeys.
async fn connect_mock_client_with_rekey(
    addr: std::net::SocketAddr,
    rekey_write_limit: Option<usize>,
) -> client::Handle<AcceptAllClient> {
    let mut cfg = client::Config::default();
    cfg.inactivity_timeout = None;
    cfg.channel_buffer_size = 512;
    if let Some(limit) = rekey_write_limit {
        cfg.limits = Limits::new(limit, 1 << 30, Duration::from_secs(3600));
    }
    let mut handle = client::connect(Arc::new(cfg), addr, AcceptAllClient)
        .await
        .unwrap();
    let auth = handle.authenticate_password("user", "pass").await.unwrap();
    assert!(matches!(auth, client::AuthResult::Success));
    handle
}

/// Connects and authenticates a `russh` client using default rekey limits.
async fn connect_mock_client(addr: std::net::SocketAddr) -> client::Handle<AcceptAllClient> {
    connect_mock_client_with_rekey(addr, None).await
}

/// Creates a temporary file filled with deterministic `0x5A` bytes of exact length `size_bytes`.
fn create_temp_payload(size_bytes: usize) -> NamedTempFile {
    let mut f = NamedTempFile::new().unwrap();
    let block = vec![0x5Au8; 64 * 1024];
    let mut rem = size_bytes;
    while rem > 0 {
        let n = rem.min(block.len());
        f.write_all(&block[..n]).unwrap();
        rem -= n;
    }
    f.flush().unwrap();
    f
}

/// Regression test: uploading 16 MB across 128 KB SSH windows (128+ `WindowAdjusted` notifications)
/// must complete without deadlocking `russh`'s bounded channel message queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scp_upload_completes_across_many_small_windows() {
    let size = 16 * 1024 * 1024usize; // 16 MB across 128 KB windows (128+ window wraps)
    let tmp = create_temp_payload(size);
    let received = Arc::new(AtomicU64::new(0));

    let srv = MockScpServer {
        header_seen: Arc::new(AtomicBool::new(false)),
        payload_bytes_received: received.clone(),
        expected_payload_bytes: size as u64,
        fail_after_bytes: None,
        failed: Arc::new(AtomicBool::new(false)),
        slow_delay: None,
    };

    let (addr, server_task) = start_mock_server(srv, 128 * 1024).await;
    let handle = connect_mock_client(addr).await;

    let mut last_bytes = 0u64;
    let res = tokio::time::timeout(
        Duration::from_secs(20),
        scp_upload_file(
            &handle,
            tmp.path(),
            "/tmp/test.bin",
            "test.bin",
            size as u64,
            None,
            &mut |p| last_bytes = p.bytes_transferred,
        ),
    )
    .await
    .expect("SCP upload timed out");

    res.expect("SCP upload failed");
    assert_eq!(received.load(Ordering::SeqCst), size as u64 + 1);
    assert!(last_bytes > 0);
    server_task.abort();
}

/// Verifies that a remote `scp -t` error frame and abrupt channel close mid-upload aborts promptly
/// with the remote diagnostic message rather than hanging until a timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scp_upload_fails_fast_when_remote_errors_and_closes_mid_transfer() {
    let size = 8 * 1024 * 1024usize;
    let tmp = create_temp_payload(size);

    let srv = MockScpServer {
        header_seen: Arc::new(AtomicBool::new(false)),
        payload_bytes_received: Arc::new(AtomicU64::new(0)),
        expected_payload_bytes: size as u64,
        fail_after_bytes: Some(256 * 1024),
        failed: Arc::new(AtomicBool::new(false)),
        slow_delay: None,
    };

    let (addr, server_task) = start_mock_server(srv, 128 * 1024).await;
    let handle = connect_mock_client(addr).await;

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        scp_upload_file(
            &handle,
            tmp.path(),
            "/tmp/fail.bin",
            "fail.bin",
            size as u64,
            None,
            &mut |_| {},
        ),
    )
    .await
    .expect("SCP upload hung instead of reporting remote error/close");

    let err = res.expect_err("expected upload error when remote closes channel");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("simulated disk error")
            || msg.contains("closed unexpectedly")
            || msg.contains("simulated write failure"),
        "unexpected error message: {msg}"
    );
    server_task.abort();
}

/// Verifies that triggering [`TransferCancelToken::cancel`] aborts a throttled SCP upload quickly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scp_upload_honors_cooperative_cancellation() {
    let size = 8 * 1024 * 1024usize;
    let tmp = create_temp_payload(size);

    let srv = MockScpServer {
        header_seen: Arc::new(AtomicBool::new(false)),
        payload_bytes_received: Arc::new(AtomicU64::new(0)),
        expected_payload_bytes: size as u64,
        fail_after_bytes: None,
        failed: Arc::new(AtomicBool::new(false)),
        slow_delay: Some(Duration::from_millis(5)),
    };

    let (addr, server_task) = start_mock_server(srv, 128 * 1024).await;
    let handle = connect_mock_client(addr).await;

    let cancel = TransferCancelToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        cancel_bg.cancel();
    });

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        scp_upload_file(
            &handle,
            tmp.path(),
            "/tmp/cancel.bin",
            "cancel.bin",
            size as u64,
            Some(&cancel),
            &mut |_| {},
        ),
    )
    .await
    .expect("SCP cancellation timed out");

    let err = res.expect_err("expected cancelled error");
    assert!(
        format!("{err:#}").contains("cancelled"),
        "expected cancellation message, got: {err:#}"
    );
    server_task.abort();
}

/// Regression test: uploading 12 MB with a 3 MB client rekey threshold triggers 3+ mid-transfer
/// SSH key exchanges and must deliver every byte cleanly without stalling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scp_upload_survives_multiple_mid_transfer_rekeys() {
    let size = 12 * 1024 * 1024usize; // 12 MB with 3 MB rekey limit -> 3+ mid-transfer rekeys
    let tmp = create_temp_payload(size);
    let received = Arc::new(AtomicU64::new(0));

    let srv = MockScpServer {
        header_seen: Arc::new(AtomicBool::new(false)),
        payload_bytes_received: received.clone(),
        expected_payload_bytes: size as u64,
        fail_after_bytes: None,
        failed: Arc::new(AtomicBool::new(false)),
        slow_delay: None,
    };

    let (addr, server_task) = start_mock_server(srv, 256 * 1024).await;
    let handle = connect_mock_client_with_rekey(addr, Some(3 * 1024 * 1024)).await;

    let res = tokio::time::timeout(
        Duration::from_secs(20),
        scp_upload_file(
            &handle,
            tmp.path(),
            "/tmp/rekey.bin",
            "rekey.bin",
            size as u64,
            None,
            &mut |_| {},
        ),
    )
    .await
    .expect("SCP upload with rekeying timed out");

    res.expect("SCP upload failed across mid-transfer rekeys");
    assert_eq!(received.load(Ordering::SeqCst), size as u64 + 1);
    server_task.abort();
}

/// Verifies that an SCP upload using [`SshSessionProfile::BulkTransfer`] (AES-GCM/CTR preferred,
/// 4 GiB client rekey threshold, 8 MiB channel window, and `TCP_NODELAY`) negotiates and transfers
/// payload cleanly end-to-end against an SSH server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scp_upload_succeeds_with_bulk_transfer_aes_profile() {
    let size = 4 * 1024 * 1024usize;
    let tmp = create_temp_payload(size);
    let received = Arc::new(AtomicU64::new(0));

    let srv = MockScpServer {
        header_seen: Arc::new(AtomicBool::new(false)),
        payload_bytes_received: received.clone(),
        expected_payload_bytes: size as u64,
        fail_after_bytes: None,
        failed: Arc::new(AtomicBool::new(false)),
        slow_delay: None,
    };

    let (addr, server_task) = start_mock_server(srv, 512 * 1024).await;
    let host = HostProfile::default();
    let cfg = build_client_config(
        &host,
        SshSessionProfile::BulkTransfer {
            rekey_limit_gb: 4,
            prefer_aes: true,
        },
    );
    let mut handle = client::connect(Arc::new(cfg), addr, AcceptAllClient)
        .await
        .expect("connect with BulkTransfer profile");
    let auth = handle.authenticate_password("user", "pass").await.unwrap();
    assert!(matches!(auth, client::AuthResult::Success));

    let res = tokio::time::timeout(
        Duration::from_secs(20),
        scp_upload_file(
            &handle,
            tmp.path(),
            "/tmp/bulk.bin",
            "bulk.bin",
            size as u64,
            None,
            &mut |_| {},
        ),
    )
    .await
    .expect("SCP bulk upload timed out");

    res.expect("SCP bulk upload failed");
    assert_eq!(received.load(Ordering::SeqCst), size as u64 + 1);
    server_task.abort();
}
