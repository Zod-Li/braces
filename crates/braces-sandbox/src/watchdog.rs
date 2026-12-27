use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::SandboxError;

const MAX_RING_BYTES: usize = 2 * 1024 * 1024;
const POLL_INTERVAL_MS: u64 = 5;

/// Captured output from a process-group-supervised command.
pub struct SupervisedOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Executes `cmd` in its own Unix process group with streaming ring-buffered output
/// and dual `idle_timeout` + `wall_timeout` watchdogs that terminate the entire process group.
pub fn run_supervised(
    cmd: &mut Command,
    idle_timeout: Duration,
    wall_timeout: Duration,
) -> Result<SupervisedOutput, SandboxError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn()?;
    let pid = child.id();
    let started = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    spawn_reader(child.stdout.take(), started, Arc::clone(&last_activity_ms), out_tx);
    spawn_reader(child.stderr.take(), started, Arc::clone(&last_activity_ms), err_tx);

    let limits = WatchdogLimits {
        started,
        idle_limit_ms: u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX),
        wall_limit_ms: u64::try_from(wall_timeout.as_millis()).unwrap_or(u64::MAX),
    };
    let exit_code = wait_with_watchdogs(&mut child, pid, &last_activity_ms, limits)?;
    // Reap any surviving grandchildren in the process group so piped stdout/stderr cannot hang.
    let _ = Command::new("/bin/kill")
        .args(["-KILL", &format!("-{pid}")])
        .status();

    let drain_timeout = Duration::from_millis(250);
    let stdout_bytes = out_rx.recv_timeout(drain_timeout).unwrap_or_default();
    let stderr_bytes = err_rx.recv_timeout(drain_timeout).unwrap_or_default();
    Ok(SupervisedOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
        stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
    })
}

fn spawn_reader<R: Read + Send + 'static>(
    stream: Option<R>,
    started: Instant,
    last_activity_ms: Arc<AtomicU64>,
    tx: std::sync::mpsc::Sender<Vec<u8>>,
) {
    let Some(mut reader) = stream else {
        let _ = tx.send(Vec::new());
        return;
    };
    thread::spawn(move || {
        let mut ring = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    last_activity_ms.store(elapsed, Ordering::Relaxed);
                    append_bounded(&mut ring, &chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = tx.send(ring);
    });
}

fn append_bounded(ring: &mut Vec<u8>, slice: &[u8]) {
    if ring.len().saturating_add(slice.len()) <= MAX_RING_BYTES {
        ring.extend_from_slice(slice);
        return;
    }
    let overflow = ring
        .len()
        .saturating_add(slice.len())
        .saturating_sub(MAX_RING_BYTES);
    if overflow >= ring.len() {
        ring.clear();
        let start = slice.len().saturating_sub(MAX_RING_BYTES);
        ring.extend_from_slice(&slice[start..]);
    } else {
        ring.drain(..overflow);
        ring.extend_from_slice(slice);
    }
}

#[derive(Clone, Copy)]
struct WatchdogLimits {
    started: Instant,
    idle_limit_ms: u64,
    wall_limit_ms: u64,
}

fn wait_with_watchdogs(
    child: &mut Child,
    pid: u32,
    last_activity_ms: &AtomicU64,
    limits: WatchdogLimits,
) -> Result<i32, SandboxError> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code().unwrap_or(-1));
        }
        let now_ms = u64::try_from(limits.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last_ms = last_activity_ms.load(Ordering::Relaxed);
        let idle_ms = now_ms.saturating_sub(last_ms);
        if limits.wall_limit_ms > 0 && now_ms >= limits.wall_limit_ms {
            let snapshot = capture_pgid_snapshot(pid);
            terminate_process_group(pid, child);
            return Err(SandboxError::Timeout {
                kind: "wall",
                elapsed_secs: now_ms / 1000,
                snapshot,
            });
        }
        if limits.idle_limit_ms > 0 && idle_ms >= limits.idle_limit_ms {
            let snapshot = capture_pgid_snapshot(pid);
            terminate_process_group(pid, child);
            return Err(SandboxError::Timeout {
                kind: "idle",
                elapsed_secs: idle_ms / 1000,
                snapshot,
            });
        }
        thread::sleep(Duration::from_millis(POLL_INTERVAL_MS));
    }
}

fn capture_pgid_snapshot(pgid: u32) -> String {
    let ps_out = Command::new("ps")
        .args(["-o", "pid,ppid,stat,command", "-g", &pgid.to_string()])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let lsof_out = Command::new("lsof")
        .args(["-nP", "-i", "-a", "-g", &pgid.to_string()])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if lsof_out.is_empty() {
        ps_out.lines().take(6).collect::<Vec<_>>().join(" | ")
    } else {
        let sock_line = lsof_out.lines().take(4).collect::<Vec<_>>().join(" | ");
        format!("procs=[{}] sockets=[{sock_line}]", ps_out.lines().take(3).collect::<Vec<_>>().join(" | "))
    }
}

fn terminate_process_group(pgid: u32, child: &mut Child) {
    let target = format!("-{pgid}");
    let _ = Command::new("/bin/kill").args(["-TERM", &target]).status();
    let deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline {
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    let _ = Command::new("/bin/kill").args(["-KILL", &target]).status();
    let _ = child.kill();
    let _ = child.wait();
}
