//! Test-only fault injection for scripts/ci/fleet-faults.sh (the D25 keepalive case, issue #128
//! §2).
//!
//! Without the `ci-fault-hooks` cargo feature, which is off by default and turned on by no release
//! or build workflow, `build_delay` is an empty function: nothing is read, nothing sleeps, and the
//! variable's name is not in the binary (the fleet-faults build job checks the release binary with
//! `strings`).
//!
//! With the feature, `PULSEVM_FAULT_BUILD_DELAY_FILE` names a file. When a build reaches the
//! controller and that file exists, the file is removed and the build sleeps for the milliseconds
//! it held, once per arming. A file and not the value itself because MetalGo starts the plugin with
//! no environment of its own beyond GRPC_* and GODEBUG, so the CI launcher sets the variable at
//! start and the test arms the delay mid-run by writing the file.
//!
//! The sleep is `std::thread::sleep` on purpose: it stands in for long synchronous controller work
//! on a tokio worker, which is what #128 §2 is about. If that work moves to `spawn_blocking`, move
//! the call with it, or D25 keeps failing after the fix.

#[cfg(feature = "ci-fault-hooks")]
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::OnceLock,
    time::Duration,
};

#[cfg(feature = "ci-fault-hooks")]
const DELAY_FILE_ENV: &str = "PULSEVM_FAULT_BUILD_DELAY_FILE";

#[cfg(feature = "ci-fault-hooks")]
static CONFIGURED_DELAY_FILE: OnceLock<PathBuf> = OnceLock::new();

/// A delay past this is a broken test, not a fault worth waiting for.
#[cfg(feature = "ci-fault-hooks")]
const MAX_DELAY: Duration = Duration::from_secs(300);

#[inline(always)]
pub(crate) fn configure_from_chain_config(_config_bytes: &[u8]) {
    #[cfg(feature = "ci-fault-hooks")]
    if let Ok(config) = serde_json::from_slice::<serde_json::Value>(_config_bytes)
        && let Some(path) = config
            .get("fault_build_delay_file")
            .and_then(|v| v.as_str())
        && !path.is_empty()
    {
        let _ = CONFIGURED_DELAY_FILE.set(PathBuf::from(path));
    }
}

#[inline(always)]
pub(crate) fn build_delay() {
    #[cfg(feature = "ci-fault-hooks")]
    delay_from(std::env::var_os(DELAY_FILE_ENV).or_else(|| {
        CONFIGURED_DELAY_FILE
            .get()
            .map(|p| p.as_os_str().to_owned())
    }));
}

#[cfg(feature = "ci-fault-hooks")]
fn delay_from(file: Option<OsString>) -> Option<Duration> {
    let file = file?;
    let text = std::fs::read_to_string(&file).ok()?;
    // Consumed before the sleep, so a node killed mid-delay does not take it again on restart.
    std::fs::remove_file(&file).ok()?;
    let delay = Duration::from_millis(text.trim().parse().ok()?).min(MAX_DELAY);
    spdlog::warn!(
        "ci-fault-hooks: holding this build_block worker for {} ms (test-only build)",
        delay.as_millis()
    );
    std::thread::sleep(delay);
    Some(delay)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    // The variable is set only in a child copy of this test binary, never with set_var here:
    // other tests run in parallel in this process.
    const ENV: &str = "PULSEVM_FAULT_BUILD_DELAY_FILE";
    const CHILD: &str = "chain::fault_hooks::tests::armed_child";

    /// Runs `build_delay` with the variable set. Does nothing when run by the normal suite.
    #[test]
    fn armed_child() {
        if std::env::var_os(ENV).is_none() {
            return;
        }
        let started = Instant::now();
        super::build_delay();
        println!("child-elapsed-ms={}", started.elapsed().as_millis());
    }

    fn run_armed_child(delay_ms: u64) -> (bool, u128) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("delay-ms");
        std::fs::write(&file, delay_ms.to_string()).unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", CHILD, "--nocapture", "--test-threads=1"])
            .env(ENV, &file)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "child test failed: {stdout}");
        // libtest prints "test <name> ... " before the test body runs, so the marker
        // lands mid-line, not at the start of one.
        let elapsed = stdout
            .split("child-elapsed-ms=")
            .nth(1)
            .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
            .unwrap_or_else(|| panic!("child did not run the hook: {stdout}"))
            .parse()
            .unwrap();
        (file.exists(), elapsed)
    }

    #[cfg(not(feature = "ci-fault-hooks"))]
    #[test]
    fn build_delay_is_inert_without_the_feature() {
        // Armed for 3 s: a build without the feature must neither sleep nor consume the file.
        let (still_armed, elapsed_ms) = run_armed_child(3_000);
        assert!(
            still_armed,
            "the delay file was consumed by a build without ci-fault-hooks"
        );
        assert!(
            elapsed_ms < 1_000,
            "build_delay slept {elapsed_ms} ms without ci-fault-hooks"
        );
    }

    #[cfg(feature = "ci-fault-hooks")]
    #[test]
    fn build_delay_sleeps_once_and_consumes_the_file_with_the_feature() {
        let (still_armed, elapsed_ms) = run_armed_child(300);
        assert!(!still_armed, "the delay file was not consumed");
        assert!(elapsed_ms >= 300, "build_delay slept only {elapsed_ms} ms");
        assert!(super::delay_from(None).is_none());
    }

    #[cfg(feature = "ci-fault-hooks")]
    #[test]
    fn configure_from_chain_config_arms_build_delay() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("delay-ms");
        std::fs::write(&file, "50").unwrap();
        let cfg = serde_json::json!({ "fault_build_delay_file": file });
        super::configure_from_chain_config(&serde_json::to_vec(&cfg).unwrap());
        super::build_delay();
        assert!(
            !file.exists(),
            "chain-config armed delay file was not consumed"
        );
    }
}
