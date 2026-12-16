use std::fs;
use std::path::Path;

use braces_ir::FreezeWindowSpec;
use serde::{Deserialize, Serialize};

use crate::WasmHostError;

#[derive(Debug, Deserialize)]
struct OverrideReceiptProbe {
    spec_sha256: String,
    approver: String,
}

/// Evaluation verdict emitted by `braces check-release-window`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseWindowVerdict {
    pub allowed: bool,
    pub active_freeze: Option<String>,
    pub override_verified: bool,
    pub reason: String,
}

/// Evaluates whether deployment/merge is permitted at `hour_utc` (`0..=23`) given freeze windows.
pub fn evaluate_release_window(
    windows: &[FreezeWindowSpec],
    hour_utc: u8,
    override_receipt: Option<&Path>,
) -> Result<ReleaseWindowVerdict, WasmHostError> {
    if hour_utc >= 24 {
        return Err(WasmHostError::Runtime(format!(
            "invalid UTC hour `{hour_utc}` (must be 0..=23)"
        )));
    }
    let active = windows.iter().find(|w| is_hour_in_window(hour_utc, w.start_hour_utc, w.end_hour_utc));
    let Some(win) = active else {
        return Ok(ReleaseWindowVerdict {
            allowed: true,
            active_freeze: None,
            override_verified: false,
            reason: format!("UTC {hour_utc:02}:00 is outside release freeze windows; release allowed"),
        });
    };

    if let Some(receipt_path) = override_receipt {
        if verify_override_receipt(receipt_path)? {
            return Ok(ReleaseWindowVerdict {
                allowed: true,
                active_freeze: Some(win.name.clone()),
                override_verified: true,
                reason: format!(
                    "inside freeze window `{}`; verified L1 human override receipt `{}`",
                    win.name,
                    receipt_path.display()
                ),
            });
        }
        return Ok(ReleaseWindowVerdict {
            allowed: false,
            active_freeze: Some(win.name.clone()),
            override_verified: false,
            reason: format!(
                "inside freeze window `{}` and override receipt `{}` failed verification; release blocked",
                win.name,
                receipt_path.display()
            ),
        });
    }

    Ok(ReleaseWindowVerdict {
        allowed: false,
        active_freeze: Some(win.name.clone()),
        override_verified: false,
        reason: format!(
            "UTC {hour_utc:02}:00 falls inside release freeze window `{}` ({}); L1 human override receipt required",
            win.name, win.reason
        ),
    })
}

const fn is_hour_in_window(hour: u8, start: u8, end: u8) -> bool {
    if start == end {
        return false;
    }
    if start < end {
        hour >= start && hour < end
    } else {
        hour >= start || hour < end
    }
}

fn verify_override_receipt(path: &Path) -> Result<bool, WasmHostError> {
    if !path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(path)?;
    let parsed: OverrideReceiptProbe = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    Ok(parsed.spec_sha256.len() == 64 && !parsed.approver.trim().is_empty())
}
