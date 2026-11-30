use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictLevel {
    Information,
    Warning,
    Detection,
}

impl std::fmt::Display for VerdictLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerdictLevel::Information => write!(f, "INFO"),
            VerdictLevel::Warning => write!(f, "WARNING"),
            VerdictLevel::Detection => write!(f, "DETECTION"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FindingCategory {
    MinecraftRuntime,
    MemoryInspection,
    WindowsForensics,
    TamperingAndAntiForensics,
    NetworkAndDns,
}

impl std::fmt::Display for FindingCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FindingCategory::MinecraftRuntime => write!(f, "Minecraft Runtime"),
            FindingCategory::MemoryInspection => write!(f, "Memory Inspection"),
            FindingCategory::WindowsForensics => write!(f, "Windows Forensics"),
            FindingCategory::TamperingAndAntiForensics => write!(f, "Tampering / Anti-Forensics"),
            FindingCategory::NetworkAndDns => write!(f, "Network & DNS"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanFinding {
    pub name: String,
    pub category: FindingCategory,
    pub level: VerdictLevel,
    pub description: String,
    pub evidence: BTreeMap<String, String>,
}

impl ScanFinding {
    pub fn new(
        name: impl Into<String>,
        category: FindingCategory,
        level: VerdictLevel,
        description: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            category,
            level,
            description: description.into(),
            evidence: BTreeMap::new(),
        }
    }

    pub fn with_evidence(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.evidence.insert(key.into(), val.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanner_name: String,
    pub scanner_version: String,
    pub timestamp: String,
    pub is_admin: bool,
    pub target_process: Option<String>,
    pub target_pid: Option<u32>,
    #[serde(default)]
    pub target_processes: Vec<String>,
    pub findings: Vec<ScanFinding>,
}

impl ScanReport {
    pub fn new(is_admin: bool) -> Self {
        Self {
            scanner_name: "GrindScanner (Minecraft Forensic Anticheat)".to_string(),
            scanner_version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp: Utc::now().to_rfc3339(),
            is_admin,
            target_process: None,
            target_pid: None,
            target_processes: Vec::new(),
            findings: Vec::new(),
        }
    }

    pub fn add(&mut self, finding: ScanFinding) {
        self.findings.push(finding);
    }

    pub fn detections_count(&self) -> usize {
        self.findings.iter().filter(|f| f.level == VerdictLevel::Detection).count()
    }

    pub fn warnings_count(&self) -> usize {
        self.findings.iter().filter(|f| f.level == VerdictLevel::Warning).count()
    }

    pub fn info_count(&self) -> usize {
        self.findings.iter().filter(|f| f.level == VerdictLevel::Information).count()
    }

    /// Returns a cloned copy of the report with all OPSEC-sensitive signature/pattern
    /// indicators removed from descriptions and evidence maps.
    pub fn sanitized_for_export(&self) -> ScanReport {
        let mut sanitized = self.clone();
        for finding in &mut sanitized.findings {
            finding.description =
                crate::report_export::sanitize_opsec_description(&finding.description);
            finding
                .evidence
                .retain(|k, _| !crate::report_export::is_sensitive_opsec_evidence(k));
        }
        sanitized
    }

    pub fn save_to_json(&self, path: &str) -> std::io::Result<()> {
        let sanitized = self.sanitized_for_export();
        let json = serde_json::to_string_pretty(&sanitized)?;
        write_regular_file_safely(path, json.as_bytes())
    }

    pub fn print_console_summary(&self) {
        let sanitized = self.sanitized_for_export();
        println!("\n================================================================================");
        println!("                         GRIND SCANNER REPORT SUMMARY                           ");
        println!("================================================================================");
        println!("Timestamp:        {}", sanitized.timestamp);
        println!("Elevation (Admin): {}", if sanitized.is_admin { "YES (High Privileges)" } else { "NO (Standard User - some forensics limited)" });
        if let Some(ref proc) = sanitized.target_process {
            println!("Target Process:   {} (PID: {:?})", proc, sanitized.target_pid.unwrap_or(0));
        } else {
            println!("Target Process:   None (Minecraft not running at scan time)");
        }
        println!("--------------------------------------------------------------------------------");
        println!(
            "Detections: \x1b[91m{}\x1b[0m | Warnings: \x1b[93m{}\x1b[0m | Info: \x1b[96m{}\x1b[0m",
            sanitized.detections_count(),
            sanitized.warnings_count(),
            sanitized.info_count()
        );
        println!("================================================================================\n");

        if sanitized.findings.is_empty() {
            println!("  \x1b[92m[✓] No anomalies, suspicious traces, or injection artifacts detected.\x1b[0m\n");
            return;
        }

        // Print Detections first
        for finding in sanitized.findings.iter().filter(|f| f.level == VerdictLevel::Detection) {
            println!("  \x1b[91m[DETECTION]\x1b[0m \x1b[1m{}\x1b[0m [{}]", finding.name, finding.category);
            println!("    Reason:   {}", finding.description);
            for (k, v) in &finding.evidence {
                println!("    > {}: {}", k, v);
            }
            println!();
        }

        // Print Warnings
        for finding in sanitized.findings.iter().filter(|f| f.level == VerdictLevel::Warning) {
            println!("  \x1b[93m[WARNING]\x1b[0m \x1b[1m{}\x1b[0m [{}]", finding.name, finding.category);
            println!("    Reason:   {}", finding.description);
            for (k, v) in &finding.evidence {
                println!("    > {}: {}", k, v);
            }
            println!();
        }

        // Print Information
        for finding in sanitized.findings.iter().filter(|f| f.level == VerdictLevel::Information) {
            println!("  \x1b[96m[INFO]\x1b[0m {} [{}]", finding.name, finding.category);
            println!("    Details:  {}", finding.description);
            for (k, v) in &finding.evidence {
                println!("    > {}: {}", k, v);
            }
            println!();
        }
    }
}

/// Writes bytes to a regular file while refusing symlinks / reparse points (CWE-59 mitigation).
fn write_regular_file_safely(path: &str, data: &[u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    #[cfg(windows)]
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Refusing to write to a symlink or non-regular file",
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Refusing to write to a reparse point / symlink",
                ));
            }
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = opts.open(path)?;
    let opened_meta = file.metadata()?;
    if opened_meta.file_type().is_symlink() || !opened_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing to truncate or write to a symlink or non-regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (opened_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Refusing to truncate or write to a reparse point / symlink",
            ));
        }
    }

    file.set_len(0)?;
    file.write_all(data)?;
    file.flush()?;
    Ok(())
}
