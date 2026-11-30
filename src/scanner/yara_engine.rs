use crate::report::VerdictLevel;
use crate::scanner::custom_rules::CustomYaraRule;
use crate::scanner::embedded_rules::{decrypt_rule, EMBEDDED_RULES};
use std::time::Duration;
use yara_x::{Compiler, MetaValue, Rules, Scanner};

const YARA_CHUNK_SCAN_TIMEOUT: Duration = Duration::from_secs(3);

/// Embedded YARA rules known to cause severe false positives on clean systems
/// (e.g., matching raw 6-character hex color strings or generic Win32 input imports).
const SUPPRESSED_EMBEDDED_RULES: &[&str] = &[
    "triggerbot_c14f4f",
    "A2_inputs_tight",
];

/// Broad heuristic embedded YARA rules downgraded from hard `Detection` to `Warning`
/// so chat logs, overlays, or legitimate utilities do not cause false bans.
const WARNING_ONLY_EMBEDDED_RULES: &[&str] = &[
    "triggerbot",
    "cheatengine",
    "GenericA",
    "CheatA",
    "triggerbot_0x4F4FC1",
    "A_keywords_tight",
    "A3_dotnet_tight",
];

#[derive(Clone, Debug)]
pub struct YaraMatchInfo {
    pub rule_name: String,
    pub namespace: String,
    pub is_custom: bool,
    pub level: VerdictLevel,
    pub description: Option<String>,
}

pub struct YaraScannerEngine {
    pub rules: Option<Rules>,
    pub compiled_rules_count: usize,
    pub custom_rules_count: usize,
}

fn parse_yara_verdict_level(s: &str) -> VerdictLevel {
    match s.trim().to_ascii_lowercase().as_str() {
        "warning" | "warn" | "ostrzeżenie" | "ostrzezenie" => VerdictLevel::Warning,
        "info" | "information" | "informacja" => VerdictLevel::Information,
        _ => VerdictLevel::Detection,
    }
}

impl YaraScannerEngine {
    /// Loads and decrypts embedded YARA rules directly from memory (no files on disk, encrypted in binary)
    #[allow(dead_code)]
    pub fn new_embedded() -> Self {
        let (engine, _) = Self::new_with_custom(&[]);
        engine
    }

    /// Loads embedded rules and compiles user-defined YARA rules from the /rules/ folder
    pub fn new_with_custom(custom_yara_rules: &[CustomYaraRule]) -> (Self, Vec<String>) {
        let mut compiler = Compiler::new();
        let mut loaded = 0;
        let mut custom_loaded = 0;
        let mut errors = Vec::new();

        // 1. Compile embedded rules
        for rule in EMBEDDED_RULES {
            let mut decrypted_content = decrypt_rule(rule.data);
            if rule.name == "CheatA.yar" {
                // False-positive prevention: GenericA rule contains the generic phrase "In Inventory",
                // which appears in vanilla Minecraft language files. Require at least 2 cheat indicators.
                decrypted_content = decrypted_content.replace("any of ($gen_*)", "2 of ($gen_*)");
            } else if rule.name == "CheatC.yar" {
                // False-positive prevention: disable the raw 6-char hex color rule (`c14f4f`)
                if let Some(rule_pos) = decrypted_content.find("rule triggerbot_c14f4f") {
                    if let Some(rel_cond) = decrypted_content[rule_pos..].find("$kw_5") {
                        let abs_cond = rule_pos + rel_cond;
                        // Replace only the condition occurrence (second `$kw_5` in that rule block)
                        // Keep `$kw_5` referenced so yara-x does not emit E022 (unused pattern).
                        if let Some(rel_cond2) = decrypted_content[abs_cond + 5..].find("$kw_5") {
                            let target_pos = abs_cond + 5 + rel_cond2;
                            decrypted_content.replace_range(target_pos..target_pos + 5, "false and $kw_5");
                        }
                    }
                }
            }
            match compiler.add_source(decrypted_content.as_str()) {
                Ok(_) => {
                    loaded += 1;
                }
                Err(err) => {
                    errors.push(format!("Błąd kompilacji wbudowanej reguły {}: {}", rule.name, err));
                }
            }
        }

        // 2. Safely compile custom user rules, each in its own unique namespace
        // so identical rule identifiers across separate files never collide.
        for (idx, custom_rule) in custom_yara_rules.iter().enumerate() {
            // Pre-validate in an isolated compiler so syntax errors do not corrupt the main engine state
            let mut validator = Compiler::new();
            match validator.add_source(custom_rule.content.as_str()) {
                Ok(_) => {
                    let ns = format!("custom_{}", idx);
                    let _ = compiler.new_namespace(&ns);
                    match compiler.add_source(custom_rule.content.as_str()) {
                        Ok(_) => {
                            loaded += 1;
                            custom_loaded += 1;
                        }
                        Err(err) => {
                            errors.push(format!(
                                "Błąd dołączania reguły YARA w pliku {}: {}",
                                custom_rule.file_name, err
                            ));
                        }
                    }
                }
                Err(err) => {
                    errors.push(format!(
                        "Błąd składni reguły YARA w pliku {}: {}",
                        custom_rule.file_name, err
                    ));
                }
            }
        }

        let rules = if loaded > 0 {
            Some(compiler.build())
        } else {
            None
        };

        (
            Self {
                rules,
                compiled_rules_count: loaded,
                custom_rules_count: custom_loaded,
            },
            errors,
        )
    }

    /// Creates a configured YARA scanner with a per-chunk timeout to prevent pathological backtracking stalls.
    pub fn create_scanner(&self) -> Option<Scanner<'_>> {
        self.rules.as_ref().map(|r| {
            let mut scanner = Scanner::new(r);
            scanner.set_timeout(YARA_CHUNK_SCAN_TIMEOUT);
            scanner
        })
    }

    /// Scans a memory slice using an existing scanner, extracting rule metadata (`level`, `description`)
    /// and applying built-in false-positive mitigations for noisy embedded rules.
    pub fn scan_slice(scanner: &mut Scanner<'_>, data: &[u8]) -> Vec<YaraMatchInfo> {
        let mut matches = Vec::new();
        let Ok(scan_results) = scanner.scan(data) else {
            return matches;
        };

        for yara_rule in scan_results.matching_rules() {
            let rule_name = yara_rule.identifier().to_string();
            let namespace = yara_rule.namespace().to_string();
            let is_custom = namespace.starts_with("custom");

            if !is_custom && SUPPRESSED_EMBEDDED_RULES.contains(&rule_name.as_str()) {
                continue;
            }

            let mut meta_level: Option<VerdictLevel> = None;
            let mut meta_desc: Option<String> = None;

            for (key, value) in yara_rule.metadata() {
                if let MetaValue::String(s) = value {
                    match key.to_ascii_lowercase().as_str() {
                        "level" | "severity" | "verdict" => {
                            meta_level = Some(parse_yara_verdict_level(s));
                        }
                        "description" | "desc" => {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                meta_desc = Some(trimmed.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }

            let level = if is_custom {
                meta_level.unwrap_or(VerdictLevel::Detection)
            } else if WARNING_ONLY_EMBEDDED_RULES.contains(&rule_name.as_str()) {
                VerdictLevel::Warning
            } else {
                meta_level.unwrap_or(VerdictLevel::Detection)
            };

            matches.push(YaraMatchInfo {
                rule_name,
                namespace,
                is_custom,
                level,
                description: meta_desc,
            });
        }

        matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_embedded_rules_compile() {
        let engine = YaraScannerEngine::new_embedded();
        assert_eq!(
            engine.compiled_rules_count,
            EMBEDDED_RULES.len(),
            "All embedded YARA rules must compile successfully without syntax errors"
        );
        assert!(engine.rules.is_some());
    }

    #[test]
    fn test_custom_yara_rules_compilation_and_errors() {
        let valid_rule = CustomYaraRule {
            file_name: "valid.yar".to_string(),
            path: std::path::PathBuf::from("valid.yar"),
            content: r#"
                rule ValidTestRule {
                    strings:
                        $s = "test_custom_signature_string"
                    condition:
                        $s
                }
            "#.to_string(),
        };

        let invalid_rule = CustomYaraRule {
            file_name: "invalid.yar".to_string(),
            path: std::path::PathBuf::from("invalid.yar"),
            content: r#"
                rule InvalidTestRule {
                    this is not valid yara syntax!
                }
            "#.to_string(),
        };

        let (engine, errors) = YaraScannerEngine::new_with_custom(&[valid_rule, invalid_rule]);
        assert_eq!(engine.custom_rules_count, 1);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("invalid.yar"));
        assert!(engine.rules.is_some());

        // Verify that scanner detects a matching pattern from the rule
        let mut scanner = engine.create_scanner().unwrap();
        let scan_res = scanner.scan(b"here is test_custom_signature_string in buffer").unwrap();
        let matched: Vec<_> = scan_res.matching_rules().map(|r| r.identifier().to_string()).collect();
        assert!(matched.contains(&"ValidTestRule".to_string()));
    }

    #[test]
    fn test_orchard_and_evhate_client_rules_detection() {
        let engine = YaraScannerEngine::new_embedded();
        let mut scanner = engine.create_scanner().unwrap();

        // Test Orchard Client detection via build metadata
        let orchard_build_sample = b"... random data ... orchard_subversion ... more data ... orchard_build ...";
        let scan_orchard_1 = scanner.scan(orchard_build_sample).unwrap();
        let matches_1: Vec<_> = scan_orchard_1.matching_rules().map(|r| r.identifier().to_string()).collect();
        assert!(matches_1.contains(&"Orchard_Client".to_string()), "Orchard must be detected via embedded build metadata");

        // Test Orchard Client detection via mixin handlers
        let orchard_mixin_sample = b"xyz handler$bap000$orchard$aaa ... redirect$bal000$orchard$a ... modify$bde000$orchard$a ... $orchard$aab";
        let scan_orchard_2 = scanner.scan(orchard_mixin_sample).unwrap();
        let matches_2: Vec<_> = scan_orchard_2.matching_rules().map(|r| r.identifier().to_string()).collect();
        assert!(matches_2.contains(&"Orchard_Client".to_string()), "Orchard must be detected via embedded mixin handlers");

        // Test Evhate Client detection via MixinPlugin
        let evhate_sample = b"... /juxxl/evhate/compat/EvhateClientMixinPlugin.classPK ...";
        let scan_evhate = scanner.scan(evhate_sample).unwrap();
        let matches_evhate: Vec<_> = scan_evhate.matching_rules().map(|r| r.identifier().to_string()).collect();
        assert!(matches_evhate.contains(&"Evhate_Client".to_string()), "Evhate must be detected via embedded mixin plugin");
    }

    #[test]
    fn test_custom_yara_unique_namespaces_and_metadata() {
        let rule1 = CustomYaraRule {
            file_name: "file1.yar".to_string(),
            path: std::path::PathBuf::from("file1.yar"),
            content: r#"
                rule DuplicateName {
                    meta:
                        level = "Warning"
                        description = "First custom description"
                    strings:
                        $s = "custom_marker_alpha_991"
                    condition:
                        $s
                }
            "#.to_string(),
        };
        let rule2 = CustomYaraRule {
            file_name: "file2.yar".to_string(),
            path: std::path::PathBuf::from("file2.yar"),
            content: r#"
                rule DuplicateName {
                    meta:
                        level = "Information"
                        description = "Second custom description"
                    strings:
                        $s = "custom_marker_beta_992"
                    condition:
                        $s
                }
            "#.to_string(),
        };

        let (engine, errors) = YaraScannerEngine::new_with_custom(&[rule1, rule2]);
        assert!(errors.is_empty(), "Identical rule names in separate files must not collide: {:?}", errors);
        assert_eq!(engine.custom_rules_count, 2);

        let mut scanner = engine.create_scanner().unwrap();
        let m1 = YaraScannerEngine::scan_slice(&mut scanner, b"hit custom_marker_alpha_991 here");
        let hit1 = m1.iter().find(|m| m.rule_name == "DuplicateName").unwrap();
        assert!(hit1.is_custom);
        assert_eq!(hit1.level, VerdictLevel::Warning);
        assert_eq!(hit1.description.as_deref(), Some("First custom description"));

        let m2 = YaraScannerEngine::scan_slice(&mut scanner, b"hit custom_marker_beta_992 here");
        let hit2 = m2.iter().find(|m| m.rule_name == "DuplicateName").unwrap();
        assert!(hit2.is_custom);
        assert_eq!(hit2.level, VerdictLevel::Information);
        assert_eq!(hit2.description.as_deref(), Some("Second custom description"));

        // Verify c14f4f hex color is suppressed and triggerbot is downgraded to Warning
        let color_matches = YaraScannerEngine::scan_slice(&mut scanner, b"color: #c14f4f;");
        assert!(color_matches.iter().all(|m| m.rule_name != "triggerbot_c14f4f"));

        let tb_matches = YaraScannerEngine::scan_slice(&mut scanner, b"chat: accusing someone of triggerbot");
        for m in tb_matches.iter().filter(|m| m.rule_name == "triggerbot") {
            assert_eq!(m.level, VerdictLevel::Warning);
        }
    }
}

