pub mod aob;
pub mod custom_rules;
pub mod embedded_rules;
pub mod forensics;
pub mod jvm;
pub mod network;
pub mod self_defense;
pub mod tampering;
pub mod yara_engine;

use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};

#[derive(Clone, Debug)]
pub enum ScanEvent {
    Stage {
        name: String,
        step: usize,
        total: usize,
    },
    MemoryProgress {
        scanned_mb: usize,
    },
    Log(String),
    #[allow(dead_code)]
    Finding(ScanFinding),
    Finished(ScanReport),
}

pub fn run_full_scan(report: &mut ScanReport) {
    run_full_scan_with_events(report, |event| match event {
        ScanEvent::Log(msg) => println!("{}", msg),
        ScanEvent::MemoryProgress { scanned_mb: _ } => {}
        _ => {}
    });
}

fn log_msg<E: Fn(ScanEvent)>(
    on_event: &E,
    lang: crate::i18n::Language,
    pl: &str,
    en: &str,
) {
    on_event(ScanEvent::Log(if lang.is_polish() {
        pl.to_string()
    } else {
        en.to_string()
    }));
}

fn run_step_guarded<F, E>(
    module_name: &str,
    lang: crate::i18n::Language,
    report: &mut ScanReport,
    on_event: &E,
    f: F,
) -> bool
where
    F: FnOnce(&mut ScanReport),
    E: Fn(ScanEvent),
{
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        f(report);
    }));
    match res {
        Ok(()) => true,
        Err(payload) => {
            let panic_msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_string()
            };
            let msg = if lang.is_polish() {
                format!(
                    "  [!] Błąd wewnętrzny modułu '{}': {}",
                    module_name, panic_msg
                )
            } else {
                format!(
                    "  [!] Internal error in module '{}': {}",
                    module_name, panic_msg
                )
            };
            on_event(ScanEvent::Log(msg));

            let desc = if lang.is_polish() {
                format!(
                    "Moduł skanowania '{}' napotkał nieoczekiwany błąd i został bezpiecznie pominięty, aby kontynuować skan.",
                    module_name
                )
            } else {
                format!(
                    "Scanner module '{}' encountered an unexpected error and was safely skipped so the scan could continue.",
                    module_name
                )
            };
            report.add(
                ScanFinding::new(
                    format!("Scanner Module Error ({})", module_name),
                    FindingCategory::TamperingAndAntiForensics,
                    VerdictLevel::Warning,
                    desc,
                )
                .with_evidence("Module", module_name.to_string()),
            );
            false
        }
    }
}

pub fn run_full_scan_with_events<F: Fn(ScanEvent) + Send + Sync + 'static>(
    report: &mut ScanReport,
    on_event: F,
) {
    let total_steps = 17;
    let lang = crate::i18n::Language::current();

    // Step 1: Scanner Self-Defense & Anti-Hooking
    on_event(ScanEvent::Stage {
        name: lang.stage_name(1).to_string(),
        step: 1,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Weryfikacja integralności pamięci skanera i funkcji WinAPI (Anti-Hooking Self-Defense)...",
        "  [+] Verifying scanner memory integrity and WinAPI prologues (Anti-Hooking Self-Defense)...",
    );
    run_step_guarded("self_defense", lang, report, &on_event, |r| {
        self_defense::check_scanner_integrity(r);
    });

    // Step 2: YARA Engine & Custom Detection Rules
    on_event(ScanEvent::Stage {
        name: lang.stage_name(2).to_string(),
        step: 2,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Ładowanie silnika reguł detekcji i weryfikacja katalogu /rules...",
        "  [+] Loading detection rule engine and inspecting /rules directory...",
    );
    let custom_rules = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        custom_rules::CustomRulesManager::load,
    ))
    .unwrap_or_else(|_| {
        log_msg(
            &on_event,
            lang,
            "  [!] Błąd ładowania reguł użytkownika — używam tylko reguł wbudowanych.",
            "  [!] Failed to load custom rules — falling back to built-in rules only.",
        );
        custom_rules::CustomRulesManager::default()
    });

    if let Some(ref dir) = custom_rules.rules_dir {
        let msg = if lang.is_polish() {
            format!("  [+] Katalog reguł użytkownika: {}", dir.display())
        } else {
            format!("  [+] Custom rules directory: {}", dir.display())
        };
        on_event(ScanEvent::Log(msg));
    }
    for err in &custom_rules.syntax_errors {
        on_event(ScanEvent::Log(format!("  [-] {}", err)));
    }
    let (yara_engine, yara_errors) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        yara_engine::YaraScannerEngine::new_with_custom(&custom_rules.yara_rules)
    }))
    .unwrap_or_else(|_| {
        log_msg(
            &on_event,
            lang,
            "  [!] Błąd kompilacji reguł YARA — kontynuowanie z pustym silnikiem YARA.",
            "  [!] YARA rule compilation panicked — continuing with empty YARA engine.",
        );
        (
            yara_engine::YaraScannerEngine {
                rules: None,
                compiled_rules_count: 0,
                custom_rules_count: 0,
            },
            Vec::new(),
        )
    });
    for err in yara_errors {
        on_event(ScanEvent::Log(format!("  [-] {}", err)));
    }
    if custom_rules.yara_rules.is_empty() && custom_rules.string_rules.is_empty() {
        let msg = if lang.is_polish() {
            format!(
                "  [✓] Załadowano {} wbudowanych zestawów reguł YARA (brak dodatkowych reguł w /rules).",
                yara_engine.compiled_rules_count
            )
        } else {
            format!(
                "  [✓] Loaded {} built-in YARA rule sets (no additional custom rules in /rules).",
                yara_engine.compiled_rules_count
            )
        };
        on_event(ScanEvent::Log(msg));
    } else {
        let msg = if lang.is_polish() {
            format!(
                "  [✓] Załadowano reguły: {} YARA (w tym {} własnych) oraz {} własnych sygnatur tekstowych (z {} plików).",
                yara_engine.compiled_rules_count,
                yara_engine.custom_rules_count,
                custom_rules.string_rules.len(),
                custom_rules.loaded_files_count
            )
        } else {
            format!(
                "  [✓] Loaded rules: {} YARA ({} custom) and {} custom string signatures (from {} files).",
                yara_engine.compiled_rules_count,
                yara_engine.custom_rules_count,
                custom_rules.string_rules.len(),
                custom_rules.loaded_files_count
            )
        };
        on_event(ScanEvent::Log(msg));
    }

    // Step 3: Minecraft Process, Memory & DLL Hijacking
    on_event(ScanEvent::Stage {
        name: lang.stage_name(3).to_string(),
        step: 3,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie procesów Minecrafta (javaw.exe)...",
        "  [+] Scanning active Minecraft processes (javaw.exe)...",
    );
    let mc_processes = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        jvm::find_minecraft_processes,
    ))
    .unwrap_or_else(|_| {
        log_msg(
            &on_event,
            lang,
            "  [!] Błąd wyszukiwania procesów Minecrafta.",
            "  [!] Failed to enumerate Minecraft processes.",
        );
        Vec::new()
    });

    if mc_processes.is_empty() {
        let finding = ScanFinding::new(
            "Minecraft Not Running",
            FindingCategory::MinecraftRuntime,
            VerdictLevel::Information,
            "No active javaw.exe or java.exe process detected at scan time. Relying on forensic traces.",
        );
        report.add(finding);

        run_step_guarded("jvm_filesystem_artifacts", lang, report, &on_event, |r| {
            jvm::check_cheat_filesystem_artifacts(r);
        });
    } else {
        let mut ran_fs_artifacts_check = false;

        for proc in &mc_processes {
            report.target_processes.push(format!(
                "{} (PID: {}, {})",
                proc.name, proc.pid, proc.client_brand
            ));

            let msg = if lang.is_polish() {
                format!(
                    "  [+] Wykryto instancję Minecrafta (PID: {}, Klient: {}). Inspekcja JVM, pamięci i modułów...",
                    proc.pid, proc.client_brand
                )
            } else {
                format!(
                    "  [+] Detected Minecraft instance (PID: {}, Client: {}). Inspecting JVM, memory & modules...",
                    proc.pid, proc.client_brand
                )
            };
            on_event(ScanEvent::Log(msg));

            let findings_before = report.findings.len();
            let on_event_ref = &on_event;
            let ok = run_step_guarded("jvm_instance", lang, report, &on_event, |r| {
                jvm::scan_minecraft_instance_with_progress(
                    proc,
                    &yara_engine,
                    &custom_rules,
                    r,
                    |mb| {
                        on_event_ref(ScanEvent::MemoryProgress { scanned_mb: mb });
                    },
                );
            });

            // `scan_minecraft_instance_with_progress` returns early on "Minecraft Process Access Denied"
            // before calling `check_cheat_filesystem_artifacts`. Track whether at least one full scan ran it.
            let access_denied_only = report.findings[findings_before..]
                .iter()
                .any(|f| f.name == "Minecraft Process Access Denied");
            if ok && !access_denied_only {
                ran_fs_artifacts_check = true;
            }
        }

        if !ran_fs_artifacts_check {
            run_step_guarded("jvm_filesystem_artifacts", lang, report, &on_event, |r| {
                jvm::check_cheat_filesystem_artifacts(r);
            });
        }
    }

    // Step 4: NTFS USN Journal
    on_event(ScanEvent::Stage {
        name: lang.stage_name(4).to_string(),
        step: 4,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie śladów śledczych USN Journal (NTFS partycje dyskowe)...",
        "  [+] Scanning NTFS USN Journal forensic traces across drives...",
    );
    run_step_guarded("usn_journal", lang, report, &on_event, |r| {
        forensics::usn::scan_all_usn_journals(r);
    });

    // Step 5: Prefetch
    on_event(ScanEvent::Stage {
        name: lang.stage_name(5).to_string(),
        step: 5,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie pamięci podręcznej Windows Prefetch...",
        "  [+] Scanning Windows Prefetch execution cache...",
    );
    run_step_guarded("prefetch", lang, report, &on_event, |r| {
        forensics::prefetch::scan_prefetch(r);
    });

    // Step 6: BAM
    on_event(ScanEvent::Stage {
        name: lang.stage_name(6).to_string(),
        step: 6,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie rejestru wykonania programów BAM...",
        "  [+] Scanning BAM execution registry artifacts...",
    );
    run_step_guarded("bam", lang, report, &on_event, |r| {
        forensics::bam::scan_bam(r);
    });

    // Step 7: Amcache.hve Forensics
    on_event(ScanEvent::Stage {
        name: lang.stage_name(7).to_string(),
        step: 7,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie bazy kompatybilności Amcache.hve (wykonanie i usunięcie z dysku)...",
        "  [+] Scanning Amcache.hve compatibility database (executed & deleted files)...",
    );
    run_step_guarded("amcache", lang, report, &on_event, |r| {
        forensics::amcache::scan_amcache(r);
    });

    // Step 8: MuiCache (Windows Shell Cache & Deleted Applications)
    on_event(ScanEvent::Stage {
        name: lang.stage_name(8).to_string(),
        step: 8,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie pamięci podręcznej powłoki Windows Shell MuiCache...",
        "  [+] Scanning Windows Shell MuiCache artifacts...",
    );
    run_step_guarded("muicache", lang, report, &on_event, |r| {
        forensics::muicache::scan_muicache(r);
    });

    // Step 9: UserAssist (GUI Application Execution History)
    on_event(ScanEvent::Stage {
        name: lang.stage_name(9).to_string(),
        step: 9,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie historii wykonania programów UserAssist (ROT-13)...",
        "  [+] Scanning UserAssist GUI execution history (ROT-13)...",
    );
    run_step_guarded("userassist", lang, report, &on_event, |r| {
        forensics::userassist::scan_userassist(r);
    });

    // Step 10: Recycle Bin ($Recycle.Bin)
    on_event(ScanEvent::Stage {
        name: lang.stage_name(10).to_string(),
        step: 10,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie metadanych indeksów i usuniętych plików w $Recycle.Bin...",
        "  [+] Scanning $Recycle.Bin index metadata and deleted files...",
    );
    run_step_guarded("recycle_bin", lang, report, &on_event, |r| {
        forensics::recycle_bin::scan_recycle_bin(r);
    });

    // Step 11: ShimCache (AppCompatCache)
    on_event(ScanEvent::Stage {
        name: lang.stage_name(11).to_string(),
        step: 11,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie pamięci podręcznej programów ShimCache (AppCompatCache)...",
        "  [+] Scanning ShimCache (AppCompatCache) execution history...",
    );
    run_step_guarded("shimcache", lang, report, &on_event, |r| {
        forensics::shimcache::scan_shimcache(r);
    });

    // Step 12: PowerShell History
    on_event(ScanEvent::Stage {
        name: lang.stage_name(12).to_string(),
        step: 12,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie historii poleceń konsoli PowerShell (narzędzia cleaner / pobieranie)...",
        "  [+] Scanning PowerShell ConsoleHost command history (cleaners / downloaders)...",
    );
    run_step_guarded("powershell_history", lang, report, &on_event, |r| {
        forensics::powershell::scan_powershell_history(r);
    });

    // Step 13: Virtual Disks (VHD/VHDX), RAM Disks & Network Shares
    on_event(ScanEvent::Stage {
        name: lang.stage_name(13).to_string(),
        step: 13,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie udziałów sieciowych (MRU), zdarzeń VHDMP oraz sterowników RAMDisk...",
        "  [+] Scanning network shares (MRU), VHDMP events, and RAMDisk drivers...",
    );
    run_step_guarded("virtual_drives", lang, report, &on_event, |r| {
        forensics::virtual_drives::scan_virtual_and_network_drives(r);
    });

    // Step 14: USB & Removable / MountPoints2
    on_event(ScanEvent::Stage {
        name: lang.stage_name(14).to_string(),
        step: 14,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie podłączeń pamięci USB i punktów montowania (USBSTOR / MountPoints2)...",
        "  [+] Scanning USB storage connections and mount points (USBSTOR / MountPoints2)...",
    );
    run_step_guarded("usbstor", lang, report, &on_event, |r| {
        forensics::usbstor::scan_usbstor(r);
    });

    // Step 15: PcaSvc, Recent LNK, Jump Lists, WER & Zone.Identifier
    on_event(ScanEvent::Stage {
        name: lang.stage_name(15).to_string(),
        step: 15,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie bazy PcaSvc, skrótów Recent, Jump Lists i raportów awarii WER...",
        "  [+] Scanning PcaSvc logs, Recent LNK shortcuts, Jump Lists, and WER crash reports...",
    );
    run_step_guarded("pcasvc", lang, report, &on_event, |r| {
        forensics::pcasvc::scan_pcasvc_logs(r);
    });
    run_step_guarded("recent_lnk", lang, report, &on_event, |r| {
        forensics::recent_lnk::scan_recent_and_ads(r);
    });
    run_step_guarded("jumplists", lang, report, &on_event, |r| {
        forensics::jumplists::scan_jump_lists(r);
    });
    run_step_guarded("wer", lang, report, &on_event, |r| {
        forensics::wer::scan_wer_crash_reports(r);
    });

    // Step 16: Anti-Tampering, BYOVD Drivers & EventLog
    on_event(ScanEvent::Stage {
        name: lang.stage_name(16).to_string(),
        step: 16,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Sprawdzanie podatnych sterowników jądra (BYOVD), trybu Test-Signing oraz EventLog...",
        "  [+] Checking vulnerable kernel drivers (BYOVD), Test-Signing mode, and EventLog...",
    );
    run_step_guarded("tampering", lang, report, &on_event, |r| {
        tampering::check_system_tampering(r);
    });

    // Step 17: Network (TCP Connections, DNS Cache & Hosts file)
    on_event(ScanEvent::Stage {
        name: lang.stage_name(17).to_string(),
        step: 17,
        total: total_steps,
    });
    log_msg(
        &on_event,
        lang,
        "  [+] Skanowanie połączeń TCP, pamięci DNS Cache oraz integralności pliku hosts...",
        "  [+] Scanning active TCP connections, DNS cache history, and hosts file integrity...",
    );
    run_step_guarded("network_tcp", lang, report, &on_event, |r| {
        network::scan_active_connections(r);
    });
    run_step_guarded("network_dns", lang, report, &on_event, |r| {
        network::scan_dns_cache(r);
    });
    run_step_guarded("network_hosts", lang, report, &on_event, |r| {
        network::check_hosts_file_integrity(r);
    });
}
