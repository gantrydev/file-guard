use crate::cli::{Command, RemovalOptions, RuleAction, RulesAction};
use crate::control_api::{ControlCommand, ControlPayload};
use crate::policy::engine::{ManagedRule, RemovalReason, RulePinUpdate, RuleSelection};

pub(super) async fn execute(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Setup { files, apply } => crate::setup::run(&files, apply)?,
        Command::Start => {
            let database_path = crate::rule_store::rule_store_path()?;
            let rule_lease = std::sync::Arc::new(
                crate::rule_store::RuleLease::try_acquire(database_path)?.ok_or_else(|| {
                    anyhow::anyhow!("another learned-rule owner is already active")
                })?,
            );
            let config = crate::config_runtime::load()?;
            let mut d = crate::daemon::Daemon::new(config, rule_lease)?;
            d.start().await?;

            tracing::info!(target: "file_guard", "file-guard running; Ctrl+C or SIGTERM to stop");
            wait_for_shutdown().await?;

            d.stop().await?;
        }
        Command::Agent {
            socket,
            method,
            notify,
        } => {
            // CLI flag wins; else the config's prompt_method; else GUI.
            let config = crate::config_runtime::load().ok();
            let method = method
                .or_else(|| config.as_ref().map(|c| c.settings.prompt_method))
                .unwrap_or(crate::config::PromptMethod::Gui);
            let notify = notify || config.as_ref().map(|c| c.settings.notify).unwrap_or(false);
            tracing::info!(target: "file_guard", "starting file-guard agent");
            crate::prompt::run_agent(method, notify, socket).await?;
        }
        Command::Stop => {
            crate::control::stop()?;
        }
        Command::Status => {
            crate::control::status()?;
        }
        Command::Log { lines, follow } => {
            let config = crate::config_runtime::load()?;
            crate::control::tail_log(&config, lines, follow)?;
        }
        Command::Rules { action } => match action {
            Some(RulesAction::Stale) => review_rules(RuleSelection::Stale, None).await?,
            Some(RulesAction::Prune(options)) => {
                review_rules(RuleSelection::Stale, Some(options)).await?
            }
            Some(RulesAction::Reset(options)) => {
                review_rules(RuleSelection::AllLearned, Some(options)).await?
            }
            None => {
                for (index, rule) in list_managed_rules().await?.iter().enumerate() {
                    print_rule(index, rule);
                }
            }
            Some(RulesAction::Add {
                file,
                binary,
                action,
                access,
                no_pin,
            }) => {
                let binary_name = binary.to_str().ok_or_else(|| {
                    anyhow::anyhow!("rule binary path must be valid UTF-8: {}", binary.display())
                })?;
                let sha256 = if no_pin {
                    None
                } else {
                    match crate::process::integrity::hash_file(&binary) {
                        Ok(h) => Some(h),
                        Err(e) => anyhow::bail!(
                            "cannot hash {} to pin the rule ({e}); pass --no-pin to add it unpinned",
                            binary.display()
                        ),
                    }
                };
                let entry = crate::config::RuleEntry {
                    file: file.clone(),
                    binary: binary_name.to_owned(),
                    action: match action {
                        crate::cli::RuleAction::Allow => crate::config::RuleAction::Allow,
                        crate::cli::RuleAction::Deny => crate::config::RuleAction::Deny,
                    },
                    access,
                    sha256,
                    script: None,
                    script_sha256: None,
                };
                let result =
                    crate::control_api::dispatch(ControlCommand::AddRule { entry }).await?;
                let ControlPayload::Added(added) = result else {
                    anyhow::bail!("control server returned an invalid add-rule response");
                };
                if added {
                    println!("added rule: {} → {}", binary.display(), file);
                } else {
                    println!("rule already exists: {} → {}", binary.display(), file);
                }
            }
            Some(RulesAction::Remove { index }) => {
                let rules = list_managed_rules().await?;
                let (id, _) = learned_rule_at(&rules, index)?;
                let result =
                    crate::control_api::dispatch(ControlCommand::RemoveRule { id }).await?;
                let ControlPayload::Removed(removed) = result else {
                    anyhow::bail!("control server returned an invalid remove-rule response");
                };
                println!(
                    "removed rule {index}: {} → {}",
                    removed.binary, removed.file
                );
            }
            Some(RulesAction::Edit {
                index,
                action,
                access,
                repin,
                no_pin,
            }) => {
                let rules = list_managed_rules().await?;
                let (id, entry) = learned_rule_at(&rules, index)?;
                let action = action.map(|action| match action {
                    RuleAction::Allow => crate::config::RuleAction::Allow,
                    RuleAction::Deny => crate::config::RuleAction::Deny,
                });
                let pin = if no_pin {
                    RulePinUpdate::Unpin
                } else if repin {
                    let binary = std::path::PathBuf::from(&entry.binary);
                    RulePinUpdate::Repin(crate::process::integrity::hash_file(&binary).map_err(
                        |error| anyhow::anyhow!("cannot re-pin {}: {error}", binary.display()),
                    )?)
                } else {
                    RulePinUpdate::Keep
                };
                let binary = entry.binary.clone();
                let file = entry.file.clone();
                let result = crate::control_api::dispatch(ControlCommand::EditRule {
                    id,
                    action,
                    access,
                    pin,
                })
                .await?;
                if !matches!(result, ControlPayload::Replaced) {
                    anyhow::bail!("control server returned an invalid replace-rule response");
                }
                println!("edited rule {index}: {binary} → {file}");
            }
            Some(RulesAction::Find {
                file,
                binary,
                action,
            }) => {
                for (index, rule) in list_managed_rules().await?.iter().enumerate() {
                    let matches_file = file
                        .as_ref()
                        .is_none_or(|file| rule.entry.file.contains(file));
                    let matches_binary = binary
                        .as_ref()
                        .is_none_or(|binary| rule.entry.binary.contains(binary));
                    let matches_action = action.is_none_or(|a| {
                        let want = match a {
                            RuleAction::Allow => crate::config::RuleAction::Allow,
                            RuleAction::Deny => crate::config::RuleAction::Deny,
                        };
                        rule.entry.action == want
                    });
                    if matches_file && matches_binary && matches_action {
                        print_rule(index, rule);
                    }
                }
            }
            Some(RulesAction::Export) => {
                let rules = list_managed_rules()
                    .await?
                    .into_iter()
                    .map(|rule| rule.entry)
                    .collect();
                let rules_toml = crate::config::serialize_rules_document(rules)?;
                if rules_toml.is_empty() {
                    println!("# no rules configured");
                } else {
                    print!("{rules_toml}");
                }
            }
            Some(RulesAction::Import) => {
                use std::io::Read;
                let mut stdin = String::new();
                std::io::stdin()
                    .read_to_string(&mut stdin)
                    .map_err(|e| anyhow::anyhow!("reading stdin: {e}"))?;
                let entries = crate::config::parse_rules_document(&stdin)?;
                let result =
                    crate::control_api::dispatch(ControlCommand::ImportRules { entries }).await?;
                let ControlPayload::Imported(added) = result else {
                    anyhow::bail!("control server returned an invalid import-rules response");
                };
                println!("imported {added} rule(s)");
            }
        },
        Command::Store { file } => {
            let expanded = crate::config_runtime::expand_file_path(&file)?;

            // A live mount means the daemon already guards this path (it
            // captured the original itself); storing again and removing the
            // mountpoint would fight the daemon.
            if crate::control::is_fuse_mount(&expanded) {
                anyhow::bail!(
                    "{} is already guarded by a live file-guard mount; nothing to store.",
                    expanded.display()
                );
            }

            let store: std::sync::Arc<dyn crate::store::BackingStore> =
                std::sync::Arc::from(crate::store::create_store()?);
            crate::transaction::TransactionManager::new(store).store_offline(&expanded)?;
            println!("moved {} into the backing store", expanded.display());
        }
        Command::Restore { file } => {
            let expanded = crate::config_runtime::expand_file_path(&file)?;

            // A live mount means the daemon still owns this path; writing under
            // it fights the daemon and is overwritten when it stops (with
            // restore_on_stop). Stop the daemon instead, which restores it.
            if crate::control::is_fuse_mount(&expanded) {
                anyhow::bail!(
                    "{} is a live file-guard mount; stop the daemon to recover it \
                     (`systemctl stop file-guard` writes it back when restore_on_stop \
                     is set) rather than restoring underneath the mount.",
                    expanded.display()
                );
            }

            let store: std::sync::Arc<dyn crate::store::BackingStore> =
                std::sync::Arc::from(crate::store::create_store()?);
            let manager = crate::transaction::TransactionManager::new(store);
            match manager.restore(&expanded)? {
                crate::transaction::RestoreOutcome::Restored => {
                    println!("restored {}", expanded.display());
                }
                crate::transaction::RestoreOutcome::Missing
                    if std::fs::symlink_metadata(&expanded).is_ok() =>
                {
                    println!(
                        "{} is already on disk; nothing to restore.",
                        expanded.display()
                    );
                }
                crate::transaction::RestoreOutcome::Missing => anyhow::bail!(
                    "no v2 snapshot for {} and no file on disk",
                    expanded.display()
                ),
            }
        }
    }

    Ok(())
}

async fn review_rules(
    selection: RuleSelection,
    options: Option<RemovalOptions>,
) -> anyhow::Result<()> {
    use std::io::{IsTerminal, Write};
    let payload = crate::control_api::dispatch(ControlCommand::ReviewRules { selection }).await?;
    let ControlPayload::Review(review) = payload else {
        anyhow::bail!("control server returned an invalid review response");
    };
    for item in &review {
        let reason = match item.reason {
            RemovalReason::Unwatched => "unwatched file",
            RemovalReason::MissingBinary => "missing binary",
            RemovalReason::MissingScript => "missing script",
            RemovalReason::Reset => "reset",
        };
        print!("[{reason}] ");
        print_rule(item.index, &item.rule);
    }
    let count = review.len();
    let denies = review
        .iter()
        .filter(|item| item.rule.entry.action == crate::config::RuleAction::Deny)
        .count();
    println!("{count} learned rule(s) selected, including {denies} deny rule(s)");
    let Some(options) = options else {
        return Ok(());
    };
    if options.dry_run || count == 0 {
        return Ok(());
    }
    if !options.yes {
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            anyhow::bail!(
                "use --dry-run to review, then --yes to confirm removal without a terminal"
            );
        }
        eprint!("Remove the selected rules? Type yes to confirm: ");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim() != "yes" {
            println!("No rules removed.");
            return Ok(());
        }
    }
    let payload = crate::control_api::dispatch(ControlCommand::RemoveReviewed {
        selection,
        expected: review,
    })
    .await?;
    let ControlPayload::RemovedCount(removed) = payload else {
        anyhow::bail!("control server returned an invalid removal response");
    };
    println!("Removed {removed} learned rule(s).");
    Ok(())
}

async fn list_managed_rules() -> anyhow::Result<Vec<ManagedRule>> {
    let payload = crate::control_api::dispatch(ControlCommand::ListRules).await?;
    let ControlPayload::Rules(rules) = payload else {
        anyhow::bail!("control server returned an invalid list-rules response");
    };
    Ok(rules)
}

fn learned_rule_at(
    rules: &[ManagedRule],
    index: usize,
) -> anyhow::Result<(i64, crate::config::RuleEntry)> {
    let rule = rules.get(index).ok_or_else(|| {
        anyhow::anyhow!(
            "rule index {index} out of range (have {} rule(s))",
            rules.len()
        )
    })?;
    let id = rule.learned_id.ok_or_else(|| {
        anyhow::anyhow!("rule {index} is declarative and read-only; edit FILE_GUARD_CONFIG instead")
    })?;
    Ok((id, rule.entry.clone()))
}

fn print_rule(index: usize, rule: &ManagedRule) {
    let entry = &rule.entry;
    let pinned = if entry.sha256.is_some() || entry.script_sha256.is_some() {
        " (pinned)"
    } else {
        ""
    };
    let source = if rule.learned_id.is_some() {
        "learned"
    } else {
        "config"
    };
    let script = entry
        .script
        .as_deref()
        .map(|path| format!(" {path}"))
        .unwrap_or_default();
    println!(
        "{index:>3}  {action:>5} {access:<10} {binary}{script}  →  {file}{pinned} [{source}]",
        action = match entry.action {
            crate::config::RuleAction::Allow => "allow",
            crate::config::RuleAction::Deny => "deny",
        },
        access = entry.access.label(),
        binary = entry.binary,
        file = entry.file,
    );
}

/// Block until the daemon is asked to shut down. Handles SIGINT (Ctrl-C) and,
/// on Unix, SIGTERM (typically sent by a service manager such as systemd) so
/// the daemon always runs its unmount path instead of being killed with live
/// mounts.
async fn wait_for_shutdown() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r?,
            _ = term.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}
