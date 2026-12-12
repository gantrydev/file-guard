use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};

use crate::config::{Config, DefaultAction, RuleAction, RuleEntry};
use crate::config_runtime;
use crate::policy::rule::{Access, Action, Decision, IdentityPin, Rule, ScriptIdentity};
use crate::policy::session::{ProcessId, SessionState};
use crate::process::identify::ProcessInfo;
use crate::prompt::PromptClient;
use crate::prompt::types::UserChoice;
use crate::rule_store::RuleRepository;
use std::sync::Arc;

pub struct PolicyEngine {
    pub rules: RuleManager,
    session: SessionState,
    prompter: Arc<PromptClient>,
    /// Action applied when a prompt times out / the agent is unreachable.
    global_default: DefaultAction,
    /// Per-watched-file overrides of `global_default`.
    file_defaults: HashMap<PathBuf, DefaultAction>,
}

pub struct RuleManager {
    rules: RwLock<Vec<ActiveRule>>,
    rule_store: Arc<dyn RuleRepository>,
    watched: HashSet<PathBuf>,
}

struct ActiveRule {
    entry: RuleEntry,
    compiled: Rule,
    learned_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManagedRule {
    pub entry: RuleEntry,
    pub learned_id: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSelection {
    Stale,
    AllLearned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalReason {
    Unwatched,
    MissingBinary,
    MissingScript,
    Reset,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReviewedRule {
    pub index: usize,
    pub rule: ManagedRule,
    pub reason: RemovalReason,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", content = "sha256", rename_all = "snake_case")]
pub enum RulePinUpdate {
    Keep,
    Repin(String),
    Unpin,
}

impl PolicyEngine {
    pub fn new(
        config: &Config,
        prompter: Arc<PromptClient>,
        rule_store: Arc<dyn RuleRepository>,
    ) -> anyhow::Result<Self> {
        let mut file_defaults = HashMap::new();
        for watch in &config.watch {
            if let Some(default) = watch.default_action {
                file_defaults.insert(
                    crate::secure_file::absolute_lexical(&config_runtime::expand_path(
                        &watch.path,
                    )?)?,
                    default,
                );
            }
        }

        Ok(Self {
            rules: RuleManager::new(config, rule_store)?,
            session: SessionState::new(),
            prompter,
            global_default: config.settings.default_action,
            file_defaults,
        })
    }

    /// The fallback action for `file`: its per-watch override, else the global.
    fn default_for(&self, file: &Path) -> DefaultAction {
        self.file_defaults
            .get(file)
            .copied()
            .unwrap_or(self.global_default)
    }

    /// Evaluate an `open()` that may need to read, write, or both, prompting the
    /// user **at most once** for the whole open.
    ///
    /// Each required direction is first resolved non-interactively against
    /// persistent rules and session grants, so the read-vs-write distinction is
    /// still enforced (a write-only rule never authorizes a read, and a deny
    /// rule wins outright). Only if some required direction is still unresolved
    /// do we prompt - once - and apply that single decision to the whole open,
    /// rather than firing a separate dialog (and audit line) per direction as a
    /// naive read-then-write gate would for an `O_RDWR` open of e.g. an sqlite
    /// credential DB.
    pub async fn evaluate_open(
        &self,
        process: &ProcessInfo,
        watched_file: &Path,
        needs_read: bool,
        needs_write: bool,
    ) -> Decision {
        let proc_id = ProcessId::from(process);

        let mut pending = None;
        for (needed, access) in [(needs_read, Access::Read), (needs_write, Access::Write)] {
            if !needed {
                continue;
            }
            match self.rules.lookup_rule(process, watched_file, access) {
                // A persistent deny on any required direction denies the open.
                Some(Action::Deny) => return Decision::DenyAlways,
                Some(Action::Allow) => continue,
                None => {
                    if !self
                        .session
                        .is_session_allowed(&proc_id, watched_file, access)
                    {
                        pending = Some(match pending {
                            None => access,
                            Some(_) => Access::Any,
                        });
                    }
                }
            }
        }

        let Some(prompt_access) = pending else {
            return Decision::AllowAlways;
        };
        self.prompt_and_apply(process, proc_id, watched_file, prompt_access)
            .await
    }

    async fn prompt_and_apply(
        &self,
        process: &ProcessInfo,
        proc_id: ProcessId,
        watched_file: &Path,
        prompt_access: Access,
    ) -> Decision {
        let choice = self
            .prompter
            .prompt(
                process,
                watched_file,
                prompt_access,
                self.default_for(watched_file),
            )
            .await;

        match choice {
            UserChoice::AllowOnce => Decision::AllowOnce,
            UserChoice::AllowAlways => {
                match self.persist_rule(process, watched_file, prompt_access, Action::Allow) {
                    Ok(()) => Decision::AllowAlways,
                    Err(error) => {
                        tracing::warn!(
                            "permanent allow for {} was not persisted ({error}); allowing once",
                            process.binary_path.display()
                        );
                        Decision::AllowOnce
                    }
                }
            }
            UserChoice::AllowSession => {
                self.session
                    .grant_session(proc_id, watched_file.to_path_buf(), prompt_access);
                Decision::AllowSession
            }
            UserChoice::DenyOnce => Decision::DenyOnce,
            UserChoice::DenyAlways => {
                match self.persist_rule(process, watched_file, prompt_access, Action::Deny) {
                    Ok(()) => Decision::DenyAlways,
                    Err(error) => {
                        tracing::warn!(
                            "permanent deny for {} was not persisted ({error}); denying once",
                            process.binary_path.display()
                        );
                        Decision::DenyOnce
                    }
                }
            }
        }
    }

    fn persist_rule(
        &self,
        process: &ProcessInfo,
        file: &Path,
        access: Access,
        action: Action,
    ) -> anyhow::Result<()> {
        if crate::process::identify::is_interpreter(&process.binary_name)
            && process.script.is_none()
        {
            anyhow::bail!("cannot create a permanent interpreter rule without a resolved script");
        }
        let script = process
            .script
            .as_ref()
            .map(|path| -> anyhow::Result<ScriptIdentity> {
                let script_path = path.to_str().ok_or_else(|| {
                    anyhow::anyhow!("rule script path must be valid UTF-8: {}", path.display())
                })?;
                crate::process::integrity::hash_file(path)
                    .map(|sha256| ScriptIdentity {
                        path: script_path.to_owned(),
                        pin: IdentityPin::Sha256(sha256),
                    })
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "cannot hash script {} to create a permanent rule: {error}",
                            path.display()
                        )
                    })
            })
            .transpose()?;

        self.rules.add_persistent_rule(Rule {
            file: file.to_path_buf(),
            binary: process.binary_path.clone(),
            action,
            access,
            identity: IdentityPin::Sha256(process.binary_sha256.clone()),
            script,
        })
    }
}

impl RuleManager {
    pub fn new(config: &Config, rule_store: Arc<dyn RuleRepository>) -> anyhow::Result<Self> {
        let mut rules = config
            .rule
            .iter()
            .cloned()
            .map(|entry| {
                let (entry, compiled) = prepare_rule_entry(entry)?;
                Ok(ActiveRule {
                    compiled,
                    entry,
                    learned_id: None,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let learned = rule_store
            .list()?
            .into_iter()
            .map(|stored| {
                let (entry, compiled) = prepare_rule_entry(stored.entry)?;
                Ok(ActiveRule {
                    compiled,
                    entry,
                    learned_id: Some(stored.id),
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        rules.extend(learned);

        Ok(Self {
            rules: RwLock::new(rules),
            rule_store,
            watched: config_runtime::watched_paths(config)?
                .iter()
                .map(|path| crate::secure_file::absolute_lexical(path))
                .collect::<std::io::Result<_>>()?,
        })
    }

    fn lookup_rule(&self, process: &ProcessInfo, file: &Path, req: Access) -> Option<Action> {
        let rules = self.rules.read().unwrap();
        let mut matched_allow = false;
        for rule in rules.iter().filter(|rule| {
            rule.compiled.file == file
                && rule.compiled.binary == process.binary_path
                && rule.compiled.access.covers(req)
        }) {
            if !self.identity_matches(&rule.compiled, process) {
                continue;
            }
            match rule.compiled.action {
                Action::Deny => return Some(Action::Deny),
                Action::Allow => matched_allow = true,
            }
        }
        matched_allow.then_some(Action::Allow)
    }

    /// Whether a rule's pinned identity matches the calling process.
    ///
    /// A pin **mismatch is a non-match (re-prompt), not a deny** - so a
    /// legitimately rebuilt/upgraded binary re-authorizes interactively instead
    /// of being hard-blocked. An explicitly unpinned rule matches on path alone.
    fn identity_matches(&self, rule: &Rule, process: &ProcessInfo) -> bool {
        match &rule.identity {
            IdentityPin::Unpinned => warn_unpinned_once(&rule.binary),
            IdentityPin::Sha256(expected) if &process.binary_sha256 == expected => {}
            IdentityPin::Sha256(_) => {
                tracing::info!(
                    "binary {} changed since its rule was pinned - re-prompting",
                    process.binary_path.display()
                );
                return false;
            }
        }

        if let Some(expected) = &rule.script {
            let actual = process.script.as_deref().and_then(Path::to_str);
            if actual != Some(expected.path.as_str()) {
                tracing::info!(
                    "interpreter {} is running a different script than its rule pinned - re-prompting",
                    process.binary_path.display()
                );
                return false;
            }

            match &expected.pin {
                IdentityPin::Unpinned => warn_unpinned_script_once(Path::new(&expected.path)),
                IdentityPin::Sha256(expected_hash) => {
                    let Some(script) = &process.script else {
                        return false;
                    };
                    match crate::process::integrity::hash_file(script) {
                        Ok(actual) if &actual == expected_hash => {}
                        Ok(_) => {
                            tracing::info!(
                                "script {} changed since its rule was pinned - re-prompting",
                                script.display()
                            );
                            return false;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "cannot hash script {} to verify its rule ({e}) - re-prompting",
                                script.display()
                            );
                            return false;
                        }
                    }
                }
            }
        }

        true
    }

    /// Add a new persistent rule to the daemon-owned learned-rule store.
    pub fn add_persistent_rule(&self, rule: Rule) -> anyhow::Result<()> {
        let entry = crate::config::RuleEntry {
            file: rule
                .file
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("rule file path must be valid UTF-8"))?
                .to_owned(),
            binary: rule
                .binary
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("rule binary path must be valid UTF-8"))?
                .to_owned(),
            action: match rule.action {
                Action::Allow => RuleAction::Allow,
                Action::Deny => RuleAction::Deny,
            },
            access: rule.access,
            sha256: rule.identity.sha256().map(str::to_owned),
            script: rule.script.as_ref().map(|identity| identity.path.clone()),
            script_sha256: rule
                .script
                .as_ref()
                .and_then(|identity| identity.pin.sha256().map(str::to_owned)),
        };
        self.add_managed_rule(entry).map(drop)
    }

    pub fn managed_rules(&self) -> Vec<ManagedRule> {
        self.rules
            .read()
            .unwrap()
            .iter()
            .map(|rule| ManagedRule {
                entry: rule.entry.clone(),
                learned_id: rule.learned_id,
            })
            .collect()
    }

    pub fn add_managed_rule(&self, entry: RuleEntry) -> anyhow::Result<bool> {
        let (entry, compiled) = prepare_rule_entry(entry)?;
        let mut rules = self.rules.write().unwrap();
        if rules.iter().any(|active| active.entry == entry) {
            return Ok(false);
        }
        let Some(stored) = self.rule_store.insert(&entry)? else {
            return Ok(false);
        };
        rules.push(ActiveRule {
            entry,
            compiled,
            learned_id: Some(stored.id),
        });
        Ok(true)
    }

    pub fn import_managed_rules(&self, entries: Vec<RuleEntry>) -> anyhow::Result<usize> {
        let prepared = entries
            .into_iter()
            .map(prepare_rule_entry)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut rules = self.rules.write().unwrap();
        let new_entries = prepared
            .iter()
            .map(|(entry, _)| entry)
            .filter(|entry| !rules.iter().any(|active| active.entry == **entry))
            .cloned()
            .collect::<Vec<_>>();
        let inserted = self.rule_store.insert_many(&new_entries)?;
        let added = inserted.len();
        for stored in inserted {
            let compiled = prepared
                .iter()
                .find(|(entry, _)| entry == &stored.entry)
                .map(|(_, compiled)| compiled.clone())
                .ok_or_else(|| anyhow::anyhow!("rule repository returned an unknown rule"))?;
            rules.push(ActiveRule {
                compiled,
                entry: stored.entry,
                learned_id: Some(stored.id),
            });
        }
        Ok(added)
    }

    pub fn edit_managed_rule(
        &self,
        id: i64,
        action: Option<RuleAction>,
        access: Option<Access>,
        pin: RulePinUpdate,
    ) -> anyhow::Result<RuleEntry> {
        let mut rules = self.rules.write().unwrap();
        let index = rules
            .iter()
            .position(|rule| rule.learned_id == Some(id))
            .ok_or_else(|| anyhow::anyhow!("learned rule {id} is not active"))?;
        let (entry, compiled) = prepare_rule_entry(apply_rule_edit(
            rules[index].entry.clone(),
            action,
            access,
            pin,
        ))?;
        if rules
            .iter()
            .any(|active| active.learned_id != Some(id) && active.entry == entry)
        {
            anyhow::bail!("an identical rule already exists");
        }
        self.rule_store.replace(id, &entry)?;
        let active = &mut rules[index];
        active.entry = entry.clone();
        active.compiled = compiled;
        Ok(entry)
    }

    pub fn remove_managed_rule(&self, id: i64) -> anyhow::Result<RuleEntry> {
        let mut rules = self.rules.write().unwrap();
        let index = rules
            .iter()
            .position(|rule| rule.learned_id == Some(id))
            .ok_or_else(|| anyhow::anyhow!("learned rule {id} is not active"))?;
        self.rule_store.remove(&[id])?;
        Ok(rules.remove(index).entry)
    }

    pub fn review(&self, selection: RuleSelection) -> anyhow::Result<Vec<ReviewedRule>> {
        self.select_rules(selection, &self.managed_rules())
    }

    fn select_rules(
        &self,
        selection: RuleSelection,
        snapshot: &[ManagedRule],
    ) -> anyhow::Result<Vec<ReviewedRule>> {
        let mut reviewed = Vec::new();
        for (index, rule) in snapshot.iter().enumerate() {
            if rule.learned_id.is_none() {
                continue;
            }
            let entry = &rule.entry;
            let reason = if selection == RuleSelection::AllLearned {
                RemovalReason::Reset
            } else if !self.watched.contains(Path::new(&entry.file)) {
                RemovalReason::Unwatched
            } else if missing(&entry.binary)? {
                RemovalReason::MissingBinary
            } else if let Some(script) = &entry.script
                && missing(script)?
            {
                RemovalReason::MissingScript
            } else {
                continue;
            };
            reviewed.push(ReviewedRule {
                index,
                rule: rule.clone(),
                reason,
            });
        }
        Ok(reviewed)
    }

    pub fn remove_reviewed(
        &self,
        selection: RuleSelection,
        expected: &[ReviewedRule],
    ) -> anyhow::Result<usize> {
        let snapshot = self.managed_rules();
        if self.select_rules(selection, &snapshot)? != expected {
            anyhow::bail!("rule selection changed; review it again");
        }
        let mut rules = self.rules.write().unwrap();
        if rules.len() != snapshot.len()
            || rules.iter().zip(snapshot).any(|(active, before)| {
                active.learned_id != before.learned_id || active.entry != before.entry
            })
        {
            anyhow::bail!("rule list changed; review it again");
        }
        let ids: Vec<_> = expected
            .iter()
            .filter_map(|item| item.rule.learned_id)
            .collect();
        self.rule_store.remove(&ids)?;
        for item in expected.iter().rev() {
            rules.remove(item.index);
        }
        Ok(ids.len())
    }
}

fn missing(path: &str) -> anyhow::Result<bool> {
    Path::new(path)
        .try_exists()
        .map(|exists| !exists)
        .map_err(|error| anyhow::anyhow!("cannot check {path}: {error}"))
}

fn apply_rule_edit(
    mut entry: RuleEntry,
    action: Option<RuleAction>,
    access: Option<Access>,
    pin: RulePinUpdate,
) -> RuleEntry {
    if let Some(action) = action {
        entry.action = action;
    }
    if let Some(access) = access {
        entry.access = access;
    }
    match pin {
        RulePinUpdate::Keep => {}
        RulePinUpdate::Repin(sha256) => entry.sha256 = Some(sha256),
        RulePinUpdate::Unpin => {
            entry.sha256 = None;
            entry.script_sha256 = None;
        }
    }
    entry
}

fn prepare_rule_entry(mut entry: RuleEntry) -> anyhow::Result<(RuleEntry, Rule)> {
    normalize_hash(&mut entry.sha256, "sha256")?;
    normalize_hash(&mut entry.script_sha256, "script_sha256")?;
    let compiled = rule_from_entry(&entry)?;
    entry.file = compiled
        .file
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("rule file path must be valid UTF-8"))?
        .to_owned();
    entry.script = compiled.script.as_ref().map(|script| script.path.clone());
    Ok((entry, compiled))
}

fn normalize_hash(value: &mut Option<String>, field: &str) -> anyhow::Result<()> {
    if let Some(hash) = value {
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            anyhow::bail!("rule {field} must be a 64-character hexadecimal SHA-256");
        }
        hash.make_ascii_lowercase();
    }
    Ok(())
}

fn rule_from_entry(entry: &RuleEntry) -> anyhow::Result<Rule> {
    let file = config_runtime::expand_path(&entry.file)?;
    if !file.is_absolute() {
        anyhow::bail!("rule file path must be absolute: {}", entry.file);
    }
    let file = crate::secure_file::absolute_lexical(&file)?;
    let binary = PathBuf::from(&entry.binary);
    if !binary.is_absolute() {
        anyhow::bail!("rule binary path must be absolute: {}", entry.binary);
    }
    let identity = identity_pin(entry.sha256.as_deref(), "sha256")?;
    let script = match (&entry.script, entry.script_sha256.as_deref()) {
        (None, Some(_)) => anyhow::bail!("script_sha256 requires a script path"),
        (None, None) => None,
        (Some(path), hash) => {
            if !Path::new(path).is_absolute() {
                anyhow::bail!("rule script path must be absolute: {path}");
            }
            Some(ScriptIdentity {
                path: crate::secure_file::absolute_lexical(Path::new(path))?
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("rule script path must be valid UTF-8"))?
                    .to_owned(),
                pin: identity_pin(hash, "script_sha256")?,
            })
        }
    };
    Ok(Rule {
        file,
        binary,
        action: match entry.action {
            RuleAction::Allow => Action::Allow,
            RuleAction::Deny => Action::Deny,
        },
        access: entry.access,
        identity,
        script,
    })
}

fn identity_pin(value: Option<&str>, field: &str) -> anyhow::Result<IdentityPin> {
    match value {
        None => Ok(IdentityPin::Unpinned),
        Some(value) if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            Ok(IdentityPin::Sha256(value.to_ascii_lowercase()))
        }
        Some(_) => anyhow::bail!("rule {field} must be a 64-character hexadecimal SHA-256"),
    }
}

/// Warn once per binary path that a rule isn't identity-pinned, so the log
/// isn't spammed on the access hot path.
fn warn_unpinned_once(binary: &Path) {
    static WARNED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let mut warned = WARNED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap();
    if warned.insert(binary.to_path_buf()) {
        tracing::warn!(
            "rule for {} is not identity-pinned (path-only); it authorizes \
             any binary at that path",
            binary.display()
        );
    }
}

fn warn_unpinned_script_once(script: &Path) {
    static WARNED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let mut warned = WARNED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap();
    if warned.insert(script.to_path_buf()) {
        tracing::warn!(
            "script rule for {} is path-only; it does not verify script contents",
            script.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::identify::ProcessInfo;
    use crate::rule_store::MemoryRuleStore;
    use std::io::Write;
    use std::sync::Arc;
    use std::time::Duration;

    fn engine() -> PolicyEngine {
        let config: Config = toml::from_str("watch = []\n[settings]\n").unwrap();
        let client = Arc::new(crate::prompt::PromptClient::new(
            PathBuf::from("/nonexistent.sock"),
            Duration::from_secs(1),
            0,
        ));
        PolicyEngine::new(&config, client, Arc::new(MemoryRuleStore::new())).unwrap()
    }

    fn info_for(binary: &Path) -> ProcessInfo {
        ProcessInfo {
            pid: 1,
            start_time: 1,
            binary_path: binary.to_path_buf(),
            binary_name: "x".into(),
            binary_sha256: crate::process::integrity::hash_file(binary)
                .unwrap_or_else(|_| "0".repeat(64)),
            script: None,
            parent_chain: vec![],
        }
    }

    async fn decide(
        engine: &mut PolicyEngine,
        process: &ProcessInfo,
        requested: Access,
        expected_prompt: Access,
        choice: UserChoice,
    ) -> Decision {
        use crate::prompt::protocol::{
            AgentRequest, AgentResponse, PROTOCOL_VERSION, PromptOutcome, read_json_line,
            write_json_line,
        };
        let dir = crate::testing::temp_dir("scope");
        let socket = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        engine.prompter = Arc::new(PromptClient::new(
            socket,
            Duration::from_secs(2),
            rustix::process::geteuid().as_raw(),
        ));
        let agent = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request: AgentRequest = read_json_line(&mut stream).await.unwrap();
            write_json_line(
                &mut stream,
                &AgentResponse {
                    v: PROTOCOL_VERSION,
                    id: request.id,
                    outcome: PromptOutcome::Decided(choice),
                },
            )
            .await
            .unwrap();
            request.access
        });
        let result = engine
            .evaluate_open(
                process,
                Path::new("/f"),
                requested.covers(Access::Read),
                requested.covers(Access::Write),
            )
            .await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), agent)
                .await
                .unwrap()
                .unwrap(),
            expected_prompt
        );
        result
    }

    #[tokio::test]
    async fn remembered_choices_cover_only_the_prompted_directions() {
        let process = info_for(Path::new("/tool"));
        let file = Path::new("/f");
        for requested in [Access::Read, Access::Write, Access::Any] {
            for choice in [
                UserChoice::AllowAlways,
                UserChoice::DenyAlways,
                UserChoice::AllowSession,
            ] {
                let mut eng = engine();
                let result = decide(&mut eng, &process, requested, requested, choice).await;
                assert_eq!(result.is_allowed(), choice != UserChoice::DenyAlways);
                for direction in [Access::Read, Access::Write] {
                    let covered = requested.covers(direction);
                    let rule = match choice {
                        UserChoice::AllowAlways if covered => Some(Action::Allow),
                        UserChoice::DenyAlways if covered => Some(Action::Deny),
                        _ => None,
                    };
                    assert_eq!(eng.rules.lookup_rule(&process, file, direction), rule);
                    assert_eq!(
                        eng.session
                            .is_session_allowed(&ProcessId::from(&process), file, direction),
                        covered && choice == UserChoice::AllowSession,
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn mixed_open_does_not_promote_or_override_a_process_grant() {
        let process = info_for(Path::new("/tool"));
        let file = Path::new("/f");
        for choice in [UserChoice::AllowAlways, UserChoice::DenyAlways] {
            let mut eng = engine();
            eng.session
                .grant_session(ProcessId::from(&process), file.into(), Access::Read);
            let decision = decide(&mut eng, &process, Access::Any, Access::Write, choice).await;
            assert_eq!(decision.is_allowed(), choice == UserChoice::AllowAlways);
            assert_eq!(eng.rules.managed_rules()[0].entry.access, Access::Write);
            assert!(
                eng.evaluate_open(&process, file, true, false)
                    .await
                    .is_allowed()
            );
        }
    }

    fn rule_for(binary: &Path, sha256: Option<String>) -> Rule {
        Rule {
            file: PathBuf::from("/f"),
            binary: binary.to_path_buf(),
            action: Action::Allow,
            access: Access::Read,
            identity: IdentityPin::from_sha256(sha256),
            script: None,
        }
    }

    fn entry_for(binary: &Path, action: RuleAction) -> RuleEntry {
        RuleEntry {
            file: "/f".into(),
            binary: binary.to_string_lossy().into_owned(),
            action,
            access: Access::Read,
            sha256: None,
            script: None,
            script_sha256: None,
        }
    }

    #[test]
    fn sha256_mismatch_is_a_nonmatch_not_a_deny() {
        let directory = crate::testing::temp_dir("engine");
        let bin = directory.path().join("binary");
        std::fs::File::create(&bin)
            .unwrap()
            .write_all(b"v1")
            .unwrap();

        let eng = engine();
        let pinned = crate::process::integrity::hash_file(&bin).unwrap();

        // Correct pin → matches.
        assert!(
            eng.rules
                .identity_matches(&rule_for(&bin, Some(pinned.clone())), &info_for(&bin))
        );

        // Binary changed (different length busts the hash cache) → the rule no
        // longer matches, so evaluate() falls through to a fresh prompt. This is
        // a non-match (re-prompt), NOT a deny - the load-bearing invariant that
        // keeps a rebuilt binary from being hard-blocked.
        std::fs::File::create(&bin)
            .unwrap()
            .write_all(b"v2-longer")
            .unwrap();
        let changed = info_for(&bin);
        assert!(
            !eng.rules
                .identity_matches(&rule_for(&bin, Some(pinned)), &changed)
        );

        // Unpinned rule matches on path alone.
        assert!(eng.rules.identity_matches(&rule_for(&bin, None), &changed));

        std::fs::remove_file(&bin).ok();
    }

    #[test]
    fn script_content_change_is_a_nonmatch() {
        let directory = crate::testing::temp_dir("script-pin");
        let dir = directory.path();
        let bin = dir.join(format!("fg-interp-{}", std::process::id()));
        let script = dir.join(format!("fg-prog-{}.py", std::process::id()));
        std::fs::write(&bin, b"interp").unwrap();
        std::fs::write(&script, b"print('v1')").unwrap();

        let eng = engine();
        let bin_hash = crate::process::integrity::hash_file(&bin).unwrap();
        let script_hash = crate::process::integrity::hash_file(&script).unwrap();

        let mut info = info_for(&bin);
        info.script = Some(script.clone());

        let rule = |script_sha256| Rule {
            file: PathBuf::from("/f"),
            binary: bin.clone(),
            action: Action::Allow,
            access: Access::Read,
            identity: IdentityPin::Sha256(bin_hash.clone()),
            script: Some(ScriptIdentity {
                path: script.to_string_lossy().into_owned(),
                pin: IdentityPin::from_sha256(script_sha256),
            }),
        };

        // Matching script content → matches.
        assert!(
            eng.rules
                .identity_matches(&rule(Some(script_hash.clone())), &info)
        );

        // Edited in place at the same path → no match (re-prompt).
        std::fs::write(&script, b"print('v2-longer')").unwrap();
        assert!(!eng.rules.identity_matches(&rule(Some(script_hash)), &info));

        // No script pin → content is not checked (path pin still holds).
        assert!(eng.rules.identity_matches(&rule(None), &info));

        std::fs::remove_file(&bin).ok();
        std::fs::remove_file(&script).ok();
    }

    #[test]
    fn unpinned_interpreter_rule_still_checks_its_script_pin() {
        let directory = crate::testing::temp_dir("unpinned-interpreter");
        let dir = directory.path();
        let bin = dir.join(format!("fg-unpinned-interp-{}", std::process::id()));
        let script = dir.join(format!("fg-unpinned-prog-{}.py", std::process::id()));
        std::fs::write(&bin, b"interp").unwrap();
        std::fs::write(&script, b"print('v1')").unwrap();

        let eng = engine();
        let script_hash = crate::process::integrity::hash_file(&script).unwrap();
        let mut info = info_for(&bin);
        info.script = Some(script.clone());
        let rule = Rule {
            file: PathBuf::from("/f"),
            binary: bin.clone(),
            action: Action::Allow,
            access: Access::Read,
            identity: IdentityPin::Unpinned,
            script: Some(ScriptIdentity {
                path: script.to_string_lossy().into_owned(),
                pin: IdentityPin::Sha256(script_hash),
            }),
        };

        std::fs::write(&script, b"print('v2-longer')").unwrap();
        assert!(!eng.rules.identity_matches(&rule, &info));

        std::fs::remove_file(&bin).ok();
        std::fs::remove_file(&script).ok();
    }

    #[test]
    fn failed_script_identity_capture_does_not_create_a_rule() {
        let eng = engine();
        let missing = PathBuf::from(format!(
            "/nonexistent/file-guard-script-{}",
            std::process::id()
        ));
        let mut process = info_for(Path::new("/usr/bin/tool"));
        process.script = Some(missing);

        assert!(
            eng.persist_rule(&process, Path::new("/f"), Access::Any, Action::Allow)
                .is_err()
        );
        assert!(eng.rules.rules.read().unwrap().is_empty());
    }

    #[test]
    fn resolved_javascript_grants_persist_and_remain_script_scoped() {
        let directory = crate::testing::temp_dir("runtime-grant");
        let script = directory.path().join("worker.js");
        let other_script = directory.path().join("other.js");
        std::fs::write(&script, b"console.log('worker')").unwrap();
        std::fs::write(&other_script, b"console.log('other')").unwrap();
        let file = Path::new("/protected");
        for runtime in ["node", "nodejs", "bun", "deno"] {
            let eng = engine();
            let binary = directory.path().join(runtime);
            std::fs::write(&binary, b"runtime").unwrap();
            let mut process = info_for(&binary);
            process.binary_name = runtime.into();
            process.script = Some(script.clone());
            eng.persist_rule(&process, file, Access::Any, Action::Allow)
                .unwrap();
            assert_eq!(eng.rules.managed_rules().len(), 1);
            for access in [Access::Read, Access::Write] {
                assert_eq!(
                    eng.rules.lookup_rule(&process, file, access),
                    Some(Action::Allow)
                );
            }
            process.script = Some(other_script.clone());
            assert_eq!(eng.rules.lookup_rule(&process, file, Access::Read), None);
            process.script = None;
            assert_eq!(eng.rules.lookup_rule(&process, file, Access::Read), None);
        }
    }

    #[test]
    fn unresolved_interpreter_does_not_create_a_permanent_grant() {
        let eng = engine();
        let mut process = info_for(Path::new("/usr/bin/tool"));
        for name in [
            "node",
            "nodejs",
            "bun",
            "deno",
            "python3",
            "perl5.36.0",
            "ruby3.2",
            "php8.2",
            "lua5.4",
            "tclsh8.6",
        ] {
            process.binary_name = name.into();
            assert!(
                eng.persist_rule(&process, Path::new("/f"), Access::Any, Action::Allow)
                    .is_err(),
                "{name}"
            );
        }
        assert!(eng.rules.managed_rules().is_empty());
    }

    #[test]
    fn non_utf8_paths_do_not_create_permanent_rules() {
        use std::os::unix::ffi::OsStrExt;
        let eng = engine();
        let invalid = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/tool-\xff"));
        let mut process = info_for(Path::new("/usr/bin/tool"));
        process.binary_path = invalid.to_path_buf();
        assert!(
            eng.persist_rule(&process, Path::new("/f"), Access::Any, Action::Allow)
                .is_err()
        );
        process.binary_path = PathBuf::from("/usr/bin/tool");
        assert!(
            eng.persist_rule(&process, invalid, Access::Any, Action::Allow)
                .is_err()
        );
        process.script = Some(invalid.to_path_buf());
        assert!(
            eng.persist_rule(&process, Path::new("/f"), Access::Any, Action::Allow)
                .is_err()
        );
        assert!(eng.rules.managed_rules().is_empty());
        let mut rule = rule_for(&process.binary_path, None);
        rule.script = Some(ScriptIdentity {
            path: "/tmp/tool-\u{fffd}".into(),
            pin: IdentityPin::Unpinned,
        });
        assert!(!eng.rules.identity_matches(&rule, &process));
    }

    #[test]
    fn normalized_paths_are_persisted_and_deduplicated() {
        let eng = engine();
        let mut entry = entry_for(Path::new("/usr/bin/tool"), RuleAction::Allow);
        entry.file = "/tmp/../tmp/credential".into();
        entry.script = Some("/scripts/../program.py".into());
        assert!(eng.rules.add_managed_rule(entry.clone()).unwrap());
        entry.file = "/tmp/credential".into();
        entry.script = Some("/program.py".into());
        assert!(!eng.rules.add_managed_rule(entry.clone()).unwrap());
        assert_eq!(eng.rules.managed_rules()[0].entry, entry);
        assert_eq!(eng.rules.rule_store.list().unwrap()[0].entry, entry);
    }

    #[test]
    fn normalized_mount_paths_retain_denies_and_watch_defaults() {
        let config: Config = toml::from_str(
            "[settings]\ndefault_action = \"allow\"\n\
             [[watch]]\npath = \"/tmp/../tmp/credential\"\ndefault_action = \"deny\"\n\
             [[rule]]\nfile = \"/tmp/../tmp/credential\"\nbinary = \"/usr/bin/tool\"\naction = \"deny\"\n",
        ).unwrap();
        let client = Arc::new(PromptClient::new(
            PathBuf::from("/nonexistent.sock"),
            Duration::from_millis(50),
            0,
        ));
        let eng = PolicyEngine::new(&config, client, Arc::new(MemoryRuleStore::new())).unwrap();
        let file = Path::new("/tmp/credential");
        assert_eq!(eng.default_for(file), DefaultAction::Deny);
        let process = info_for(Path::new("/usr/bin/tool"));
        assert_eq!(
            eng.rules.lookup_rule(&process, file, Access::Read),
            Some(Action::Deny)
        );
    }

    #[test]
    fn deny_wins_independent_of_rule_order() {
        let binary = Path::new("/usr/bin/tool");
        let process = info_for(binary);
        for actions in [
            [RuleAction::Allow, RuleAction::Deny],
            [RuleAction::Deny, RuleAction::Allow],
        ] {
            let eng = engine();
            for action in actions {
                assert!(
                    eng.rules
                        .add_managed_rule(entry_for(binary, action))
                        .unwrap()
                );
            }
            assert_eq!(
                eng.rules
                    .lookup_rule(&process, Path::new("/f"), Access::Read),
                Some(Action::Deny)
            );
        }
    }

    #[test]
    fn prune_rechecks_files_and_leaves_config_and_live_rules_intact() {
        let dir = crate::testing::temp_dir("prune");
        let binary = dir.path().join("tool");
        let script = dir.path().join("script");
        std::fs::write(&binary, "tool").unwrap();
        let mut config: Config =
            toml::from_str("[settings]\n[[watch]]\npath = '/tmp/../f'").unwrap();
        let declared = entry_for(Path::new("/declared"), RuleAction::Deny);
        config.rule.push(declared.clone());
        let store = Arc::new(MemoryRuleStore::new());
        let manager = RuleManager::new(&config, store.clone()).unwrap();
        let live = entry_for(&binary, RuleAction::Allow);
        let mut unwatched = live.clone();
        unwatched.file = "/retired".into();
        let missing_binary = entry_for(&dir.path().join("removed"), RuleAction::Deny);
        let mut missing_script = live.clone();
        missing_script.script = Some(script.to_str().unwrap().into());
        manager
            .import_managed_rules(vec![
                live.clone(),
                unwatched,
                missing_binary,
                missing_script,
            ])
            .unwrap();
        let stale = manager.review(RuleSelection::Stale).unwrap();
        assert_eq!(
            stale.iter().map(|r| r.reason).collect::<Vec<_>>(),
            [
                RemovalReason::Unwatched,
                RemovalReason::MissingBinary,
                RemovalReason::MissingScript
            ]
        );
        assert_eq!(stale[0].index, 2);
        std::os::unix::fs::symlink(&script, &script).unwrap();
        assert!(manager.review(RuleSelection::Stale).is_err());
        std::fs::remove_file(&script).unwrap();
        std::fs::write(&script, "restored").unwrap();
        assert!(
            manager
                .remove_reviewed(RuleSelection::Stale, &stale)
                .is_err()
        );
        assert_eq!(store.list().unwrap().len(), 4);
        let stale = manager.review(RuleSelection::Stale).unwrap();
        assert_eq!(
            manager
                .remove_reviewed(RuleSelection::Stale, &stale)
                .unwrap(),
            2
        );
        assert!(manager.review(RuleSelection::Stale).unwrap().is_empty());
        assert_eq!(store.list().unwrap()[0].entry, live);
        let all = manager.review(RuleSelection::AllLearned).unwrap();
        assert_eq!(
            manager
                .remove_reviewed(RuleSelection::AllLearned, &all)
                .unwrap(),
            2
        );
        assert!(store.list().unwrap().is_empty());
        assert_eq!(
            manager.managed_rules(),
            [ManagedRule {
                entry: declared,
                learned_id: None
            }]
        );
    }

    #[test]
    fn reset_refuses_concurrent_edits_and_new_grants() {
        let manager = engine().rules;
        manager
            .add_managed_rule(entry_for(Path::new("/one"), RuleAction::Allow))
            .unwrap();
        let selection = RuleSelection::AllLearned;
        let before = manager.review(selection).unwrap();
        let id = before[0].rule.learned_id.unwrap();
        manager
            .edit_managed_rule(id, None, Some(Access::Write), RulePinUpdate::Keep)
            .unwrap();
        assert!(manager.remove_reviewed(selection, &before).is_err());
        let after = manager.review(selection).unwrap();
        manager
            .add_managed_rule(entry_for(Path::new("/two"), RuleAction::Deny))
            .unwrap();
        assert!(manager.remove_reviewed(selection, &after).is_err());
        assert_eq!(manager.rule_store.list().unwrap().len(), 2);
    }

    #[test]
    fn managed_rule_changes_keep_memory_and_repository_in_sync() {
        let config: Config = toml::from_str(
            "[settings]\n[[rule]]\nfile = \"/f\"\nbinary = \"/usr/bin/tool\"\n\
             action = \"allow\"\n",
        )
        .unwrap();
        let client = Arc::new(crate::prompt::PromptClient::new(
            PathBuf::from("/nonexistent.sock"),
            Duration::from_secs(1),
            0,
        ));
        let store = Arc::new(MemoryRuleStore::new());
        let eng = PolicyEngine::new(&config, client, store.clone()).unwrap();
        let declarative = entry_for(Path::new("/usr/bin/tool"), RuleAction::Allow);

        assert_eq!(
            eng.rules.managed_rules(),
            vec![ManagedRule {
                entry: declarative.clone(),
                learned_id: None,
            }]
        );
        assert!(!eng.rules.add_managed_rule(declarative).unwrap());

        let learned = entry_for(Path::new("/usr/bin/tool"), RuleAction::Deny);
        assert!(eng.rules.add_managed_rule(learned.clone()).unwrap());
        let id = store.list().unwrap()[0].id;
        assert_eq!(eng.rules.managed_rules()[1].learned_id, Some(id));

        eng.rules
            .edit_managed_rule(id, None, Some(Access::Write), RulePinUpdate::Keep)
            .unwrap();
        let replacement = eng
            .rules
            .edit_managed_rule(id, Some(RuleAction::Allow), None, RulePinUpdate::Keep)
            .unwrap();
        assert_eq!(replacement.action, RuleAction::Allow);
        assert_eq!(replacement.access, Access::Write);
        assert_eq!(store.list().unwrap()[0].entry, replacement);

        assert_eq!(eng.rules.remove_managed_rule(id).unwrap().file, "/f");
        assert!(store.list().unwrap().is_empty());
        assert_eq!(eng.rules.managed_rules().len(), 1);
        assert!(eng.rules.managed_rules()[0].learned_id.is_none());
    }

    #[test]
    fn invalid_import_is_rejected_before_any_rule_is_persisted() {
        let config: Config = toml::from_str("[settings]\n").unwrap();
        let client = Arc::new(crate::prompt::PromptClient::new(
            PathBuf::from("/nonexistent.sock"),
            Duration::from_secs(1),
            0,
        ));
        let store = Arc::new(MemoryRuleStore::new());
        let eng = PolicyEngine::new(&config, client, store.clone()).unwrap();
        let valid = entry_for(Path::new("/usr/bin/tool"), RuleAction::Allow);
        let mut invalid = entry_for(Path::new("/usr/bin/other"), RuleAction::Allow);
        invalid.script_sha256 = Some("0".repeat(64));

        assert!(
            eng.rules
                .import_managed_rules(vec![valid, invalid])
                .is_err()
        );
        assert!(store.list().unwrap().is_empty());
        assert!(eng.rules.managed_rules().is_empty());
    }

    #[test]
    fn hashes_are_normalized_before_deduplication_and_persistence() {
        let config: Config = toml::from_str("[settings]\n").unwrap();
        let client = Arc::new(crate::prompt::PromptClient::new(
            PathBuf::from("/nonexistent.sock"),
            Duration::from_secs(1),
            0,
        ));
        let store = Arc::new(MemoryRuleStore::new());
        let eng = PolicyEngine::new(&config, client, store.clone()).unwrap();
        let mut uppercase = entry_for(Path::new("/usr/bin/tool"), RuleAction::Allow);
        uppercase.sha256 = Some("A".repeat(64));
        let mut lowercase = uppercase.clone();
        lowercase.sha256 = Some("a".repeat(64));

        assert!(eng.rules.add_managed_rule(uppercase).unwrap());
        assert!(!eng.rules.add_managed_rule(lowercase.clone()).unwrap());
        assert_eq!(store.list().unwrap()[0].entry, lowercase);
    }

    #[test]
    fn per_file_default_action_overrides_global() {
        // Global deny, but /a is allow-by-default. With no rule and no reachable
        // agent, evaluate() falls back to each file's default.
        let config: Config = toml::from_str(
            "[settings]\ndefault_action = \"deny\"\n\
             [[watch]]\npath = \"/a\"\ndefault_action = \"allow\"\n\
             [[watch]]\npath = \"/b\"\n",
        )
        .unwrap();
        let client = Arc::new(crate::prompt::PromptClient::new(
            PathBuf::from("/nonexistent.sock"),
            Duration::from_millis(50),
            0,
        ));
        let eng = PolicyEngine::new(&config, client, Arc::new(MemoryRuleStore::new())).unwrap();
        let proc = info_for(Path::new("/usr/bin/whatever"));

        let rt = tokio::runtime::Runtime::new().unwrap();
        let a = rt.block_on(eng.evaluate_open(&proc, Path::new("/a"), true, false));
        let b = rt.block_on(eng.evaluate_open(&proc, Path::new("/b"), true, false));
        assert_eq!(a, Decision::AllowOnce);
        assert_eq!(b, Decision::DenyOnce);
    }
}
