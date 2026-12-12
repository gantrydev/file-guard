use crate::config::PromptMethod;
use crate::policy::rule::Access;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

pub fn styled(value: impl std::fmt::Display, code: u8) -> String {
    use std::io::IsTerminal;

    if std::io::stdout().is_terminal()
        && !std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
    {
        format!("\x1b[{code}m{value}\x1b[0m")
    } else {
        value.to_string()
    }
}

#[derive(Parser)]
#[command(
    name = "file-guard",
    about = "FUSE-based credential access control daemon"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Preview a watch list for existing files, or apply it to a fresh Debian installation
    Setup {
        /// Configure and start the Debian services as root for the invoking sudo user
        #[arg(long)]
        apply: bool,
        /// Credential paths to protect, without granting any application access
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Start the daemon (runs in the foreground; let systemd supervise it)
    Start,
    /// Run the user-session prompt agent. Renders access prompts (GUI/terminal)
    /// for the root daemon, which connects over a unix socket.
    Agent {
        /// Socket to listen on. Overrides FILE_GUARD_AGENT_SOCKET and the
        /// default; ignored under systemd socket activation.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// How to render prompts. Defaults to the config's prompt_method, else gui.
        #[arg(long, value_enum)]
        method: Option<PromptMethod>,
        /// Send a desktop notification alongside each prompt
        #[arg(long)]
        notify: bool,
    },
    /// Stop the running daemon (SIGTERM; unmounts all FUSE mounts)
    Stop,
    /// Show daemon state, watched files, mount status, and recent access
    Status,
    /// Print (and optionally follow) the structured audit log
    Log {
        /// Number of trailing entries to print
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
        /// Keep printing new entries as they are appended
        #[arg(short, long)]
        follow: bool,
    },
    /// Manage access rules
    Rules {
        #[command(subcommand)]
        action: Option<RulesAction>,
    },
    /// Move a credential file into the backing store
    Store { file: PathBuf },
    /// Restore a file from the backing store to disk
    Restore { file: PathBuf },
}

#[derive(Subcommand)]
pub enum RulesAction {
    /// Show learned rules for unwatched files or missing binaries and scripts
    Stale,
    /// Review and remove stale learned rules, including denies
    Prune(RemovalOptions),
    /// Review and remove all learned rules, including denies
    Reset(RemovalOptions),
    /// Add a persistent rule. The binary is pinned by its current sha256 so a
    /// later change re-prompts (pass --no-pin to match on path alone).
    Add {
        /// Watched file the rule applies to (e.g. ~/.aws/credentials)
        #[arg(long)]
        file: String,
        /// Absolute path of the binary to authorize
        #[arg(long)]
        binary: PathBuf,
        /// Allow or deny
        #[arg(long, value_enum)]
        action: RuleAction,
        /// Direction covered (default: read for allow, any for deny)
        #[arg(
            long,
            value_enum,
            default_value_t,
            hide_default_value = true,
            default_value_if("action", "deny", "any")
        )]
        access: Access,
        /// Don't pin the binary's hash (match on path only)
        #[arg(long)]
        no_pin: bool,
    },
    /// Remove the rule at INDEX (as shown by `file-guard rules`)
    Remove { index: usize },
    /// Edit an existing rule at INDEX: change action, access, or pinning.
    /// Unchanged fields keep their current values.
    Edit {
        /// Index of the rule to edit (as shown by `file-guard rules`)
        index: usize,
        /// Change action (allow / deny)
        #[arg(long, value_enum)]
        action: Option<RuleAction>,
        /// Change access direction
        #[arg(long, value_enum)]
        access: Option<Access>,
        /// Pin a new sha256 for the binary (re-hashes the current binary)
        #[arg(long, conflicts_with = "no_pin")]
        repin: bool,
        /// Drop the binary pin (match on path only)
        #[arg(long)]
        no_pin: bool,
    },
    /// List rules matching one or more filters
    Find {
        /// Filter by watched file path (substring match)
        #[arg(long)]
        file: Option<String>,
        /// Filter by binary path (substring match)
        #[arg(long)]
        binary: Option<String>,
        /// Filter by action
        #[arg(long, value_enum)]
        action: Option<RuleAction>,
    },
    /// Export all rules as TOML to stdout (portable format)
    Export,
    /// Import rules from TOML on stdin. Duplicates are skipped; existing
    /// rules are preserved. Reads until EOF.
    Import,
}

#[derive(clap::Args)]
pub struct RemovalOptions {
    /// Print the affected rules without removing them
    #[arg(long, conflicts_with = "yes")]
    pub dry_run: bool,
    /// Confirm removal without an interactive prompt
    #[arg(long)]
    pub yes: bool,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum RuleAction {
    Allow,
    Deny,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_scope_defaults_and_explicit_overrides() {
        for (action, flags, expected) in [
            ("allow", &[][..], Access::Read),
            ("deny", &[][..], Access::Any),
            ("allow", &["--access", "any"], Access::Any),
            ("deny", &["--access", "write"], Access::Write),
        ] {
            let cli = Cli::try_parse_from(
                [
                    "file-guard",
                    "rules",
                    "add",
                    "--file",
                    "/file",
                    "--binary",
                    "/tool",
                    "--action",
                    action,
                ]
                .into_iter()
                .chain(flags.iter().copied()),
            )
            .unwrap();
            let Command::Rules {
                action: Some(RulesAction::Add { access, .. }),
            } = cli.command
            else {
                panic!("expected rules add")
            };
            assert_eq!(access, expected);
        }
    }
}
