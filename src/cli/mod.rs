use crate::generators::{GeneratorMode, rules::Rule};
use crate::utils::{self, charsets};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Parser)]
#[command(
    name = "password-cracking",
    version,
    about = "High-performance document password cracker",
    long_about = "Cracks password-protected ZIP, PDF, and Office documents.\n\
                  Attack modes: dictionary, brute-force, mask, and hybrid (rules).\n\
                  Automatically detects the file format and encryption type."
)]
pub struct Cli {
    /// Target file to crack (not needed for completions/man)
    #[arg(short, long, global = true)]
    pub file: Option<PathBuf>,

    /// Number of threads (default: all logical cores)
    #[arg(short, long, global = true)]
    pub threads: Option<usize>,

    /// Quiet mode: only show the result
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Save progress to this file periodically, allowing --resume
    #[arg(long, global = true, value_name = "PATH")]
    pub checkpoint: Option<PathBuf>,

    /// Resume from the file given by --checkpoint
    #[arg(long, global = true, requires = "checkpoint")]
    pub resume: bool,

    /// Seconds between checkpoint writes (default: 5)
    #[arg(long, global = true, default_value = "5", requires = "checkpoint")]
    pub checkpoint_interval: u64,

    /// Also try PDF owner passwords (slower: ~3x verification cost)
    #[arg(long, global = true)]
    pub pdf_owner: bool,

    /// Print the recovered password as hexadecimal (combine with --quiet for scripts)
    #[arg(long, global = true)]
    pub password_hex: bool,

    /// Attack mode
    #[command(subcommand)]
    pub mode: AttackMode,
}

#[derive(Subcommand)]
pub enum AttackMode {
    /// Dictionary attack using a wordlist file, directory, or `-` for stdin
    Dictionary {
        /// Path to wordlist file, directory of .txt files, or `-` for stdin
        #[arg(short, long)]
        wordlist: PathBuf,
        /// Remove duplicate candidates (uses memory proportional to uniques)
        #[arg(long)]
        dedup: bool,
        /// Preserve spaces, # prefixes and empty passwords; remove only line endings
        #[arg(long)]
        raw: bool,
    },
    /// Brute-force attack over a character set
    BruteForce {
        /// Character set: digits, lower, upper, special, alnum, all, or custom string
        #[arg(short, long, default_value = "alnum")]
        charset: String,
        /// Minimum password length
        #[arg(long, default_value = "1")]
        min_length: usize,
        /// Maximum password length
        #[arg(long, default_value = "6")]
        max_length: usize,
    },
    /// Mask attack: per-position character sets (e.g. ?u?l?l?l?d?d)
    Mask {
        /// Mask pattern (?d digits, ?l lower, ?u upper, ?s special, ?a all, ?? literal ?)
        #[arg(short, long)]
        mask: String,
    },
    /// Hybrid attack: dictionary words + mutation rules
    Hybrid {
        /// Path to wordlist file, directory, or `-` for stdin
        #[arg(short, long)]
        wordlist: PathBuf,
        /// Preserve the original dictionary bytes except line endings
        #[arg(long)]
        raw: bool,
        /// Apply selected rules in order, then append digits to the transformed word
        #[arg(long)]
        chain_rules: bool,
        /// Capitalize first letter
        #[arg(long)]
        capitalize: bool,
        /// Convert to uppercase
        #[arg(long)]
        upper: bool,
        /// Convert to lowercase
        #[arg(long)]
        lower: bool,
        /// Invert ASCII letter case (pAss→PaSS)
        #[arg(long)]
        toggle_case: bool,
        /// Apply l33t-speak substitutions (a→@, e→3, i→1, o→0, s→$)
        #[arg(long)]
        l33t: bool,
        /// Reverse the word
        #[arg(long)]
        reverse: bool,
        /// Duplicate the word (e.g. pass→passpass)
        #[arg(long)]
        duplicate: bool,
        /// Append 0..=N to each word
        #[arg(long)]
        append_digits: Option<u32>,
    },
    /// Generate shell completion scripts for the given shell
    Completions {
        /// Shell: bash, zsh, fish, elvish, powershell
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Generate a roff man page on stdout
    Man,
}

impl Cli {
    pub fn build_generator_mode(&self) -> Result<GeneratorMode> {
        match &self.mode {
            AttackMode::Completions { .. } | AttackMode::Man => {
                anyhow::bail!("Completions/Man do not build a generator")
            }
            AttackMode::Dictionary {
                wordlist,
                dedup,
                raw,
            } => {
                utils::validate_wordlist(wordlist)?;
                Ok(GeneratorMode::DictionaryWithOptions {
                    path: wordlist.clone(),
                    options: crate::generators::dictionary::DictionaryOptions {
                        dedup: *dedup,
                        raw: *raw,
                    },
                })
            }
            AttackMode::BruteForce {
                charset,
                min_length,
                max_length,
            } => {
                let cs = resolve_charset(charset);
                Ok(GeneratorMode::BruteForce {
                    charset: cs,
                    min_length: *min_length,
                    max_length: *max_length,
                })
            }
            AttackMode::Mask { mask } => Ok(GeneratorMode::Mask { mask: mask.clone() }),
            AttackMode::Hybrid {
                wordlist,
                raw,
                chain_rules,
                capitalize,
                upper,
                lower,
                toggle_case,
                l33t,
                reverse,
                duplicate,
                append_digits,
            } => {
                utils::validate_wordlist(wordlist)?;
                let mut rules = Vec::new();
                if *capitalize {
                    rules.push(Rule::Capitalize);
                }
                if *upper {
                    rules.push(Rule::Upper);
                }
                if *lower {
                    rules.push(Rule::Lower);
                }
                if *toggle_case {
                    rules.push(Rule::ToggleCase);
                }
                if *l33t {
                    rules.push(Rule::L33t);
                }
                if *reverse {
                    rules.push(Rule::Reverse);
                }
                if *duplicate {
                    rules.push(Rule::Duplicate);
                }
                if let Some(n) = append_digits {
                    rules.push(Rule::AppendDigits(*n));
                }
                if rules.is_empty() {
                    rules.push(Rule::Capitalize);
                }
                Ok(GeneratorMode::HybridWithOptions {
                    dictionary_path: wordlist.clone(),
                    rules,
                    raw: *raw,
                    chain_rules: *chain_rules,
                })
            }
        }
    }
}

fn resolve_charset(name: &str) -> String {
    match name {
        "digits" => charsets::DIGITS.to_string(),
        "lower" => charsets::LOWERCASE.to_string(),
        "upper" => charsets::UPPERCASE.to_string(),
        "special" => charsets::SPECIAL.to_string(),
        "alnum" => charsets::alphanumeric(),
        "all" => charsets::all(),
        custom => custom.to_string(),
    }
}

/// Runs the CLI.
///
/// Returns success, exhaustion or signal interruption. Invalid input, I/O
/// failures and worker failures are returned as runtime errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliOutcome {
    Success,
    NotFound,
    Interrupted(u8),
}

struct SignalGuards(Vec<signal_hook::SigId>);
impl Drop for SignalGuards {
    fn drop(&mut self) {
        for id in self.0.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}

pub fn run() -> Result<CliOutcome> {
    let cli = Cli::parse();

    // Unix integration commands do not need a target file.
    match &cli.mode {
        AttackMode::Completions { shell } => {
            let mut cmd = <Cli as clap::CommandFactory>::command();
            clap_complete::generate(*shell, &mut cmd, "password-cracking", &mut std::io::stdout());
            return Ok(CliOutcome::Success);
        }
        AttackMode::Man => {
            let cmd = <Cli as clap::CommandFactory>::command();
            clap_mangen::Man::new(cmd).render(&mut std::io::stdout())?;
            return Ok(CliOutcome::Success);
        }
        _ => {}
    }

    let file = cli
        .file
        .as_ref()
        .context("--file is required for attack modes")?;
    utils::validate_file(file)
        .with_context(|| format!("Invalid target file: {}", file.display()))?;

    if cli.resume {
        match &cli.mode {
            AttackMode::Dictionary { wordlist, .. } | AttackMode::Hybrid { wordlist, .. }
                if wordlist == std::path::Path::new("-") =>
            {
                anyhow::bail!("Cannot --resume when reading wordlist from stdin ('-')");
            }
            _ => {}
        }
    }

    let mode = cli.build_generator_mode()?;
    let mut source = crate::generators::create_source(mode)?;
    let options = crate::formats::VerifyOptions {
        try_pdf_owner: cli.pdf_owner,
    };

    // Resume from a checkpoint before starting the engine.
    if let Some(ckpt) = &cli.checkpoint {
        crate::checkpoint::validate_checkpoint_path(ckpt, file, &*source)?;
        if cli.resume && ckpt.exists() {
            crate::checkpoint::restore_checkpoint(ckpt, file, &mut *source, options)?;
            if !cli.quiet {
                println!("Resumed from {}", ckpt.display());
            }
        } else if cli.resume && !cli.quiet {
            eprintln!("No checkpoint at {}; starting from scratch", ckpt.display());
        }
    }

    if !cli.quiet {
        println!("Password Cracker");
        println!("================");
        println!("Target: {}", file.display());
    }

    let engine =
        crate::engine::CrackerEngine::new_with_options(file, source, cli.threads, options)?;
    let engine = match &cli.checkpoint {
        Some(path) => engine.with_checkpoint(
            path.clone(),
            std::time::Duration::from_secs(cli.checkpoint_interval.max(1)),
        ),
        None => engine,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::new(AtomicUsize::new(0));
    let mut guards = SignalGuards(Vec::new());
    for number in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        guards.0.push(signal_hook::flag::register_usize(
            number,
            Arc::clone(&signal),
            number as usize,
        )?);
        guards
            .0
            .push(signal_hook::flag::register(number, Arc::clone(&stop))?);
    }
    let result = engine.crack_with_cancel(cli.quiet, stop)?;

    if !cli.quiet {
        println!("\nResult");
        println!("======");
        println!("Duration: {}", utils::format_duration(result.duration));
        println!("Attempts: {}", utils::format_number(result.attempts));
        println!("Speed:    {:.0} passwords/sec", result.speed);
    }

    if result.interrupted {
        eprintln!("interrupted");
        let code = if signal.load(Ordering::Acquire) == signal_hook::consts::SIGTERM as usize {
            143
        } else {
            130
        };
        return Ok(CliOutcome::Interrupted(code));
    }
    match result.password {
        Some(pw) => {
            if cli.quiet {
                let mut out = std::io::stdout().lock();
                if cli.password_hex {
                    writeln!(out, "{}", utils::hex_bytes(&pw))?;
                } else {
                    out.write_all(&pw)?;
                    out.write_all(b"\n")?;
                }
            } else {
                let displayed = if cli.password_hex {
                    utils::hex_bytes(&pw)
                } else {
                    utils::display_password(&pw)
                };
                println!("\nPassword found: {displayed}");
            }
            Ok(CliOutcome::Success)
        }
        None => {
            if !cli.quiet {
                println!("\nPassword not found");
            } else {
                eprintln!("not found");
            }
            Ok(CliOutcome::NotFound)
        }
    }
}
