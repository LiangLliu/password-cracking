use super::dictionary::{DictionaryOptions, WordRead};
use super::{CandidateBatch, PasswordSource, WorkShard};
use anyhow::{Context, Result, ensure};
use memchr::memchr;
use std::path::Path;
use std::sync::{Arc, atomic::AtomicBool};

/// A mutation rule applied to dictionary words (hashcat-style).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Capitalize,
    Upper,
    Lower,
    L33t,
    AppendDigits(u32),
    ToggleCase,
    Reverse,
    Duplicate,
}

impl Rule {
    /// Apply this rule to a password, writing into `out` and returning `true`
    /// if the transformation produced a distinct candidate.
    pub fn apply_into(&self, password: &[u8], out: &mut Vec<u8>) -> bool {
        out.clear();
        if !password.is_ascii()
            && let Ok(text) = std::str::from_utf8(password)
        {
            let handled = match self {
                Self::Capitalize => {
                    let mut chars = text.chars();
                    if let Some(first) = chars.next() {
                        for c in first.to_uppercase() {
                            append_char(out, c);
                        }
                        for c in chars.flat_map(char::to_lowercase) {
                            append_char(out, c);
                        }
                    }
                    true
                }
                Self::Upper => {
                    for c in text.chars().flat_map(char::to_uppercase) {
                        append_char(out, c);
                    }
                    true
                }
                Self::Lower => {
                    for c in text.chars().flat_map(char::to_lowercase) {
                        append_char(out, c);
                    }
                    true
                }
                Self::ToggleCase => {
                    for c in text.chars() {
                        if c.is_uppercase() {
                            for c in c.to_lowercase() {
                                append_char(out, c);
                            }
                        } else if c.is_lowercase() {
                            for c in c.to_uppercase() {
                                append_char(out, c);
                            }
                        } else {
                            append_char(out, c);
                        }
                    }
                    true
                }
                Self::Reverse => {
                    for c in text.chars().rev() {
                        append_char(out, c);
                    }
                    true
                }
                _ => false,
            };
            if handled {
                return out.as_slice() != password;
            }
        }
        match self {
            Self::Capitalize => {
                if password.is_empty() {
                    return false;
                }
                let first = password[0].to_ascii_uppercase();
                let mut changed = first != password[0];
                out.reserve(password.len());
                out.push(first);
                for &b in &password[1..] {
                    let lower = b.to_ascii_lowercase();
                    changed |= lower != b;
                    out.push(lower);
                }
                changed
            }
            Self::Upper => {
                if !password.iter().any(|b| b.is_ascii_lowercase()) {
                    return false;
                }
                out.extend(password.iter().map(|b| b.to_ascii_uppercase()));
                true
            }
            Self::Lower => {
                if !password.iter().any(|b| b.is_ascii_uppercase()) {
                    return false;
                }
                out.extend(password.iter().map(|b| b.to_ascii_lowercase()));
                true
            }
            Self::L33t => {
                let mut changed = false;
                out.reserve(password.len());
                for &b in password {
                    let mapped = match b {
                        b'a' | b'A' => {
                            changed = true;
                            b'@'
                        }
                        b'e' | b'E' => {
                            changed = true;
                            b'3'
                        }
                        b'i' | b'I' => {
                            changed = true;
                            b'1'
                        }
                        b'o' | b'O' => {
                            changed = true;
                            b'0'
                        }
                        b's' | b'S' => {
                            changed = true;
                            b'$'
                        }
                        other => other,
                    };
                    out.push(mapped);
                }
                changed
            }
            Self::ToggleCase => {
                if !password.iter().any(|b| b.is_ascii_alphabetic()) {
                    return false;
                }
                out.reserve(password.len());
                for &b in password {
                    let toggled = if b.is_ascii_uppercase() {
                        b.to_ascii_lowercase()
                    } else if b.is_ascii_lowercase() {
                        b.to_ascii_uppercase()
                    } else {
                        b
                    };
                    out.push(toggled);
                }
                true
            }
            Self::Reverse => {
                if password.len() < 2 {
                    return false;
                }
                out.extend(password.iter().rev().copied());
                out.as_slice() != password
            }
            Self::Duplicate => {
                out.reserve(password.len() * 2);
                out.extend_from_slice(password);
                out.extend_from_slice(password);
                !password.is_empty()
            }
            Self::AppendDigits(_max) => {
                // Handled directly inside RuleSource::fill_batch to stream without buffering.
                false
            }
        }
    }

    /// Apply this rule to a password, producing a new password.
    pub fn apply(&self, password: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        if self.apply_into(password, &mut out) {
            Some(out)
        } else {
            None
        }
    }
}

fn append_char(out: &mut Vec<u8>, character: char) {
    let mut bytes = [0u8; 4];
    out.extend_from_slice(character.encode_utf8(&mut bytes).as_bytes());
}

/// Streams independent mutations or an explicitly selected rule chain.
pub struct RuleSource {
    inner: super::dictionary::DictionarySource,
    rules: Arc<[Rule]>,
    chain: bool,
    chain_digits: Option<u32>,
    chain_base: Vec<u8>,
    has_current: bool,
    exhausted: bool,
    word_start_ckpt: Option<String>,
    current_word: Vec<u8>,
    rule_idx: usize,
    digit: u32,
    scratch: Vec<u8>,
}

impl RuleSource {
    pub fn new(path: &Path, rules: Vec<Rule>) -> Result<Self> {
        Self::new_with_options(path, rules, false, false)
    }

    pub fn new_with_options(path: &Path, rules: Vec<Rule>, raw: bool, chain: bool) -> Result<Self> {
        let mut chain_digits = None;
        if chain {
            for (index, rule) in rules.iter().enumerate() {
                if let Rule::AppendDigits(max) = rule {
                    anyhow::ensure!(
                        chain_digits.is_none() && index + 1 == rules.len(),
                        "AppendDigits must be the final rule in a chain"
                    );
                    chain_digits = Some(*max);
                }
            }
        }
        Ok(Self {
            inner: super::dictionary::DictionarySource::with_options(
                path,
                DictionaryOptions { raw, dedup: false },
            )?,
            rules: rules.into(),
            chain,
            chain_digits,
            chain_base: Vec::with_capacity(64),
            has_current: false,
            exhausted: false,
            word_start_ckpt: None,
            current_word: Vec::with_capacity(64),
            rule_idx: 0,
            digit: 0,
            scratch: Vec::with_capacity(128),
        })
    }

    fn load_next_word(&mut self, wait: bool) -> Result<WordRead> {
        self.word_start_ckpt = self.inner.checkpoint();
        let read = self.inner.next_word_into(&mut self.current_word, wait)?;
        self.has_current = matches!(read, WordRead::Word);
        self.exhausted = matches!(read, WordRead::Exhausted);
        self.rule_idx = 0;
        self.digit = 0;
        if self.has_current && self.chain {
            self.chain_base.clear();
            self.chain_base.extend_from_slice(&self.current_word);
            for rule in self.rules.iter() {
                if !matches!(rule, Rule::AppendDigits(_))
                    && rule.apply_into(&self.chain_base, &mut self.scratch)
                {
                    std::mem::swap(&mut self.chain_base, &mut self.scratch);
                }
            }
        }
        Ok(read)
    }

    fn multiplier(&self) -> u64 {
        if self.chain {
            1 + u64::from(
                self.rules
                    .iter()
                    .any(|r| !matches!(r, Rule::AppendDigits(_))),
            ) + self.chain_digits.map_or(0, |n| u64::from(n) + 1)
        } else {
            self.rules.iter().fold(1u64, |count, rule| {
                count.saturating_add(match rule {
                    Rule::AppendDigits(n) => u64::from(*n) + 1,
                    _ => 1,
                })
            })
        }
    }

    fn current_remaining(&self) -> u64 {
        if !self.has_current {
            return 0;
        }
        if self.chain {
            u64::from(self.rule_idx == 0)
                + u64::from(self.rule_idx <= 1 && self.chain_base != self.current_word)
                + if self.rule_idx <= 2 {
                    self.chain_digits
                        .map_or(0, |n| u64::from(n) - u64::from(self.digit) + 1)
                } else {
                    0
                }
        } else {
            let mut count = u64::from(self.rule_idx == 0);
            for (offset, rule) in self.rules[self.rule_idx.saturating_sub(1)..]
                .iter()
                .enumerate()
            {
                count = count.saturating_add(match rule {
                    Rule::AppendDigits(max) => {
                        u64::from(*max) + 1
                            - if offset == 0 && self.rule_idx > 0 {
                                u64::from(self.digit)
                            } else {
                                0
                            }
                    }
                    _ => 1,
                });
            }
            count
        }
    }
}

fn format_u32_ascii(mut n: u32, buf: &mut [u8; 10]) -> &[u8] {
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    &buf[pos..]
}

impl PasswordSource for RuleSource {
    fn fill_batch(&mut self, batch: &mut CandidateBatch, max: usize) -> Result<bool> {
        batch.clear();
        if max == 0 || self.exhausted {
            return Ok(false);
        }
        let mut number = [0u8; 10];
        while batch.len() < max {
            if !self.has_current {
                match self.load_next_word(batch.is_empty())? {
                    WordRead::Word => {}
                    WordRead::Pending => return Ok(true),
                    WordRead::Exhausted | WordRead::Cancelled => return Ok(false),
                }
            }
            let pushed = if self.rule_idx == 0 {
                let pushed = batch.push(&self.current_word);
                if pushed {
                    self.rule_idx = 1;
                    self.digit = 0;
                }
                pushed
            } else if self.chain {
                match self.rule_idx {
                    1 => {
                        let pushed =
                            self.chain_base == self.current_word || batch.push(&self.chain_base);
                        if pushed {
                            self.rule_idx = 2;
                        }
                        pushed
                    }
                    2 => {
                        if let Some(maximum) = self.chain_digits {
                            let pushed = batch.push_concat(
                                &self.chain_base,
                                format_u32_ascii(self.digit, &mut number),
                            );
                            if pushed {
                                if self.digit == maximum {
                                    self.rule_idx = 3;
                                    self.digit = 0;
                                } else {
                                    self.digit += 1;
                                }
                            }
                            pushed
                        } else {
                            self.rule_idx = 3;
                            true
                        }
                    }
                    _ => true,
                }
            } else if self.rule_idx <= self.rules.len() {
                match self.rules[self.rule_idx - 1] {
                    Rule::AppendDigits(maximum) => {
                        let pushed = batch.push_concat(
                            &self.current_word,
                            format_u32_ascii(self.digit, &mut number),
                        );
                        if pushed {
                            if self.digit == maximum {
                                self.rule_idx += 1;
                                self.digit = 0;
                            } else {
                                self.digit += 1;
                            }
                        }
                        pushed
                    }
                    rule => {
                        let pushed = !rule.apply_into(&self.current_word, &mut self.scratch)
                            || batch.push(&self.scratch);
                        if pushed {
                            self.rule_idx += 1;
                        }
                        pushed
                    }
                }
            } else {
                true
            };
            if !pushed {
                anyhow::ensure!(!batch.is_empty(), "Hybrid password exceeds the 4 GiB byte limit");
                return Ok(true);
            }
            let done = if self.chain {
                self.rule_idx >= 3
            } else {
                self.rule_idx > self.rules.len()
            };
            if done {
                self.has_current = false;
            }
        }
        Ok(true)
    }

    fn take_shard(&mut self, max: usize) -> Result<Option<WorkShard>> {
        if self.has_current || self.exhausted || max == 0 {
            return Ok(None);
        }
        let multiplier = usize::try_from(self.multiplier())
            .unwrap_or(usize::MAX)
            .max(1);
        let words_budget = (max / multiplier).max(1);
        let Some((mmap, start, end, raw)) = self
            .inner
            .take_mapped_slice(words_budget.saturating_mul(12))
        else {
            return Ok(None);
        };
        Ok(Some(WorkShard::DictRules {
            mmap,
            start,
            end,
            raw,
            rules: Arc::clone(&self.rules),
            chain: self.chain,
            chain_digits: self.chain_digits,
        }))
    }

    fn estimated_total(&self) -> Option<u64> {
        self.inner.estimated_total()?.checked_mul(self.multiplier())
    }
    fn remaining_estimate(&self) -> Option<u64> {
        self.inner
            .remaining_estimate()?
            .checked_mul(self.multiplier())?
            .checked_add(self.current_remaining())
    }
    fn checkpoint(&self) -> Option<String> {
        self.inner.checkpoint()?;
        if self.has_current {
            self.word_start_ckpt
                .as_ref()
                .map(|c| format!("{c}|{}|{}", self.rule_idx, self.digit))
        } else {
            self.inner.checkpoint().map(|c| format!("{c}|0|0"))
        }
    }
    fn restore(&mut self, checkpoint: &str) -> Result<()> {
        let parts: Vec<_> = checkpoint.split('|').collect();
        anyhow::ensure!(parts.len() == 3, "Invalid hybrid checkpoint");
        let stage: usize = parts[1].parse()?;
        let digit: u32 = parts[2].parse()?;
        if self.chain {
            anyhow::ensure!(stage <= 2, "Hybrid chain checkpoint stage out of range");
            if stage == 2 {
                let maximum = self
                    .chain_digits
                    .context("Hybrid chain checkpoint has no digit rule")?;
                anyhow::ensure!(digit <= maximum, "Hybrid checkpoint digit out of range");
            } else {
                anyhow::ensure!(digit == 0, "Unexpected hybrid checkpoint digit");
            }
        } else {
            anyhow::ensure!(stage <= self.rules.len(), "Hybrid checkpoint rule index out of range");
            if stage > 0
                && let Rule::AppendDigits(maximum) = self.rules[stage - 1]
            {
                anyhow::ensure!(digit <= maximum, "Hybrid checkpoint digit out of range");
            } else {
                anyhow::ensure!(digit == 0, "Unexpected hybrid checkpoint digit");
            }
        }
        self.inner.restore(parts[0])?;
        if stage == 0 && digit == 0 {
            // Leave the word at the source frontier so sharded generation can
            // resume immediately; the next fill_batch/take_shard reads it.
            self.has_current = false;
            self.exhausted = false;
            self.word_start_ckpt = None;
            self.rule_idx = 0;
            self.digit = 0;
            return Ok(());
        }
        self.load_next_word(true)?;
        anyhow::ensure!(self.has_current, "Hybrid checkpoint points past end of dictionary");
        self.rule_idx = stage;
        self.digit = digit;
        Ok(())
    }
    fn config_signature(&self) -> String {
        format!(
            "hybrid:v2:{};chain={};rules={:?}",
            self.inner.config_signature(),
            self.chain,
            self.rules
        )
    }
    fn name(&self) -> &str {
        "hybrid"
    }
    fn input_paths(&self) -> Vec<std::path::PathBuf> {
        self.inner.input_paths()
    }
    fn set_cancellation(&mut self, stop: Arc<AtomicBool>) {
        self.inner.set_cancellation(stop);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_shard(
    mmap: &[u8],
    start: usize,
    end: usize,
    raw: bool,
    rules: &[Rule],
    chain: bool,
    chain_digits: Option<u32>,
    context: &super::ShardContext<'_>,
    batch: &mut CandidateBatch,
) -> Result<Option<Vec<u8>>> {
    let (verifier, stop, global_attempts) = (context.verifier, context.stop, context.attempts);
    ensure!(start <= end && end <= mmap.len(), "Invalid hybrid shard range");
    ensure!(
        start == 0 || mmap[start - 1] == b'\n',
        "Hybrid shard does not begin on a line boundary"
    );
    ensure!(
        end == mmap.len() || end == 0 || mmap[end - 1] == b'\n',
        "Hybrid shard does not end on a line boundary"
    );
    let mut pos = start;
    let data = &mmap[..end];
    let mut scratch = Vec::with_capacity(128);
    let mut chain_base = Vec::with_capacity(64);
    let mut number = [0u8; 10];
    batch.clear();
    while pos < end && !stop.load(std::sync::atomic::Ordering::Relaxed) {
        let rest = &data[pos..];
        let n = memchr(b'\n', rest).unwrap_or(rest.len());
        let line = super::dictionary::candidate_line(&rest[..n], raw, n < rest.len());
        pos += n + usize::from(n < rest.len());
        let Some(word) = line else { continue };
        if let Some(hit) = push_candidate(batch, word, verifier, stop, global_attempts)? {
            return Ok(Some(hit));
        }
        if chain {
            chain_base.clear();
            chain_base.extend_from_slice(word);
            for rule in rules {
                if !matches!(rule, Rule::AppendDigits(_))
                    && rule.apply_into(&chain_base, &mut scratch)
                {
                    std::mem::swap(&mut chain_base, &mut scratch);
                }
            }
            if chain_base != word
                && let Some(hit) =
                    push_candidate(batch, &chain_base, verifier, stop, global_attempts)?
            {
                return Ok(Some(hit));
            }
            if let Some(maximum) = chain_digits {
                for digit in 0..=maximum {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    let suffix = format_u32_ascii(digit, &mut number);
                    if let Some(hit) = push_concat_candidate(
                        batch,
                        &chain_base,
                        suffix,
                        verifier,
                        stop,
                        global_attempts,
                    )? {
                        return Ok(Some(hit));
                    }
                }
            }
        } else {
            for rule in rules {
                match rule {
                    Rule::AppendDigits(maximum) => {
                        for digit in 0..=*maximum {
                            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                            let suffix = format_u32_ascii(digit, &mut number);
                            if let Some(hit) = push_concat_candidate(
                                batch,
                                word,
                                suffix,
                                verifier,
                                stop,
                                global_attempts,
                            )? {
                                return Ok(Some(hit));
                            }
                        }
                    }
                    rule => {
                        if rule.apply_into(word, &mut scratch)
                            && let Some(hit) =
                                push_candidate(batch, &scratch, verifier, stop, global_attempts)?
                        {
                            return Ok(Some(hit));
                        }
                    }
                }
            }
        }
    }
    if !stop.load(std::sync::atomic::Ordering::Relaxed)
        && let Some(hit) =
            super::dictionary::verify_and_clear_batch(batch, verifier, stop, global_attempts)?
    {
        return Ok(Some(hit));
    }
    batch.clear();
    Ok(None)
}

fn push_candidate(
    batch: &mut CandidateBatch,
    candidate: &[u8],
    verifier: &dyn crate::formats::PasswordVerifier,
    stop: &std::sync::atomic::AtomicBool,
    global_attempts: &std::sync::atomic::AtomicU64,
) -> Result<Option<Vec<u8>>> {
    if !batch.push(candidate) {
        if let Some(hit) =
            super::dictionary::verify_and_clear_batch(batch, verifier, stop, global_attempts)?
        {
            return Ok(Some(hit));
        }
        ensure!(batch.push(candidate), "Hybrid password exceeds the 4 GiB byte limit");
    }
    if batch.len() >= 4096
        && let Some(hit) =
            super::dictionary::verify_and_clear_batch(batch, verifier, stop, global_attempts)?
    {
        return Ok(Some(hit));
    }
    Ok(None)
}

fn push_concat_candidate(
    batch: &mut CandidateBatch,
    prefix: &[u8],
    suffix: &[u8],
    verifier: &dyn crate::formats::PasswordVerifier,
    stop: &std::sync::atomic::AtomicBool,
    global_attempts: &std::sync::atomic::AtomicU64,
) -> Result<Option<Vec<u8>>> {
    if !batch.push_concat(prefix, suffix) {
        if let Some(hit) =
            super::dictionary::verify_and_clear_batch(batch, verifier, stop, global_attempts)?
        {
            return Ok(Some(hit));
        }
        ensure!(
            batch.push_concat(prefix, suffix),
            "Hybrid password exceeds the 4 GiB byte limit"
        );
    }
    if batch.len() >= 4096
        && let Some(hit) =
            super::dictionary::verify_and_clear_batch(batch, verifier, stop, global_attempts)?
    {
        return Ok(Some(hit));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capitalize() {
        assert_eq!(Rule::Capitalize.apply(b"hello").unwrap(), b"Hello");
        assert!(Rule::Capitalize.apply(b"Hello").is_none());
    }

    #[test]
    fn upper_and_lower_skip_non_alpha() {
        assert!(Rule::Upper.apply(b"1234!").is_none());
        assert!(Rule::Lower.apply(b"1234!").is_none());
        assert_eq!(Rule::Upper.apply(b"abc1").unwrap(), b"ABC1");
        assert_eq!(Rule::Lower.apply(b"ABC1").unwrap(), b"abc1");
    }

    #[test]
    fn l33t() {
        let result = Rule::L33t.apply(b"password").unwrap();
        assert_eq!(result, b"p@$$w0rd");
    }

    #[test]
    fn append_digits_not_in_apply() {
        assert!(Rule::AppendDigits(4).apply(b"test").is_none());
    }

    #[test]
    fn checkpoint_across_mid_word_mutations_is_lossless() {
        use std::io::Write;

        let mut f = tempfile::NamedTempFile::new().unwrap();
        writeln!(f, "alpha").unwrap();
        writeln!(f, "beta").unwrap();
        writeln!(f, "gamma").unwrap();
        f.flush().unwrap();

        let rules = vec![Rule::Capitalize, Rule::AppendDigits(4)];

        let mut full_src = RuleSource::new(f.path(), rules.clone()).unwrap();
        let mut expected = Vec::new();
        let mut batch = CandidateBatch::new();
        loop {
            let more = full_src.fill_batch(&mut batch, 100).unwrap();
            expected.extend(batch.iter().map(|b| b.to_vec()));
            if !more {
                break;
            }
        }

        // Pull in tiny batches of 3 (splits mid-word inside AppendDigits) and
        // checkpoint/restore after every single batch.
        let mut step_src = RuleSource::new(f.path(), rules.clone()).unwrap();
        let mut replayed = Vec::new();
        loop {
            let ck = step_src.checkpoint().unwrap();
            let mut resumed = RuleSource::new(f.path(), rules.clone()).unwrap();
            resumed.restore(&ck).unwrap();
            assert_eq!(resumed.checkpoint().unwrap(), ck);

            let mut b = CandidateBatch::new();
            let more = resumed.fill_batch(&mut b, 3).unwrap();
            replayed.extend(b.iter().map(|x| x.to_vec()));
            step_src = resumed;
            if !more {
                break;
            }
        }
        assert_eq!(replayed, expected);
    }
}
