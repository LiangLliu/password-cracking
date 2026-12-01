use super::{CandidateBatch, PasswordSource, WorkShard};
use anyhow::{Result, bail, ensure};
use std::collections::HashSet;
use std::sync::Arc;

/// Enumerates Unicode scalar values, using the byte-oriented shard path for ASCII.
pub struct BruteForceSource {
    charset: Arc<[u8]>,
    unicode_charset: Option<Arc<[Vec<u8>]>>,
    indices: [usize; 20],
    min_length: usize,
    max_length: usize,
    current_length: usize,
    exhausted: bool,
    config_sig: String,
}

impl BruteForceSource {
    pub fn new(charset: String, min_length: usize, max_length: usize) -> Result<Self> {
        ensure!(!charset.is_empty(), "Charset cannot be empty");
        ensure!(min_length >= 1, "Minimum length must be >= 1");
        ensure!(min_length <= max_length, "Min length > max length");
        ensure!(max_length <= 20, "Max length too large (limit: 20 characters)");
        let mut seen = HashSet::new();
        let symbols: Vec<Vec<u8>> = charset
            .chars()
            .filter(|&c| seen.insert(c))
            .map(|c| c.to_string().into_bytes())
            .collect();
        let ascii = symbols.iter().all(|s| s.len() == 1);
        let bytes: Arc<[u8]> = if ascii {
            symbols.iter().map(|s| s[0]).collect::<Vec<_>>().into()
        } else {
            Arc::from([])
        };
        let config_sig = format!(
            "bf:chars:{min_length}:{max_length}:{}",
            symbols
                .iter()
                .map(|s| crate::utils::hex_bytes(s))
                .collect::<Vec<_>>()
                .join(",")
        );
        Ok(Self {
            charset: bytes,
            unicode_charset: (!ascii).then(|| Arc::from(symbols)),
            indices: [0; 20],
            min_length,
            max_length,
            current_length: min_length,
            exhausted: false,
            config_sig,
        })
    }

    fn alphabet_size(&self) -> usize {
        self.unicode_charset
            .as_ref()
            .map_or(self.charset.len(), |s| s.len())
    }

    fn increment(&mut self) -> bool {
        let base = self.alphabet_size();
        for i in (0..self.current_length).rev() {
            if self.indices[i] + 1 < base {
                self.indices[i] += 1;
                return true;
            }
            self.indices[i] = 0;
        }
        false
    }

    fn remaining_in_current_length(&self) -> u64 {
        let base = self.alphabet_size() as u64;
        let mut remaining = 0u64;
        let mut weight = 1u64;
        for i in (0..self.current_length).rev() {
            let left = (self.alphabet_size() - 1 - self.indices[i]) as u64;
            remaining = remaining.saturating_add(left.saturating_mul(weight));
            weight = weight.saturating_mul(base);
        }
        remaining.saturating_add(1)
    }

    fn advance_within_current_length(&mut self, steps: u64) {
        let base = self.alphabet_size() as u128;
        let mut carry = u128::from(steps);
        for i in (0..self.current_length).rev() {
            let sum = self.indices[i] as u128 + carry;
            self.indices[i] = (sum % base) as usize;
            carry = sum / base;
            if carry == 0 {
                break;
            }
        }
    }
}

impl PasswordSource for BruteForceSource {
    fn fill_batch(&mut self, batch: &mut CandidateBatch, max: usize) -> Result<bool> {
        batch.clear();
        if self.exhausted || max == 0 {
            return Ok(false);
        }
        let mut buf = [0u8; 80];
        while batch.len() < max && !self.exhausted {
            let len = self.current_length;
            let mut bytes = 0;
            if let Some(symbols) = &self.unicode_charset {
                for &idx in &self.indices[..len] {
                    let symbol = &symbols[idx];
                    buf[bytes..bytes + symbol.len()].copy_from_slice(symbol);
                    bytes += symbol.len();
                }
            } else {
                for (dst, &idx) in buf[..len].iter_mut().zip(&self.indices[..len]) {
                    *dst = self.charset[idx];
                }
                bytes = len;
            }
            if !batch.push(&buf[..bytes]) {
                break;
            }
            if !self.increment() {
                self.current_length += 1;
                if self.current_length > self.max_length {
                    self.exhausted = true;
                } else {
                    self.indices[..self.current_length].fill(0);
                }
            }
        }
        Ok(!self.exhausted)
    }

    fn take_shard(&mut self, max: usize) -> Result<Option<WorkShard>> {
        if self.exhausted || max == 0 {
            return Ok(None);
        }
        let indices = self.indices;
        let len = self.current_length;
        let remaining = self.remaining_in_current_length();
        let count = remaining.min(max.min(65_536) as u64);
        if count == remaining {
            self.current_length += 1;
            self.indices.fill(0);
            self.exhausted = self.current_length > self.max_length;
        } else {
            self.advance_within_current_length(count);
        }
        Ok(Some(if let Some(symbols) = &self.unicode_charset {
            WorkShard::UnicodeBruteForce {
                charset: Arc::clone(symbols),
                len,
                indices,
                count,
            }
        } else {
            WorkShard::BruteForce {
                charset: Arc::clone(&self.charset),
                len,
                indices,
                count,
            }
        }))
    }

    fn estimated_total(&self) -> Option<u64> {
        let base = self.alphabet_size() as u64;
        let mut total = 0u64;
        for len in self.min_length..=self.max_length {
            total = total.checked_add(base.checked_pow(len as u32)?)?;
        }
        Some(total)
    }

    fn remaining_estimate(&self) -> Option<u64> {
        if self.exhausted {
            return Some(0);
        }
        let base = self.alphabet_size() as u64;
        let mut total = self.remaining_in_current_length();
        if total == u64::MAX {
            return None;
        }
        for len in (self.current_length + 1)..=self.max_length {
            total = total.checked_add(base.checked_pow(len as u32)?)?;
        }
        Some(total)
    }

    fn checkpoint(&self) -> Option<String> {
        let indices = if self.exhausted {
            String::new()
        } else {
            self.indices[..self.current_length]
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        Some(format!("{}:{indices}:{}", self.current_length, u8::from(self.exhausted)))
    }

    fn restore(&mut self, checkpoint: &str) -> Result<()> {
        let parts: Vec<_> = checkpoint.split(':').collect();
        ensure!(parts.len() == 3, "Invalid brute-force checkpoint");
        let len: usize = parts[0].parse()?;
        let exhausted = match parts[2] {
            "0" => false,
            "1" => true,
            other => bail!("Invalid brute-force checkpoint exhausted flag: {other}"),
        };
        let mut indices = [0usize; 20];
        if exhausted {
            ensure!(
                len == self.max_length + 1 && parts[1].is_empty(),
                "Invalid exhausted brute-force checkpoint"
            );
        } else {
            ensure!(
                (self.min_length..=self.max_length).contains(&len),
                "Brute-force checkpoint length out of range"
            );
            let values: Vec<_> = parts[1].split(',').collect();
            ensure!(
                values.len() == len,
                "Brute-force checkpoint index count does not match length"
            );
            for (i, value) in values.iter().enumerate() {
                let index: usize = value.parse()?;
                ensure!(index < self.alphabet_size(), "Brute-force checkpoint index out of bounds");
                indices[i] = index;
            }
        }
        self.indices = indices;
        self.current_length = len;
        self.exhausted = exhausted;
        Ok(())
    }

    fn config_signature(&self) -> String {
        self.config_sig.clone()
    }
    fn name(&self) -> &str {
        "brute-force"
    }
}

pub(super) fn execute_shard(
    charset: &[u8],
    len: usize,
    mut indices: [usize; 20],
    mut count: u64,
    verifier: &dyn crate::formats::PasswordVerifier,
    stop: &std::sync::atomic::AtomicBool,
    global_attempts: &std::sync::atomic::AtomicU64,
) -> Result<Option<Vec<u8>>> {
    use super::add_and_maybe_flush;
    use std::sync::atomic::Ordering;
    ensure!(len > 0 && len <= 20 && !charset.is_empty(), "Invalid brute-force shard");
    let base = charset.len();
    ensure!(
        indices[..len].iter().all(|&idx| idx < base),
        "Brute-force shard index out of bounds"
    );
    let mut buf = [0u8; 20];
    for (dst, &idx) in buf[..len - 1].iter_mut().zip(&indices[..len - 1]) {
        *dst = charset[idx];
    }
    let mut pending_attempts = 0u64;
    while count > 0 && !stop.load(Ordering::Relaxed) {
        let start_last = indices[len - 1];
        let group_len = count.min((base - start_last) as u64) as usize;
        let last = &charset[start_last..start_last + group_len];
        let res = verifier.verify_prefix_group(&buf[..len - 1], last, stop)?;
        crate::formats::validate_check_result(res, group_len, stop)?;
        add_and_maybe_flush(&mut pending_attempts, res.attempts, global_attempts, false);
        if let Some(idx) = res.matched {
            add_and_maybe_flush(&mut pending_attempts, 0, global_attempts, true);
            buf[len - 1] = last[idx];
            return Ok(Some(buf[..len].to_vec()));
        }
        count -= group_len as u64;
        if count == 0 || stop.load(Ordering::Relaxed) {
            break;
        }
        indices[len - 1] = 0;
        let mut advanced = false;
        for i in (0..len - 1).rev() {
            if indices[i] + 1 < base {
                indices[i] += 1;
                buf[i] = charset[indices[i]];
                advanced = true;
                break;
            }
            indices[i] = 0;
            buf[i] = charset[0];
        }
        ensure!(advanced, "Brute-force shard extends past its search space");
    }
    add_and_maybe_flush(&mut pending_attempts, 0, global_attempts, true);
    Ok(None)
}

pub(super) fn execute_unicode_shard(
    charset: &[Vec<u8>],
    len: usize,
    mut indices: [usize; 20],
    mut count: u64,
    context: &super::ShardContext<'_>,
    batch: &mut CandidateBatch,
) -> Result<Option<Vec<u8>>> {
    let (verifier, stop, global_attempts) = (context.verifier, context.stop, context.attempts);
    use std::sync::atomic::Ordering;
    ensure!(len > 0 && len <= 20 && !charset.is_empty(), "Invalid Unicode brute-force shard");
    ensure!(
        charset
            .iter()
            .all(|s| std::str::from_utf8(s).is_ok_and(|s| s.chars().count() == 1)),
        "Invalid Unicode alphabet"
    );
    ensure!(
        indices[..len].iter().all(|&i| i < charset.len()),
        "Unicode shard index out of bounds"
    );
    let mut buf = [0u8; 80];
    while count > 0 && !stop.load(Ordering::Relaxed) {
        batch.clear();
        let take = count.min(4096);
        for _ in 0..take {
            let mut pos = 0;
            for &idx in &indices[..len] {
                let symbol = &charset[idx];
                buf[pos..pos + symbol.len()].copy_from_slice(symbol);
                pos += symbol.len();
            }
            ensure!(batch.push(&buf[..pos]), "Unicode candidate batch exceeds its byte limit");
            count -= 1;
            let mut advanced = false;
            for i in (0..len).rev() {
                if indices[i] + 1 < charset.len() {
                    indices[i] += 1;
                    advanced = true;
                    break;
                }
                indices[i] = 0;
            }
            ensure!(advanced || count == 0, "Unicode shard extends past its search space");
        }
        let result = verifier.verify_batch(batch, stop)?;
        crate::formats::validate_check_result(result, batch.len(), stop)?;
        global_attempts.fetch_add(result.attempts, Ordering::Relaxed);
        if let Some(idx) = result.matched {
            return Ok(Some(batch.get(idx).unwrap().to_vec()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence() {
        let mut src = BruteForceSource::new("ab".into(), 1, 2).unwrap();
        let mut batch = CandidateBatch::new();
        src.fill_batch(&mut batch, 1024).unwrap();
        assert_eq!(batch.get(0), Some(&b"a"[..]));
        assert_eq!(batch.get(1), Some(&b"b"[..]));
        assert_eq!(batch.get(2), Some(&b"aa"[..]));
        assert_eq!(batch.len(), 6);
    }

    #[test]
    fn total() {
        let src = BruteForceSource::new("ab".into(), 1, 3).unwrap();
        assert_eq!(src.estimated_total(), Some(2 + 4 + 8));
    }

    #[test]
    fn deduplicates_charset() {
        let src = BruteForceSource::new("aabb".into(), 1, 2).unwrap();
        assert_eq!(src.estimated_total(), Some(2 + 4));
    }

    #[test]
    fn restore_rejects_out_of_bounds_checkpoint() {
        let mut src = BruteForceSource::new("01".into(), 1, 3).unwrap();
        assert!(src.restore("2:0,5:0").is_err());
        assert!(src.restore("4:0,0,0,0:0").is_err());
        assert!(src.restore("2:0:0").is_err());
    }

    #[test]
    fn shard_checkpoint_roundtrip() {
        let mut src = BruteForceSource::new("ab".into(), 1, 2).unwrap();
        let shard = src.take_shard(3).unwrap().unwrap();
        match shard {
            WorkShard::BruteForce { len, count, .. } => {
                assert_eq!(len, 1);
                assert_eq!(count, 2);
            }
            _ => unreachable!(),
        }
        assert_eq!(src.remaining_estimate(), Some(4));
        let ck = src.checkpoint().unwrap();
        let mut restored = BruteForceSource::new("ab".into(), 1, 2).unwrap();
        restored.restore(&ck).unwrap();
        let mut batch = CandidateBatch::new();
        restored.fill_batch(&mut batch, 10).unwrap();
        assert_eq!(batch.get(0), Some(&b"aa"[..]));
        assert_eq!(batch.len(), 4);
    }
}
