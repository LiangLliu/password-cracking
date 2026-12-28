use super::{CandidateBatch, PasswordSource, WorkShard};
use anyhow::{Context, Result, bail, ensure};
use memchr::memchr;
use memmap2::Mmap;
use rustix::fd::{AsRawFd, OwnedFd};
use std::collections::HashSet;
use std::fs::{File, read_dir};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

pub(crate) type SharedSeen = Arc<Mutex<HashSet<Vec<u8>>>>;

const EXACT_COUNT_LIMIT: u64 = 128 * 1024 * 1024;
const SAMPLE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct DictionaryOptions {
    pub dedup: bool,
    /// Preserve spaces, comment-like words and empty lines; remove only line endings.
    pub raw: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WordRead {
    Word,
    Pending,
    Exhausted,
    Cancelled,
}

pub struct DictionarySource {
    backend: DictBackend,
    options: DictionaryOptions,
    seen: SharedSeen,
    config_sig: String,
    input_root: Option<PathBuf>,
    stop: Arc<AtomicBool>,
}

enum DictBackend {
    Mapped {
        files: Vec<MappedFile>,
        file_index: usize,
        offset: usize,
        total: Option<u64>,
        total_bytes: u64,
        suffix_bytes: Vec<u64>,
    },
    Stdin(InputReader),
}

struct MappedFile {
    path: PathBuf,
    mmap: Arc<Mmap>,
}

struct InputReader {
    fd: OwnedFd,
    data: Vec<u8>,
    start: usize,
    exhausted: bool,
    nfds: i32,
    fds: Vec<rustix::event::FdSetElement>,
}

impl InputReader {
    fn new() -> Result<Self> {
        // The owned duplicate keeps the descriptor alive throughout select/read.
        let fd = rustix::io::fcntl_dupfd_cloexec(std::io::stdin(), 0)
            .context("Cannot open standard input")?;
        let nfds = fd
            .as_raw_fd()
            .checked_add(1)
            .context("Invalid stdin descriptor")?;
        let fds = vec![
            rustix::event::FdSetElement::default();
            rustix::event::fd_set_num_elements(1, nfds)
        ];
        Ok(Self {
            fd,
            data: Vec::with_capacity(8192),
            start: 0,
            exhausted: false,
            nfds,
            fds,
        })
    }

    fn ready(&mut self, wait: bool) -> Result<bool> {
        // select also supports macOS terminals and /dev/null, unlike poll.
        self.fds.fill(Default::default());
        rustix::event::fd_set_insert(&mut self.fds, self.fd.as_raw_fd());
        let timeout = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: if wait { 50_000_000 } else { 0 },
        };
        // SAFETY: the set contains only self.fd, held open by OwnedFd. Storage is
        // sized with fd_set_num_elements, and no descriptor is closed during the call.
        let result = unsafe {
            rustix::event::select(self.nfds, Some(&mut self.fds), None, None, Some(&timeout))
        };
        match result {
            Ok(n) => Ok(n > 0),
            Err(rustix::io::Errno::INTR) => Ok(false),
            Err(error) => Err(error).context("Cannot wait for standard input"),
        }
    }

    fn next_word(
        &mut self,
        out: &mut Vec<u8>,
        raw: bool,
        wait: bool,
        stop: &AtomicBool,
    ) -> Result<WordRead> {
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(WordRead::Cancelled);
            }
            let rest = &self.data[self.start..];
            if let Some(end) = memchr(b'\n', rest) {
                let line = candidate_line(&rest[..end], raw, true);
                if let Some(line) = line {
                    out.extend_from_slice(line);
                }
                self.start += end + 1;
                if line.is_some() {
                    return Ok(WordRead::Word);
                }
                continue;
            }
            if self.exhausted {
                if !rest.is_empty() {
                    let line = candidate_line(rest, raw, false);
                    if let Some(line) = line {
                        out.extend_from_slice(line);
                    }
                    self.start = self.data.len();
                    if line.is_some() {
                        return Ok(WordRead::Word);
                    }
                }
                return Ok(WordRead::Exhausted);
            }
            if !self.ready(wait)? {
                if wait {
                    continue;
                }
                return Ok(WordRead::Pending);
            }
            if self.start > 0 {
                self.data.drain(..self.start);
                self.start = 0;
            }
            let mut chunk = [0u8; 8192];
            match rustix::io::read(&self.fd, &mut chunk) {
                Ok(0) => self.exhausted = true,
                Ok(n) => {
                    ensure!(
                        self.data.len().saturating_add(n) <= u32::MAX as usize,
                        "Stdin password exceeds the 4 GiB byte limit"
                    );
                    self.data.extend_from_slice(&chunk[..n]);
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error).context("Failed to read standard input"),
            }
        }
    }
}

pub(super) fn candidate_line(line: &[u8], raw: bool, terminated: bool) -> Option<&[u8]> {
    if raw {
        Some(if terminated {
            line.strip_suffix(b"\r").unwrap_or(line)
        } else {
            line
        })
    } else {
        let line = line.trim_ascii();
        (!line.is_empty() && !line.starts_with(b"#")).then_some(line)
    }
}

impl DictionarySource {
    pub fn new(path: &Path) -> Result<Self> {
        Self::with_options(path, DictionaryOptions::default())
    }
    pub fn with_dedup(path: &Path, dedup: bool) -> Result<Self> {
        Self::with_options(path, DictionaryOptions { dedup, raw: false })
    }
    pub fn with_options(path: &Path, options: DictionaryOptions) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        if path == Path::new("-") {
            return Ok(Self {
                backend: DictBackend::Stdin(InputReader::new()?),
                options,
                seen: Arc::new(Mutex::new(HashSet::new())),
                config_sig: format!("dict:stdin:raw={}:dedup={}", options.raw, options.dedup),
                input_root: None,
                stop,
            });
        }
        let mut paths = Vec::new();
        let input_root = if path.is_file() {
            paths.push(path.to_path_buf());
            None
        } else if path.is_dir() {
            collect_txt_files(path, &mut paths)?;
            paths.sort();
            Some(path.canonicalize()?)
        } else {
            bail!("Not a file or directory: {}", path.display());
        };
        ensure!(!paths.is_empty(), "No .txt files found in {}", path.display());
        let mut files = Vec::with_capacity(paths.len());
        let mut total_bytes = 0u64;
        let mut sig = format!("dict:raw={}:dedup={};", options.raw, options.dedup);
        for path in paths {
            let file =
                File::open(&path).with_context(|| format!("Cannot read {}", path.display()))?;
            let len = file.metadata()?.len();
            let canonical = path.canonicalize()?;
            total_bytes = total_bytes.saturating_add(len);
            sig.push_str(&format!(
                "{}#{len};",
                crate::utils::hex_bytes(canonical.as_os_str().as_encoded_bytes())
            ));
            // SAFETY: callers must keep mapped wordlists immutable during a run.
            // Checkpoints additionally hash their contents before saving/restoring.
            let mmap = unsafe { Mmap::map(&file) }
                .with_context(|| format!("Cannot mmap {}", path.display()))?;
            files.push(MappedFile {
                path: canonical,
                mmap: Arc::new(mmap),
            });
        }
        ensure!(total_bytes > 0, "No passwords found in {}", path.display());
        let mut suffix_bytes = vec![0u64; files.len() + 1];
        for i in (0..files.len()).rev() {
            suffix_bytes[i] = suffix_bytes[i + 1].saturating_add(files[i].mmap.len() as u64);
        }
        let total = if total_bytes <= EXACT_COUNT_LIMIT {
            let exact = files
                .iter()
                .map(|f| count_lines(&f.mmap, options.raw))
                .sum::<u64>();
            ensure!(exact > 0, "No passwords found in {}", path.display());
            Some(exact)
        } else {
            estimate_lines_sampled(&files, total_bytes, options.raw)
        };
        Ok(Self {
            backend: DictBackend::Mapped {
                files,
                file_index: 0,
                offset: 0,
                total,
                total_bytes,
                suffix_bytes,
            },
            options,
            seen: Arc::new(Mutex::new(HashSet::new())),
            config_sig: sig,
            input_root,
            stop,
        })
    }

    /// Consumes the next mapped wordlist slice of roughly `target_bytes` bytes,
    /// ending on a line boundary. Returns `None` for stdin, exhausted input,
    /// or cancellation.
    pub(crate) fn take_mapped_slice(
        &mut self,
        target_bytes: usize,
    ) -> Option<(Arc<Mmap>, usize, usize, bool)> {
        if self.stop.load(Ordering::Acquire) {
            return None;
        }
        let raw = self.options.raw;
        let DictBackend::Mapped {
            files,
            file_index,
            offset,
            ..
        } = &mut self.backend
        else {
            return None;
        };
        while *file_index < files.len() && *offset >= files[*file_index].mmap.len() {
            *file_index += 1;
            *offset = 0;
        }
        if *file_index >= files.len() {
            return None;
        }
        let mmap = Arc::clone(&files[*file_index].mmap);
        let start = *offset;
        let approx = start.saturating_add(target_bytes.clamp(1, 4 * 1024 * 1024));
        let end = if approx >= mmap.len() {
            mmap.len()
        } else {
            memchr(b'\n', &mmap[approx..]).map_or(mmap.len(), |n| approx + n + 1)
        };
        *offset = end;
        if end >= mmap.len() {
            *file_index += 1;
            *offset = 0;
        }
        Some((mmap, start, end, raw))
    }

    pub(crate) fn next_word_into(&mut self, out: &mut Vec<u8>, wait: bool) -> Result<WordRead> {
        out.clear();
        if self.stop.load(Ordering::Acquire) {
            return Ok(WordRead::Cancelled);
        }
        match &mut self.backend {
            DictBackend::Mapped {
                files,
                file_index,
                offset,
                ..
            } => {
                let mut seen = self
                    .seen
                    .lock()
                    .map_err(|_| anyhow::anyhow!("Dictionary dedup lock poisoned"))?;
                if let Some(line) =
                    Self::next_mapped_line(files, file_index, offset, self.options, &mut seen)
                {
                    ensure!(
                        line.len() <= u32::MAX as usize,
                        "Dictionary password exceeds the 4 GiB byte limit"
                    );
                    out.extend_from_slice(line);
                    Ok(WordRead::Word)
                } else {
                    Ok(WordRead::Exhausted)
                }
            }
            DictBackend::Stdin(reader) => loop {
                let result = reader.next_word(out, self.options.raw, wait, &self.stop)?;
                if matches!(result, WordRead::Word) && self.options.dedup {
                    let mut seen = self
                        .seen
                        .lock()
                        .map_err(|_| anyhow::anyhow!("Dictionary dedup lock poisoned"))?;
                    if seen.contains(out.as_slice()) {
                        out.clear();
                        continue;
                    }
                    seen.insert(out.clone());
                }
                return Ok(result);
            },
        }
    }

    fn next_mapped_line<'a>(
        files: &'a [MappedFile],
        file_index: &mut usize,
        offset: &mut usize,
        options: DictionaryOptions,
        seen: &mut HashSet<Vec<u8>>,
    ) -> Option<&'a [u8]> {
        loop {
            if *file_index >= files.len() {
                return None;
            }
            let data = &files[*file_index].mmap;
            if *offset >= data.len() {
                *file_index += 1;
                *offset = 0;
                continue;
            }
            let rest = &data[*offset..];
            let end = memchr(b'\n', rest).unwrap_or(rest.len());
            let terminated = end < rest.len();
            let line = candidate_line(&rest[..end], options.raw, terminated);
            *offset += end + usize::from(terminated);
            if let Some(line) = line {
                if options.dedup {
                    if seen.contains(line) {
                        continue;
                    }
                    seen.insert(line.to_vec());
                }
                return Some(line);
            }
        }
    }
}

fn collect_txt_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut visited = HashSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if !visited.insert(dir.canonicalize()?) {
            continue;
        }
        for entry in read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file()
                && path
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("txt"))
            {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn count_lines(data: &[u8], raw: bool) -> u64 {
    let mut count = 0;
    let mut start = 0;
    while start < data.len() {
        let rest = &data[start..];
        let end = memchr(b'\n', rest).unwrap_or(rest.len());
        if candidate_line(&rest[..end], raw, end < rest.len()).is_some() {
            count += 1;
        }
        start += end + usize::from(end < rest.len());
    }
    count
}

fn estimate_lines_sampled(files: &[MappedFile], total_bytes: u64, raw: bool) -> Option<u64> {
    let mut bytes = 0usize;
    let mut lines = 0u64;
    for file in files {
        let data = &file.mmap;
        let budget = SAMPLE_BYTES.saturating_sub(bytes);
        if budget == 0 {
            break;
        }
        let limit = data.len().min(budget);
        let end = if limit < data.len() {
            memchr(b'\n', &data[limit..]).map_or(data.len(), |n| limit + n + 1)
        } else {
            data.len()
        };
        lines = lines.saturating_add(count_lines(&data[..end], raw));
        bytes = bytes.saturating_add(end);
    }
    if bytes == 0 || lines == 0 {
        return None;
    }
    u64::try_from((u128::from(total_bytes) * u128::from(lines) / (bytes as u128)).max(1)).ok()
}

impl PasswordSource for DictionarySource {
    fn fill_batch(&mut self, batch: &mut CandidateBatch, max: usize) -> Result<bool> {
        batch.clear();
        if max == 0 || self.stop.load(Ordering::Acquire) {
            return Ok(false);
        }
        match &mut self.backend {
            DictBackend::Mapped {
                files,
                file_index,
                offset,
                ..
            } => {
                let mut seen = self
                    .seen
                    .lock()
                    .map_err(|_| anyhow::anyhow!("Dictionary dedup lock poisoned"))?;
                while batch.len() < max && !self.stop.load(Ordering::Acquire) {
                    let previous = (*file_index, *offset);
                    let Some(line) =
                        Self::next_mapped_line(files, file_index, offset, self.options, &mut seen)
                    else {
                        return Ok(false);
                    };
                    ensure!(
                        line.len() <= u32::MAX as usize,
                        "Dictionary password exceeds the 4 GiB byte limit"
                    );
                    if !batch.push(line) {
                        if self.options.dedup {
                            seen.remove(line);
                        }
                        *file_index = previous.0;
                        *offset = previous.1;
                        return Ok(true);
                    }
                }
                Ok(true)
            }
            DictBackend::Stdin(_) => {
                let mut word = Vec::with_capacity(128);
                while batch.len() < max {
                    match self.next_word_into(&mut word, batch.is_empty())? {
                        WordRead::Word => {
                            ensure!(
                                batch.push(&word),
                                "Stdin candidate batch exceeds the 4 GiB byte limit"
                            );
                        }
                        WordRead::Pending => return Ok(true),
                        WordRead::Exhausted | WordRead::Cancelled => return Ok(false),
                    }
                }
                Ok(true)
            }
        }
    }

    fn take_shard(&mut self, max: usize) -> Result<Option<WorkShard>> {
        if max <= 256 {
            return Ok(None);
        }
        let Some((mmap, start, end, raw)) = self.take_mapped_slice(max.saturating_mul(12)) else {
            return Ok(None);
        };
        if self.options.dedup {
            Ok(Some(WorkShard::DictSliceDedup {
                mmap,
                start,
                end,
                raw,
                seen: Arc::clone(&self.seen),
            }))
        } else {
            Ok(Some(WorkShard::DictSlice {
                mmap,
                start,
                end,
                raw,
            }))
        }
    }

    fn estimated_total(&self) -> Option<u64> {
        match &self.backend {
            DictBackend::Mapped { total, .. } => *total,
            DictBackend::Stdin(_) => None,
        }
    }
    fn remaining_estimate(&self) -> Option<u64> {
        let DictBackend::Mapped {
            files,
            file_index,
            offset,
            total,
            total_bytes,
            suffix_bytes,
        } = &self.backend
        else {
            return None;
        };
        let total = (*total)?;
        if *file_index >= files.len() {
            return Some(0);
        }
        let bytes = files[*file_index].mmap.len().saturating_sub(*offset) as u64
            + suffix_bytes[*file_index + 1];
        Some(
            u64::try_from(u128::from(total) * u128::from(bytes) / u128::from(*total_bytes))
                .unwrap_or(total),
        )
    }
    fn checkpoint(&self) -> Option<String> {
        match &self.backend {
            DictBackend::Mapped {
                files,
                file_index,
                offset,
                ..
            } => {
                let mut index = *file_index;
                let mut offset = *offset;
                while index < files.len() && offset >= files[index].mmap.len() {
                    index += 1;
                    offset = 0;
                }
                Some(format!("{index}:{offset}"))
            }
            DictBackend::Stdin(_) => None,
        }
    }
    fn restore(&mut self, checkpoint: &str) -> Result<()> {
        let DictBackend::Mapped {
            files,
            file_index,
            offset,
            ..
        } = &mut self.backend
        else {
            bail!("Cannot restore checkpoint for stdin wordlist");
        };
        let (idx, off) = checkpoint
            .split_once(':')
            .context("Invalid dictionary checkpoint")?;
        let idx: usize = idx.parse()?;
        let off: usize = off.parse()?;
        ensure!(idx <= files.len(), "Checkpoint file index out of range");
        if idx == files.len() {
            ensure!(off == 0, "Invalid exhausted dictionary offset");
        } else {
            let data = &files[idx].mmap;
            ensure!(off <= data.len(), "Checkpoint offset out of range");
            ensure!(
                off == 0 || off == data.len() || data[off - 1] == b'\n',
                "Checkpoint offset is not a line boundary"
            );
        }
        *file_index = idx;
        *offset = off;
        self.seen
            .lock()
            .map_err(|_| anyhow::anyhow!("Dictionary dedup lock poisoned"))?
            .clear();
        Ok(())
    }
    fn config_signature(&self) -> String {
        self.config_sig.clone()
    }
    fn name(&self) -> &str {
        "dictionary"
    }
    fn input_paths(&self) -> Vec<PathBuf> {
        let DictBackend::Mapped { files, .. } = &self.backend else {
            return Vec::new();
        };
        let mut paths = files.iter().map(|f| f.path.clone()).collect::<Vec<_>>();
        if let Some(root) = &self.input_root {
            paths.push(root.clone());
        }
        paths
    }
    fn set_cancellation(&mut self, stop: Arc<AtomicBool>) {
        self.stop = stop;
    }
}

pub(super) fn execute_shard(
    mmap: &[u8],
    start: usize,
    end: usize,
    raw: bool,
    dedup_seen: Option<&Mutex<HashSet<Vec<u8>>>>,
    context: &super::ShardContext<'_>,
    batch: &mut CandidateBatch,
) -> Result<Option<Vec<u8>>> {
    let (verifier, stop, global_attempts) = (context.verifier, context.stop, context.attempts);
    ensure!(start <= end && end <= mmap.len(), "Invalid dictionary shard range");
    ensure!(
        start == 0 || mmap[start - 1] == b'\n',
        "Dictionary shard does not begin on a line boundary"
    );
    ensure!(
        end == mmap.len() || end == 0 || mmap[end - 1] == b'\n',
        "Dictionary shard does not end on a line boundary"
    );
    let mut pos = start;
    let data = &mmap[..end];
    batch.clear();
    while pos < end && !stop.load(Ordering::Relaxed) {
        let rest = &data[pos..];
        let n = memchr(b'\n', rest).unwrap_or(rest.len());
        let line = candidate_line(&rest[..n], raw, n < rest.len());
        pos += n + usize::from(n < rest.len());
        let Some(line) = line else {
            continue;
        };
        if let Some(seen) = dedup_seen {
            let mut seen = seen
                .lock()
                .map_err(|_| anyhow::anyhow!("Dictionary dedup lock poisoned"))?;
            if seen.contains(line) {
                continue;
            }
            seen.insert(line.to_vec());
        }
        if !batch.push(line) {
            if let Some(hit) = verify_and_clear_batch(batch, verifier, stop, global_attempts)? {
                return Ok(Some(hit));
            }
            ensure!(batch.push(line), "Dictionary password exceeds the 4 GiB byte limit");
        }
        if batch.len() >= 4096
            && let Some(hit) = verify_and_clear_batch(batch, verifier, stop, global_attempts)?
        {
            return Ok(Some(hit));
        }
    }
    if !stop.load(Ordering::Relaxed)
        && let Some(hit) = verify_and_clear_batch(batch, verifier, stop, global_attempts)?
    {
        return Ok(Some(hit));
    }
    batch.clear();
    Ok(None)
}

pub(super) fn verify_and_clear_batch(
    batch: &mut CandidateBatch,
    verifier: &dyn crate::formats::PasswordVerifier,
    stop: &AtomicBool,
    attempts: &std::sync::atomic::AtomicU64,
) -> Result<Option<Vec<u8>>> {
    if batch.is_empty() {
        return Ok(None);
    }
    let result = verifier.verify_batch(batch, stop)?;
    crate::formats::validate_check_result(result, batch.len(), stop)?;
    attempts.fetch_add(result.attempts, Ordering::Relaxed);
    let matched = result.matched.map(|idx| batch.get(idx).unwrap().to_vec());
    batch.clear();
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_wordlist(contents: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(contents).unwrap();
        f.flush().unwrap();
        f
    }

    fn collect(src: &mut DictionarySource) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut batch = CandidateBatch::new();
        loop {
            let more = src.fill_batch(&mut batch, 1024).unwrap();
            out.extend(batch.iter().map(|b| b.to_vec()));
            if !more {
                break;
            }
        }
        out
    }

    #[test]
    fn streams_all_lines_including_non_utf8() {
        let f = temp_wordlist(b"first\r\n# comment\n\n\xc3\xdc\xc2\xeb\nlast");
        let mut src = DictionarySource::new(f.path()).unwrap();
        let lines = collect(&mut src);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], b"first");
        assert_eq!(lines[1], &[0xC3, 0xDC, 0xC2, 0xEB]);
        assert_eq!(lines[2], b"last");
        assert_eq!(src.estimated_total(), Some(3));
    }

    #[test]
    fn dedups_when_requested() {
        let f = temp_wordlist(b"a\nb\na\nc\nb\n");
        let mut src = DictionarySource::with_dedup(f.path(), true).unwrap();
        let lines = collect(&mut src);
        assert_eq!(lines, vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
    }

    #[test]
    fn checkpoint_roundtrip() {
        // "one\n" is 4 bytes; start of "two" is offset 4.
        let f = temp_wordlist(b"one\ntwo\nthree\nfour\n");

        let mut src = DictionarySource::new(f.path()).unwrap();
        src.restore("0:4").unwrap();
        let lines = collect(&mut src);
        assert_eq!(lines, vec![b"two".to_vec(), b"three".to_vec(), b"four".to_vec()]);

        // End-of-file checkpoint points past the only file.
        let mut src2 = DictionarySource::new(f.path()).unwrap();
        src2.restore("1:0").unwrap();
        assert!(collect(&mut src2).is_empty());
    }

    #[test]
    fn directory_mode_is_sorted_and_complete() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("b.txt"), b"b1\nb2\n").unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a1\n").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/c.txt"), b"c1\n").unwrap();
        std::fs::write(dir.path().join("ignored.md"), b"nope\n").unwrap();

        let mut src = DictionarySource::new(dir.path()).unwrap();
        let lines = collect(&mut src);
        assert_eq!(
            lines,
            vec![
                b"a1".to_vec(),
                b"b1".to_vec(),
                b"b2".to_vec(),
                b"c1".to_vec()
            ]
        );
    }

    #[test]
    fn shard_splits_on_line_boundaries() {
        let mut data = Vec::new();
        for i in 0..1000 {
            use std::io::Write;
            writeln!(data, "word{i:04}").unwrap();
        }
        let f = temp_wordlist(&data);
        let mut src = DictionarySource::new(f.path()).unwrap();
        let mut collected = Vec::new();
        while let Some(shard) = src.take_shard(512).unwrap() {
            if let WorkShard::DictSlice {
                mmap, start, end, ..
            } = shard
            {
                let mut pos = start;
                while pos < end {
                    let rest = &mmap[pos..end];
                    let line_end = memchr(b'\n', rest).unwrap_or(rest.len());
                    let line = rest[..line_end].trim_ascii();
                    if !line.is_empty() && !line.starts_with(b"#") {
                        collected.push(line.to_vec());
                    }
                    pos += line_end + usize::from(line_end < rest.len());
                }
            }
        }
        assert_eq!(collected.len(), 1000);
        assert_eq!(collected[0], b"word0000");
        assert_eq!(collected[999], b"word0999");
    }
}
