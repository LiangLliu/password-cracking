use crate::checkpoint::{CheckpointStore, SessionIdentity};
use crate::formats::{PasswordVerifier, VerifyOptions};
use crate::generators::{CandidateBatch, PasswordSource, WorkShard};
use anyhow::{Context, Result, ensure};
use crossbeam_channel::{SendTimeoutError, bounded};
use indicatif::{ProgressBar, ProgressStyle};
use std::any::Any;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct CrackResult {
    /// Exact password bytes, including non-UTF-8 passwords.
    pub password: Option<Vec<u8>>,
    pub attempts: u64,
    pub duration: Duration,
    pub speed: f64,
    pub interrupted: bool,
}

impl CrackResult {
    pub fn password_utf8(&self) -> Option<&str> {
        self.password
            .as_deref()
            .and_then(|p| std::str::from_utf8(p).ok())
    }
}

#[repr(align(128))]
struct CachePadded<T>(T);

enum WorkPayload {
    Shard(Box<WorkShard>),
    Batch(CandidateBatch),
}
struct WorkItem {
    seq: u64,
    adaptive_used: usize,
    guided_capped: bool,
    payload: WorkPayload,
}

pub struct CrackerEngine {
    verifier: Arc<dyn PasswordVerifier>,
    source: Box<dyn PasswordSource>,
    thread_count: usize,
    checkpoint: Option<CheckpointConfig>,
    target: PathBuf,
    options: VerifyOptions,
}

struct CheckpointConfig {
    path: PathBuf,
    interval: Duration,
}

impl CrackerEngine {
    pub fn new(
        file: &Path,
        source: Box<dyn PasswordSource>,
        threads: Option<usize>,
    ) -> Result<Self> {
        Self::new_with_options(file, source, threads, VerifyOptions::default())
    }
    pub fn new_with_options(
        file: &Path,
        source: Box<dyn PasswordSource>,
        threads: Option<usize>,
        options: VerifyOptions,
    ) -> Result<Self> {
        let verifier = crate::formats::create_verifier_with_options(file, options)?;
        Self::new_with_verifier(file, source, verifier, threads, options)
    }
    /// Allows callers and tests to use an existing verifier with the same engine.
    pub fn new_with_verifier(
        file: &Path,
        source: Box<dyn PasswordSource>,
        verifier: Box<dyn PasswordVerifier>,
        threads: Option<usize>,
        options: VerifyOptions,
    ) -> Result<Self> {
        let thread_count =
            threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
        ensure!((1..=4096).contains(&thread_count), "Thread count must be between 1 and 4096");
        Ok(Self {
            verifier: Arc::from(verifier),
            source,
            thread_count,
            checkpoint: None,
            target: file.to_path_buf(),
            options,
        })
    }
    pub fn with_checkpoint(mut self, path: PathBuf, interval: Duration) -> Self {
        self.checkpoint = Some(CheckpointConfig {
            path,
            interval: interval.max(Duration::from_millis(1)),
        });
        self
    }
    pub fn crack(self, quiet: bool) -> Result<CrackResult> {
        self.crack_with_cancel(quiet, Arc::new(AtomicBool::new(false)))
    }
    /// A caller may set stop from another thread. Built-in blocking sources also
    /// observe it, so cancellation does not wait for stdin to close.
    pub fn crack_with_cancel(self, quiet: bool, stop: Arc<AtomicBool>) -> Result<CrackResult> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.crack_inner(quiet, stop)))
            .unwrap_or_else(|panic| {
                Err(anyhow::anyhow!("Cracking session panicked: {}", panic_message(panic)))
            })
    }

    fn crack_inner(mut self, quiet: bool, stop: Arc<AtomicBool>) -> Result<CrackResult> {
        let started = Instant::now();
        self.source.set_cancellation(Arc::clone(&stop));
        let total = self.source.estimated_total();
        let remaining = self.source.remaining_estimate();
        if !quiet {
            println!(
                "\nFormat:  {} ({})",
                self.verifier.format_name(),
                self.verifier.encryption_info()
            );
            println!("Attack:  {}", self.source.name());
            println!("Threads: {}", self.thread_count);
            if let Some(n) = total {
                println!("Keyspace: {}", crate::utils::format_number(n));
            }
        }
        let initial_position = self.source.checkpoint();
        let checkpoint = if let Some(config) = &self.checkpoint {
            crate::checkpoint::validate_checkpoint_path(&config.path, &self.target, &*self.source)?;
            let state = initial_position
                .as_ref()
                .context("This source does not support checkpoints (stdin is not seekable)")?;
            let identity = SessionIdentity::new(&self.target, &*self.source, self.options)?;
            let store = Arc::new(CheckpointStore::new(config.path.clone(), identity)?);
            store.persist(state)?;
            Some(store)
        } else {
            None
        };
        let queue_capacity = self.thread_count + 2;
        let tracker = checkpoint.as_ref().map(|_| {
            Arc::new(Frontier::new(
                initial_position.unwrap(),
                queue_capacity + self.thread_count + 1,
            ))
        });
        let pb = if quiet {
            ProgressBar::hidden()
        } else {
            build_progress_bar(remaining)
        };
        if !quiet || checkpoint.is_some() {
            pb.enable_steady_tick(Duration::from_millis(100));
        }
        let attempts = Arc::new(CachePadded(AtomicU64::new(0)));
        let password = Arc::new(Mutex::new(None::<Vec<u8>>));
        let adaptive = Arc::new(CachePadded(AtomicUsize::new(32)));
        let (tx, rx) = bounded::<WorkItem>(queue_capacity);
        let (recycle_tx, recycle_rx) = bounded::<CandidateBatch>(queue_capacity + 2);
        let mut threads = ThreadGroup::new(Arc::clone(&stop));
        let workers = self.thread_count;
        let operation = (|| -> Result<bool> {
            for worker in 0..workers {
                let rx = rx.clone();
                let recycle = recycle_tx.clone();
                let verifier = Arc::clone(&self.verifier);
                let stop = Arc::clone(&stop);
                let attempts = Arc::clone(&attempts);
                let password = Arc::clone(&password);
                let tracker = tracker.clone();
                let adaptive = Arc::clone(&adaptive);
                threads.spawn(format!("cracker-{worker}"), true, move || {
                    let mut local = CandidateBatch::with_capacity(4096, 64 * 1024);
                    while !stop.load(Ordering::Acquire) {
                        let item = match rx.recv_timeout(Duration::from_millis(50)) {
                            Ok(item) => item,
                            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                        };
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        let batch_started = Instant::now();
                        let matched = match item.payload {
                            WorkPayload::Batch(batch) => {
                                let result = verifier.verify_batch(&batch, &stop)?;
                                crate::formats::validate_check_result(result, batch.len(), &stop)?;
                                attempts.0.fetch_add(result.attempts, Ordering::Relaxed);
                                let matched =
                                    result.matched.map(|idx| batch.get(idx).unwrap().to_vec());
                                let _ = recycle.try_send(batch);
                                matched
                            }
                            WorkPayload::Shard(shard) => {
                                shard.execute(&*verifier, &stop, &attempts.0, &mut local)?
                            }
                        };
                        if let Some(bytes) = matched {
                            let mut found = password
                                .lock()
                                .map_err(|_| anyhow::anyhow!("Password result lock poisoned"))?;
                            if found.is_none() {
                                *found = Some(bytes);
                            }
                            stop.store(true, Ordering::Release);
                            break;
                        }
                        if !stop.load(Ordering::Acquire)
                            && let Some(tracker) = &tracker
                        {
                            tracker.completed(item.seq)?;
                        }
                        if !item.guided_capped {
                            let elapsed = batch_started.elapsed();
                            let next = if elapsed < Duration::from_millis(250) {
                                (item.adaptive_used * 2).min(65_536)
                            } else if elapsed > Duration::from_secs(1) {
                                (item.adaptive_used / 2).max(8)
                            } else {
                                item.adaptive_used
                            };
                            let _ = adaptive.0.compare_exchange(
                                item.adaptive_used,
                                next,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            );
                        }
                    }
                    Ok(())
                })?;
            }
            let mut source = self.source;
            let source_stop = Arc::clone(&stop);
            let source_tracker = tracker.clone();
            let source_adaptive = Arc::clone(&adaptive);
            threads.spawn("candidate-source".into(), false, move || {
                let mut seq = 0;
                while !source_stop.load(Ordering::Acquire) {
                    if let Some(tracker) = &source_tracker && !tracker.wait_for_slot(&source_stop)? { break; }
                    let start = if source_tracker.is_some() { source.checkpoint().context("Source lost checkpoint support")? } else { String::new() };
                    let adaptive_used = source_adaptive.0.load(Ordering::Relaxed);
                    let (max, guided_capped) = match source.remaining_estimate() {
                        Some(n) if n > 0 => {
                            let guided = usize::try_from((n / (workers * 4) as u64).max(1)).unwrap_or(usize::MAX);
                            (guided.min(adaptive_used), guided < adaptive_used)
                        }
                        _ => (adaptive_used, false),
                    };
                    let (payload, more) = if let Some(shard) = source.take_shard(max)? {
                        (WorkPayload::Shard(Box::new(shard)), true)
                    } else {
                        let mut batch = recycle_rx.try_recv().unwrap_or_else(|_| CandidateBatch::with_capacity(max.min(4096), max * 12));
                        let more = source.fill_batch(&mut batch, max)?;
                        if batch.is_empty() {
                            if !source_stop.load(Ordering::Acquire) {
                                ensure!(!more, "Source returned an empty batch without exhaustion or cancellation");
                                if let Some(tracker) = &source_tracker {
                                    tracker.exhausted(source.checkpoint().context("Source lost checkpoint support")?)?;
                                }
                            }
                            break;
                        }
                        (WorkPayload::Batch(batch), more)
                    };
                    if let Some(tracker) = &source_tracker {
                        tracker.dispatched(seq, start, source.checkpoint().context("Source lost checkpoint support")?, !more)?;
                    }
                    let mut item = WorkItem { seq, adaptive_used, guided_capped, payload };
                    loop {
                        if source_stop.load(Ordering::Acquire) { return Ok(()); }
                        match tx.send_timeout(item, Duration::from_millis(50)) {
                            Ok(()) => break,
                            Err(SendTimeoutError::Timeout(retry)) => item = retry,
                            Err(SendTimeoutError::Disconnected(_)) => return Ok(()),
                        }
                    }
                    seq += 1;
                    if !more { break; }
                }
                Ok(())
            })?;
            drop(rx);
            drop(recycle_tx);
            if !quiet || checkpoint.is_some() {
                let progress_stop = Arc::clone(&stop);
                let progress_attempts = Arc::clone(&attempts);
                let progress_bar = pb.clone();
                let progress_checkpoint = checkpoint.clone();
                let progress_tracker = tracker.clone();
                let wakeup = Arc::clone(&threads.wakeup);
                let interval = self
                    .checkpoint
                    .as_ref()
                    .map_or(Duration::from_secs(5), |c| c.interval);
                threads.spawn("progress-checkpoint".into(), false, move || {
                    let mut last_save = Instant::now();
                    while !progress_stop.load(Ordering::Acquire) {
                        progress_bar.set_position(progress_attempts.0.load(Ordering::Relaxed));
                        if last_save.elapsed() >= interval {
                            if let (Some(store), Some(tracker)) =
                                (&progress_checkpoint, &progress_tracker)
                            {
                                store.persist(&tracker.safe_position()?)?;
                            }
                            last_save = Instant::now();
                        }
                        let guard = wakeup
                            .0
                            .lock()
                            .map_err(|_| anyhow::anyhow!("Progress lock poisoned"))?;
                        let _ = wakeup
                            .1
                            .wait_timeout(guard, Duration::from_millis(100))
                            .map_err(|_| anyhow::anyhow!("Progress lock poisoned"))?;
                    }
                    Ok(())
                })?;
            }
            threads.join_workers()?;
            Ok(stop.load(Ordering::Acquire))
        })();
        threads.request_stop();
        let joined = threads.join_remaining();
        pb.disable_steady_tick();
        let result = operation.and_then(|interrupted| joined.map(|_| interrupted));
        let has_password = password
            .lock()
            .map_err(|_| anyhow::anyhow!("Password result lock poisoned"))?
            .is_some();
        if let (Some(store), Some(tracker)) = (&checkpoint, &tracker)
            && (result.is_err()
                || (!has_password && result.as_ref().is_ok_and(|&interrupted| interrupted)))
        {
            // Save after all workers stop, so only completed work advances the frontier.
            if let Err(error) = tracker
                .safe_position()
                .and_then(|state| store.persist(&state))
            {
                pb.finish_with_message("Checkpoint error");
                return Err(error)
                    .context("Cannot preserve checkpoint after interruption or failure");
            }
        }
        let interrupted = match result {
            Ok(interrupted) => interrupted,
            Err(error) => {
                pb.finish_with_message("Failed");
                return Err(error);
            }
        };
        let found = password
            .lock()
            .map_err(|_| anyhow::anyhow!("Password result lock poisoned"))?
            .take();
        let interrupted = interrupted && found.is_none();
        if !interrupted
            && let Some(store) = &checkpoint
            && let Err(error) = store.cleanup()
        {
            eprintln!("Warning: cannot remove completed checkpoint: {error}");
        }
        let count = attempts.0.load(Ordering::Relaxed);
        let duration = started.elapsed();
        pb.set_position(count);
        match &found {
            Some(bytes) => {
                pb.finish_with_message(format!("Found: {}", crate::utils::display_password(bytes)))
            }
            None if interrupted => pb.finish_with_message("Interrupted"),
            None => pb.finish_with_message("Not found"),
        }
        Ok(CrackResult {
            password: found,
            attempts: count,
            duration,
            speed: count as f64 / duration.as_secs_f64().max(f64::EPSILON),
            interrupted,
        })
    }
}

pub fn canonical_target_string(path: &Path) -> String {
    path.canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

pub fn restore_checkpoint(
    path: &Path,
    target: &Path,
    source: &mut dyn PasswordSource,
) -> Result<()> {
    crate::checkpoint::restore_checkpoint(path, target, source, VerifyOptions::default())
}

struct BatchState {
    start: String,
    completed: bool,
}
struct BatchTracker {
    in_flight: BTreeMap<u64, BatchState>,
    next_start: String,
    exhausted: bool,
}
impl BatchTracker {
    fn new(start: String) -> Self {
        Self {
            in_flight: BTreeMap::new(),
            next_start: start,
            exhausted: false,
        }
    }
    fn advance(&mut self) {
        while self
            .in_flight
            .first_key_value()
            .is_some_and(|(_, state)| state.completed)
        {
            self.in_flight.pop_first();
        }
    }
    fn safe_position(&self) -> String {
        self.in_flight
            .first_key_value()
            .map_or_else(|| self.next_start.clone(), |(_, state)| state.start.clone())
    }
}
struct Frontier {
    state: Mutex<BatchTracker>,
    available: Condvar,
    limit: usize,
}
impl Frontier {
    fn new(start: String, limit: usize) -> Self {
        Self {
            state: Mutex::new(BatchTracker::new(start)),
            available: Condvar::new(),
            limit,
        }
    }
    fn wait_for_slot(&self, stop: &AtomicBool) -> Result<bool> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("Checkpoint frontier lock poisoned"))?;
        while state.in_flight.len() >= self.limit && !stop.load(Ordering::Acquire) {
            state = self
                .available
                .wait_timeout(state, Duration::from_millis(50))
                .map_err(|_| anyhow::anyhow!("Checkpoint frontier lock poisoned"))?
                .0;
        }
        Ok(!stop.load(Ordering::Acquire))
    }
    fn dispatched(&self, seq: u64, start: String, next: String, exhausted: bool) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("Checkpoint frontier lock poisoned"))?;
        ensure!(!state.exhausted, "Cannot dispatch work after source exhaustion");
        ensure!(state.in_flight.len() < self.limit, "Checkpoint frontier window exceeded");
        ensure!(
            state
                .in_flight
                .insert(
                    seq,
                    BatchState {
                        start,
                        completed: false
                    }
                )
                .is_none(),
            "Duplicate work sequence"
        );
        state.next_start = next;
        state.exhausted = exhausted;
        Ok(())
    }
    fn completed(&self, seq: u64) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("Checkpoint frontier lock poisoned"))?;
        state
            .in_flight
            .get_mut(&seq)
            .context("Unknown completed work sequence")?
            .completed = true;
        state.advance();
        self.available.notify_all();
        Ok(())
    }
    fn exhausted(&self, next: String) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("Checkpoint frontier lock poisoned"))?;
        state.next_start = next;
        state.exhausted = true;
        Ok(())
    }
    fn safe_position(&self) -> Result<String> {
        Ok(self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("Checkpoint frontier lock poisoned"))?
            .safe_position())
    }
}

struct TrackedThread {
    name: String,
    worker: bool,
    handle: std::thread::JoinHandle<Result<()>>,
}
struct ThreadGroup {
    stop: Arc<AtomicBool>,
    wakeup: Arc<(Mutex<()>, Condvar)>,
    handles: Vec<TrackedThread>,
}
impl ThreadGroup {
    fn new(stop: Arc<AtomicBool>) -> Self {
        Self {
            stop,
            wakeup: Arc::new((Mutex::new(()), Condvar::new())),
            handles: Vec::new(),
        }
    }
    fn spawn(
        &mut self,
        name: String,
        worker: bool,
        job: impl FnOnce() -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let stop = Arc::clone(&self.stop);
        let wakeup = Arc::clone(&self.wakeup);
        let label = name.clone();
        let handle = std::thread::Builder::new()
            .name(name.clone())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job))
                    .unwrap_or_else(|panic| {
                        Err(anyhow::anyhow!("{label} thread panicked: {}", panic_message(panic)))
                    });
                if result.is_err() {
                    stop.store(true, Ordering::Release);
                    wakeup.1.notify_all();
                }
                result
            })
            .with_context(|| format!("Cannot spawn {name} thread"))?;
        self.handles.push(TrackedThread {
            name,
            worker,
            handle,
        });
        Ok(())
    }
    fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.wakeup.1.notify_all();
    }
    fn join_workers(&mut self) -> Result<()> {
        let (workers, remaining): (Vec<_>, Vec<_>) = self.handles.drain(..).partition(|h| h.worker);
        self.handles = remaining;
        join_threads(workers)
    }
    fn join_remaining(&mut self) -> Result<()> {
        join_threads(std::mem::take(&mut self.handles))
    }
}
impl Drop for ThreadGroup {
    fn drop(&mut self) {
        self.request_stop();
        let _ = self.join_remaining();
    }
}
fn join_threads(handles: Vec<TrackedThread>) -> Result<()> {
    let mut first_error = None;
    for TrackedThread { name, handle, .. } in handles {
        let result = handle.join().unwrap_or_else(|panic| {
            Err(anyhow::anyhow!("{name} thread panicked: {}", panic_message(panic)))
        });
        if let Err(error) = result
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}
fn panic_message(panic: Box<dyn Any + Send>) -> String {
    if let Some(message) = panic.downcast_ref::<String>() {
        message.clone()
    } else if let Some(message) = panic.downcast_ref::<&str>() {
        (*message).to_owned()
    } else {
        "unknown panic".to_owned()
    }
}

fn build_progress_bar(total: Option<u64>) -> ProgressBar {
    match total {
        Some(n) => {
            let pb = ProgressBar::new(n);
            pb.set_style(
                ProgressStyle::default_bar()
                    .template(
                        "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} \
                         ({percent}%) {per_sec} ETA:{eta}",
                    )
                    .unwrap()
                    .progress_chars("#>-"),
            );
            pb
        }
        None => {
            let pb = ProgressBar::new_spinner();
            pb.set_style(
                ProgressStyle::default_spinner()
                    .template("{spinner:.green} [{elapsed_precise}] {pos} {per_sec}")
                    .unwrap(),
            );
            pb
        }
    }
}

#[cfg(test)]
mod tests;
