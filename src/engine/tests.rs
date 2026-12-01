use super::*;
use crate::formats::BatchCheckResult;
use std::io::Write;

struct ArraySource {
    words: Vec<Vec<u8>>,
    next: usize,
}

impl ArraySource {
    fn new(words: &[&[u8]]) -> Self {
        Self {
            words: words.iter().map(|s| s.to_vec()).collect(),
            next: 0,
        }
    }
}

impl PasswordSource for ArraySource {
    fn fill_batch(&mut self, batch: &mut CandidateBatch, max: usize) -> Result<bool> {
        batch.clear();
        while self.next < self.words.len() && batch.len() < max {
            ensure!(batch.push(&self.words[self.next]), "Test batch overflow");
            self.next += 1;
        }
        Ok(self.next < self.words.len())
    }
    fn estimated_total(&self) -> Option<u64> {
        Some(self.words.len() as u64)
    }
    fn remaining_estimate(&self) -> Option<u64> {
        Some((self.words.len() - self.next) as u64)
    }
    fn checkpoint(&self) -> Option<String> {
        Some(self.next.to_string())
    }
    fn restore(&mut self, state: &str) -> Result<()> {
        let next = state.parse()?;
        ensure!(next <= self.words.len(), "Invalid test cursor");
        self.next = next;
        Ok(())
    }
    fn config_signature(&self) -> String {
        format!("{:?}", self.words)
    }
    fn name(&self) -> &str {
        "test-array"
    }
}

struct MatchVerifier(Vec<u8>);
impl PasswordVerifier for MatchVerifier {
    fn verify(&self, password: &[u8]) -> Result<bool> {
        Ok(password == self.0)
    }
    fn format_name(&self) -> &'static str {
        "test"
    }
    fn encryption_info(&self) -> &str {
        "test"
    }
}

fn engine(source: Box<dyn PasswordSource>, verifier: Box<dyn PasswordVerifier>) -> CrackerEngine {
    CrackerEngine::new_with_verifier(
        Path::new("unused-test-target"),
        source,
        verifier,
        Some(2),
        VerifyOptions::default(),
    )
    .unwrap()
}

#[test]
fn raw_password_bytes_are_preserved() {
    let result = engine(
        Box::new(ArraySource::new(&[b"wrong", b"\xff\xfe", b"other"])),
        Box::new(MatchVerifier(b"\xff\xfe".to_vec())),
    )
    .crack(true)
    .unwrap();
    assert_eq!(result.password.as_deref(), Some(b"\xff\xfe".as_slice()));
    assert_eq!(result.password_utf8(), None);
    assert!(!result.interrupted);
}

struct FailingSource(bool);
impl PasswordSource for FailingSource {
    fn fill_batch(&mut self, _: &mut CandidateBatch, _: usize) -> Result<bool> {
        if self.0 {
            panic!("source panic");
        }
        anyhow::bail!("source read failure")
    }
    fn estimated_total(&self) -> Option<u64> {
        Some(1)
    }
    fn checkpoint(&self) -> Option<String> {
        Some("0".into())
    }
    fn restore(&mut self, _: &str) -> Result<()> {
        Ok(())
    }
    fn name(&self) -> &str {
        "failing"
    }
}

#[test]
fn source_errors_and_panics_are_runtime_errors() {
    for panic in [false, true] {
        let error =
            engine(Box::new(FailingSource(panic)), Box::new(MatchVerifier(b"unused".to_vec())))
                .crack(true)
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(if panic { "panicked" } else { "read failure" })
        );
    }
}

struct BrokenVerifier(bool);
impl PasswordVerifier for BrokenVerifier {
    fn verify(&self, _: &[u8]) -> Result<bool> {
        if self.0 {
            panic!("worker panic");
        }
        Ok(false)
    }
    fn verify_batch(&self, batch: &CandidateBatch, _: &AtomicBool) -> Result<BatchCheckResult> {
        if self.0 {
            self.verify(batch.get(0).unwrap())?;
        }
        Ok(BatchCheckResult::default())
    }
    fn format_name(&self) -> &'static str {
        "broken"
    }
    fn encryption_info(&self) -> &str {
        "broken"
    }
}

#[test]
fn worker_panics_and_incomplete_results_are_errors() {
    for panic in [false, true] {
        let error =
            engine(Box::new(ArraySource::new(&[b"candidate"])), Box::new(BrokenVerifier(panic)))
                .crack(true)
                .unwrap_err();
        assert!(error.to_string().contains(if panic {
            "panicked"
        } else {
            "incomplete batch"
        }));
    }
}

#[test]
fn frontier_prunes_completions_without_waiting_for_checkpoint_interval() {
    let frontier = Frontier::new("0".into(), 3);
    for seq in 0..3 {
        frontier
            .dispatched(seq, seq.to_string(), (seq + 1).to_string(), false)
            .unwrap();
    }
    frontier.completed(1).unwrap();
    assert_eq!(frontier.safe_position().unwrap(), "0");
    frontier.completed(0).unwrap();
    assert_eq!(frontier.safe_position().unwrap(), "2");
    assert_eq!(frontier.state.lock().unwrap().in_flight.len(), 1);
    frontier.completed(2).unwrap();
    assert_eq!(frontier.safe_position().unwrap(), "3");
    assert!(frontier.state.lock().unwrap().in_flight.is_empty());
}

#[test]
fn frontier_window_is_bounded_and_wait_is_cancellable() {
    let frontier = Frontier::new("0".into(), 2);
    frontier
        .dispatched(0, "0".into(), "1".into(), false)
        .unwrap();
    frontier
        .dispatched(1, "1".into(), "2".into(), false)
        .unwrap();
    frontier.completed(1).unwrap();
    assert!(
        frontier
            .dispatched(2, "2".into(), "3".into(), false)
            .is_err()
    );
    let stop = AtomicBool::new(true);
    assert!(!frontier.wait_for_slot(&stop).unwrap());
    frontier.completed(0).unwrap();
    stop.store(false, Ordering::Release);
    assert!(frontier.wait_for_slot(&stop).unwrap());
}

#[test]
fn interruption_preserves_checkpoint_and_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    let checkpoint = dir.path().join("progress.ck");
    std::fs::write(&target, b"input bytes").unwrap();
    let source = ArraySource::new(&[b"a", b"b"]);
    let result = CrackerEngine::new_with_verifier(
        &target,
        Box::new(source),
        Box::new(MatchVerifier(b"x".to_vec())),
        Some(2),
        VerifyOptions::default(),
    )
    .unwrap()
    .with_checkpoint(checkpoint.clone(), Duration::from_secs(60))
    .crack_with_cancel(true, Arc::new(AtomicBool::new(true)))
    .unwrap();
    assert!(result.interrupted);
    assert!(checkpoint.exists());
    assert_eq!(std::fs::read(&target).unwrap(), b"input bytes");
    let mut restored = ArraySource::new(&[b"a", b"b"]);
    restore_checkpoint(&checkpoint, &target, &mut restored).unwrap();
    assert_eq!(restored.next, 0);
}

#[test]
fn failed_work_does_not_advance_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    let checkpoint = dir.path().join("progress.ck");
    std::fs::write(&target, b"target").unwrap();
    let error = CrackerEngine::new_with_verifier(
        &target,
        Box::new(ArraySource::new(&[b"candidate"])),
        Box::new(BrokenVerifier(false)),
        Some(1),
        VerifyOptions::default(),
    )
    .unwrap()
    .with_checkpoint(checkpoint.clone(), Duration::from_secs(60))
    .crack(true)
    .unwrap_err();
    assert!(error.to_string().contains("incomplete"));
    let mut source = ArraySource::new(&[b"candidate"]);
    restore_checkpoint(&checkpoint, &target, &mut source).unwrap();
    assert_eq!(source.next, 0);
}

#[test]
fn successful_search_only_cleans_its_own_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    let checkpoint = dir.path().join("progress.ck");
    let old_temp = dir.path().join("progress.ck.tmp");
    std::fs::write(&target, b"target").unwrap();
    std::fs::write(&old_temp, b"unrelated input").unwrap();
    let result = CrackerEngine::new_with_verifier(
        &target,
        Box::new(ArraySource::new(&[b"a"])),
        Box::new(MatchVerifier(b"a".to_vec())),
        Some(1),
        VerifyOptions::default(),
    )
    .unwrap()
    .with_checkpoint(checkpoint.clone(), Duration::from_secs(60))
    .crack(true)
    .unwrap();
    assert_eq!(result.password.as_deref(), Some(b"a".as_slice()));
    assert!(!checkpoint.exists());
    assert_eq!(std::fs::read(old_temp).unwrap(), b"unrelated input");
    assert_eq!(std::fs::read(target).unwrap(), b"target");
}

#[test]
fn invalid_thread_count_is_rejected_before_spawning() {
    for count in [0, usize::MAX] {
        assert!(
            CrackerEngine::new_with_verifier(
                Path::new("unused"),
                Box::new(ArraySource::new(&[])),
                Box::new(MatchVerifier(Vec::new())),
                Some(count),
                VerifyOptions::default(),
            )
            .is_err()
        );
    }
}

#[test]
fn hybrid_cursor_roundtrips_inside_rule_chains() {
    use crate::generators::rules::{Rule, RuleSource};
    let mut file = tempfile::NamedTempFile::new().unwrap();
    write!(file, "alpha\nbeta\n").unwrap();
    for chain in [false, true] {
        let rules = vec![Rule::Capitalize, Rule::AppendDigits(3)];
        let mut full =
            RuleSource::new_with_options(file.path(), rules.clone(), false, chain).unwrap();
        let mut expected = CandidateBatch::new();
        full.fill_batch(&mut expected, 100).unwrap();
        let expected = expected.iter().map(<[u8]>::to_vec).collect::<Vec<_>>();
        let mut source =
            RuleSource::new_with_options(file.path(), rules.clone(), false, chain).unwrap();
        let mut got = Vec::new();
        loop {
            let state = source.checkpoint().unwrap();
            let mut resumed =
                RuleSource::new_with_options(file.path(), rules.clone(), false, chain).unwrap();
            resumed.restore(&state).unwrap();
            assert_eq!(resumed.checkpoint().unwrap(), state);
            let mut batch = CandidateBatch::new();
            let more = resumed.fill_batch(&mut batch, 2).unwrap();
            got.extend(batch.iter().map(<[u8]>::to_vec));
            source = resumed;
            if !more {
                break;
            }
        }
        assert_eq!(got, expected);
    }
}
