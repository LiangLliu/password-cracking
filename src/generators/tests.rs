use super::*;
use crate::formats::PasswordVerifier;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

#[derive(Default)]
struct Recorder(Mutex<Vec<Vec<u8>>>);
impl PasswordVerifier for Recorder {
    fn verify(&self, password: &[u8]) -> Result<bool> {
        self.0.lock().unwrap().push(password.to_vec());
        Ok(false)
    }
    fn format_name(&self) -> &'static str {
        "recorder"
    }
    fn encryption_info(&self) -> &str {
        "none"
    }
}

fn collect(mut source: Box<dyn PasswordSource>, size: usize, shards: bool) -> Vec<Vec<u8>> {
    let recorder = Recorder::default();
    let stop = AtomicBool::new(false);
    let attempts = AtomicU64::new(0);
    let mut batch = CandidateBatch::new();
    loop {
        if shards && let Some(shard) = source.take_shard(size).unwrap() {
            assert!(
                shard
                    .execute(&recorder, &stop, &attempts, &mut batch)
                    .unwrap()
                    .is_none()
            );
        } else {
            let more = source.fill_batch(&mut batch, size).unwrap();
            let result = recorder.verify_batch(&batch, &stop).unwrap();
            attempts.fetch_add(result.attempts, Ordering::Relaxed);
            if !more {
                break;
            }
        }
    }
    let words = recorder.0.into_inner().unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), words.len() as u64);
    words
}

fn cartesian(positions: &[Vec<Vec<u8>>]) -> Vec<Vec<u8>> {
    let mut words = vec![Vec::new()];
    for position in positions {
        let mut next = Vec::new();
        for prefix in words {
            for suffix in position {
                let mut word = prefix.clone();
                word.extend_from_slice(suffix);
                next.push(word);
            }
        }
        words = next;
    }
    words
}

#[test]
fn brute_force_batches_and_shards_cover_the_cartesian_space_once() {
    for (alphabet, min, max) in [("x", 1, 20), ("ab", 1, 5), ("abc", 2, 4), ("密码😀", 1, 2)] {
        let symbols = alphabet
            .chars()
            .map(|c| c.to_string().into_bytes())
            .collect::<Vec<_>>();
        let expected = (min..=max)
            .flat_map(|len| cartesian(&vec![symbols.clone(); len]))
            .collect::<Vec<_>>();
        for size in [1, 2, 3, 7, 32, 256, 257, 4096, 65_536] {
            for shards in [false, true] {
                let source = brute_force::BruteForceSource::new(alphabet.into(), min, max).unwrap();
                assert_eq!(collect(Box::new(source), size, shards), expected);
            }
        }
    }
}

#[test]
fn masks_cover_variable_and_multibyte_literal_positions_once() {
    let digits = (b'0'..=b'9').map(|b| vec![b]).collect::<Vec<_>>();
    let lower = (b'a'..=b'z').map(|b| vec![b]).collect::<Vec<_>>();
    for (mask, positions) in [
        ("?d?l?d", vec![digits.clone(), lower.clone(), digits.clone()]),
        ("密?d?l", vec![vec!["密".as_bytes().to_vec()], digits.clone(), lower]),
        ("?d密", vec![digits, vec!["密".as_bytes().to_vec()]]),
    ] {
        let expected = cartesian(&positions);
        for size in [1, 2, 7, 32, 256, 257, 4096, 65_536] {
            for shards in [false, true] {
                assert_eq!(
                    collect(Box::new(mask::MaskSource::new(mask).unwrap()), size, shards),
                    expected
                );
            }
        }
    }
}

#[test]
fn dictionary_batch_and_slice_paths_preserve_raw_candidates() {
    let mut data = Vec::new();
    let mut expected = Vec::new();
    for i in 0..5000 {
        let word = format!("word{i}{}", "x".repeat(i % 30)).into_bytes();
        data.extend_from_slice(&word);
        data.extend_from_slice(b"\r\n");
        expected.push(word);
        if i % 79 == 0 {
            data.extend_from_slice(b"\n#secret \r\n\xff\xfe\n");
            expected.extend([Vec::new(), b"#secret ".to_vec(), b"\xff\xfe".to_vec()]);
        }
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), data).unwrap();
    for size in [1, 7, 32, 256, 257, 4096, 65_536] {
        for shards in [false, true] {
            let source = dictionary::DictionarySource::with_options(
                file.path(),
                dictionary::DictionaryOptions {
                    raw: true,
                    dedup: false,
                },
            )
            .unwrap();
            assert_eq!(collect(Box::new(source), size, shards), expected);
        }
    }
}

#[test]
fn deduplicated_dictionary_shards_match_batch_path() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"alpha\nbeta\nalpha\n# comment\n\ngamma\nbeta\n\xff\xfe\nalpha\n")
        .unwrap();
    let expected = vec![
        b"alpha".to_vec(),
        b"beta".to_vec(),
        b"gamma".to_vec(),
        b"\xff\xfe".to_vec(),
    ];
    for size in [1, 7, 257, 4096] {
        for shards in [false, true] {
            let source = dictionary::DictionarySource::with_options(
                file.path(),
                dictionary::DictionaryOptions {
                    raw: false,
                    dedup: true,
                },
            )
            .unwrap();
            assert_eq!(collect(Box::new(source), size, shards), expected);
        }
    }
}

#[test]
fn hybrid_batch_and_shard_paths_match() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"alpha\n# comment\n\nbeta\r\nGamma\n\xff\xfe\nsecret\n").unwrap();
    let cases: [(&[rules::Rule], bool, bool); 5] = [
        (&[rules::Rule::Capitalize, rules::Rule::L33t], false, false),
        (&[rules::Rule::Upper, rules::Rule::AppendDigits(2)], false, false),
        (&[rules::Rule::Reverse, rules::Rule::Duplicate], true, true),
        (&[rules::Rule::Capitalize, rules::Rule::AppendDigits(3)], true, true),
        (&[rules::Rule::ToggleCase], false, false),
    ];
    for (rules, raw, chain) in cases {
        let expected = collect(
            Box::new(
                rules::RuleSource::new_with_options(file.path(), rules.to_vec(), raw, chain)
                    .unwrap(),
            ),
            1000,
            false,
        );
        for size in [1, 7, 32, 257, 4096] {
            assert_eq!(
                collect(
                    Box::new(
                        rules::RuleSource::new_with_options(
                            file.path(),
                            rules.to_vec(),
                            raw,
                            chain
                        )
                        .unwrap()
                    ),
                    size,
                    true
                ),
                expected
            );
            assert_eq!(
                collect(
                    Box::new(
                        rules::RuleSource::new_with_options(
                            file.path(),
                            rules.to_vec(),
                            raw,
                            chain
                        )
                        .unwrap()
                    ),
                    size,
                    false
                ),
                expected
            );
        }
    }
}

#[test]
fn unicode_mutations_keep_valid_utf8_and_binary_reverse_is_lossless() {
    assert_eq!(rules::Rule::Reverse.apply("密码😀".as_bytes()).unwrap(), "😀码密".as_bytes());
    assert_eq!(rules::Rule::Upper.apply("été".as_bytes()).unwrap(), "ÉTÉ".as_bytes());
    assert_eq!(rules::Rule::Reverse.apply(b"\xff\xfe").unwrap(), b"\xfe\xff");
}

#[test]
fn all_charset_includes_every_printable_ascii_character() {
    let mut bytes = crate::utils::charsets::all().into_bytes();
    bytes.sort_unstable();
    assert_eq!(bytes, (b' '..=b'~').collect::<Vec<_>>());
}
