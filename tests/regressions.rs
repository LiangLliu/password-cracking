use password_cracking::checkpoint;
use password_cracking::formats::{PasswordVerifier, VerifyOptions};
use password_cracking::generators::PasswordSource;
use password_cracking::generators::dictionary::DictionarySource;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use zip::unstable::write::FileOptionsExt;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_password-cracking")
}
fn example(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join(name)
}

fn encrypted_zip(dir: &Path, password: &'static [u8]) -> PathBuf {
    let path = dir.join("target.zip");
    let file = std::fs::File::create(&path).unwrap();
    let mut writer = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored)
        .with_deprecated_encryption(password)
        .unwrap();
    writer.start_file("fixture.txt", options).unwrap();
    writer
        .write_all(b"regression fixture with nonempty contents")
        .unwrap();
    writer.finish().unwrap();
    path
}

fn run_dictionary(target: &Path, words: &Path, extra: &[&str]) -> Output {
    Command::new(binary())
        .args(["-q", "-f"])
        .arg(target)
        .args(extra)
        .args(["dictionary", "-w"])
        .arg(words)
        .output()
        .unwrap()
}

fn wait_bounded(child: &mut Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait().unwrap().is_some() {
            return true;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn checkpoint_cannot_delete_target_or_dictionary() {
    let dir = tempfile::tempdir().unwrap();
    let target = encrypted_zip(dir.path(), b"92eo");
    let words = dir.path().join("words.txt");
    std::fs::write(&words, b"92eo\nwrong\n").unwrap();
    let original_target = std::fs::read(&target).unwrap();
    let original_words = std::fs::read(&words).unwrap();
    for checkpoint in [&target, &words] {
        let output = Command::new(binary())
            .args(["-q", "-f"])
            .arg(&target)
            .arg("--checkpoint")
            .arg(checkpoint)
            .args(["dictionary", "-w"])
            .arg(&words)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("conflicts with input"));
        assert_eq!(std::fs::read(&target).unwrap(), original_target);
        assert_eq!(std::fs::read(&words).unwrap(), original_words);
    }
}

#[cfg(unix)]
#[test]
fn checkpoint_aliases_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let target = encrypted_zip(dir.path(), b"92eo");
    let words = dir.path().join("words.txt");
    std::fs::write(&words, b"92eo\n").unwrap();
    for (name, symlink) in [("hard.ck", false), ("symbolic.ck", true)] {
        let alias = dir.path().join(name);
        if symlink {
            std::os::unix::fs::symlink(&target, &alias).unwrap();
        } else {
            std::fs::hard_link(&target, &alias).unwrap();
        }
        let output = Command::new(binary())
            .args(["-q", "-f"])
            .arg(&target)
            .arg("--checkpoint")
            .arg(alias)
            .args(["dictionary", "-w"])
            .arg(&words)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(target.exists());
    }
}

#[test]
fn checkpoint_cannot_become_a_directory_wordlist() {
    let dir = tempfile::tempdir().unwrap();
    let words = dir.path().join("words");
    std::fs::create_dir(&words).unwrap();
    std::fs::write(words.join("passwords.txt"), b"92eo\n").unwrap();
    let checkpoint = words.join("progress.txt");
    let output = Command::new(binary())
        .args(["-q", "-f"])
        .arg(example("test.zip"))
        .arg("--checkpoint")
        .arg(&checkpoint)
        .args(["dictionary", "-w"])
        .arg(&words)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!checkpoint.exists());
}

#[test]
fn binary_password_stdout_and_hex_output_are_lossless() {
    let dir = tempfile::tempdir().unwrap();
    let target = encrypted_zip(dir.path(), b"\xff\xfe");
    let words = dir.path().join("words.txt");
    std::fs::write(&words, b"wrong\n\xff\xfe\n").unwrap();
    let output = run_dictionary(&target, &words, &[]);
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, b"\xff\xfe\n");
    let hex = run_dictionary(&target, &words, &["--password-hex"]);
    assert!(hex.status.success());
    assert_eq!(hex.stdout, b"fffe\n");
}

#[test]
fn raw_dictionary_covers_spaces_and_hash_prefixes() {
    for password in [b" pass ".as_slice(), b"#secret".as_slice()] {
        let dir = tempfile::tempdir().unwrap();
        let target = encrypted_zip(dir.path(), password);
        let words = dir.path().join("words.txt");
        let mut contents = password.to_vec();
        contents.extend_from_slice(b"\r\n");
        std::fs::write(&words, contents).unwrap();
        let output = Command::new(binary())
            .args(["-q", "-f"])
            .arg(target)
            .args(["dictionary", "--raw", "-w"])
            .arg(words)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        let mut expected = password.to_vec();
        expected.push(b'\n');
        assert_eq!(output.stdout, expected);
    }
}

#[test]
fn unicode_brute_force_uses_character_lengths() {
    let dir = tempfile::tempdir().unwrap();
    let target = encrypted_zip(dir.path(), "密".as_bytes());
    let output = Command::new(binary())
        .args(["-q", "-f"])
        .arg(target)
        .args([
            "brute-force",
            "-c",
            "密",
            "--min-length",
            "1",
            "--max-length",
            "1",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, "密\n".as_bytes());
}

#[test]
fn explicit_rule_chain_generates_capitalized_digit_variants() {
    let dir = tempfile::tempdir().unwrap();
    let target = encrypted_zip(dir.path(), b"Password0");
    let words = dir.path().join("words.txt");
    std::fs::write(&words, b"password\n").unwrap();
    let output = Command::new(binary())
        .args(["-q", "-f"])
        .arg(target)
        .args([
            "hybrid",
            "--chain-rules",
            "--capitalize",
            "--append-digits",
            "1",
            "-w",
        ])
        .arg(words)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, b"Password0\n");
}

#[test]
fn stdin_match_exits_while_the_writer_is_still_open() {
    for hybrid in [false, true] {
        let mut command = Command::new(binary());
        command
            .args(["-q", "-t", "1", "-f"])
            .arg(example("test.zip"));
        if hybrid {
            command.args(["hybrid", "--lower", "-w", "-"]);
        } else {
            command.args(["dictionary", "-w", "-"]);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut writer = child.stdin.take().unwrap();
        writer
            .write_all(if hybrid { b"92EO\n" } else { b"92eo\n" })
            .unwrap();
        writer.flush().unwrap();
        let finished = wait_bounded(&mut child);
        let output = child.wait_with_output().unwrap();
        drop(writer);
        assert!(finished, "stdin must be cancellable without EOF");
        assert!(output.status.success(), "{:?}", output.stderr);
        assert_eq!(output.stdout, b"92eo\n");
    }
}

#[cfg(unix)]
#[test]
fn stdin_read_failure_returns_runtime_error() {
    let dir = tempfile::tempdir().unwrap();
    let descriptor = std::fs::File::open(dir.path()).unwrap();
    let output = Command::new(binary())
        .args(["-q", "-f"])
        .arg(example("test.zip"))
        .args(["dictionary", "-w", "-"])
        .stdin(Stdio::from(descriptor))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("standard input"));
}

#[test]
fn file_option_is_accepted_after_the_subcommand() {
    let dir = tempfile::tempdir().unwrap();
    let words = dir.path().join("words.txt");
    std::fs::write(&words, b"92eo\n").unwrap();
    let output = Command::new(binary())
        .args(["dictionary", "-q", "-w"])
        .arg(words)
        .arg("-f")
        .arg(example("test.zip"))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"92eo\n");
}

#[test]
fn owner_option_changes_are_rejected_before_resuming() {
    let dir = tempfile::tempdir().unwrap();
    let words = dir.path().join("words.txt");
    let checkpoint = dir.path().join("progress.ck");
    let target = example("test_owner_r4.pdf");
    std::fs::write(&words, b"92eo\nwrong\n").unwrap();
    {
        let mut source = DictionarySource::new(&words).unwrap();
        source.restore("0:5").unwrap();
        checkpoint::save_checkpoint(&checkpoint, &target, &source, VerifyOptions::default())
            .unwrap();
    }
    let output = Command::new(binary())
        .args(["-q", "-f"])
        .arg(&target)
        .arg("--checkpoint")
        .arg(&checkpoint)
        .args(["--resume", "--pdf-owner", "dictionary", "-w"])
        .arg(&words)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("verification options"));
    assert!(checkpoint.exists());
    let fresh = run_dictionary(&target, &words, &["--pdf-owner"]);
    assert!(fresh.status.success());
    assert_eq!(fresh.stdout, b"92eo\n");
}

#[test]
fn same_length_input_changes_invalidate_checkpoints() {
    for change_target in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.zip");
        let words = dir.path().join("words.txt");
        let checkpoint = dir.path().join("progress.ck");
        std::fs::copy(example("test.zip"), &target).unwrap();
        std::fs::write(&words, b"92eo\n").unwrap();
        {
            let source = DictionarySource::new(&words).unwrap();
            checkpoint::save_checkpoint(&checkpoint, &target, &source, VerifyOptions::default())
                .unwrap();
        }
        if change_target {
            let mut data = std::fs::read(&target).unwrap();
            data[0] ^= 1;
            std::fs::write(&target, data).unwrap();
        } else {
            std::fs::write(&words, b"xxxx\n").unwrap();
        }
        let output = Command::new(binary())
            .args(["-q", "-f"])
            .arg(&target)
            .arg("--checkpoint")
            .arg(&checkpoint)
            .args(["--resume", "dictionary", "-w"])
            .arg(&words)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("contents changed"));
        assert!(checkpoint.exists());
    }
}

#[test]
fn foreign_checkpoint_files_are_not_overwritten_or_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let words = dir.path().join("words.txt");
    let checkpoint = dir.path().join("progress.ck");
    std::fs::write(&words, b"92eo\n").unwrap();
    std::fs::write(&checkpoint, b"unrelated data").unwrap();
    let output = Command::new(binary())
        .args(["-q", "-f"])
        .arg(example("test.zip"))
        .arg("--checkpoint")
        .arg(&checkpoint)
        .args(["dictionary", "-w"])
        .arg(words)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(std::fs::read(checkpoint).unwrap(), b"unrelated data");
}

#[test]
fn truncated_pdf_is_an_input_error_instead_of_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("broken.pdf");
    std::fs::write(&target, b"%PDF-1.7\ntrailer << /Encrypt 1 0 R /ID [<").unwrap();
    let output = Command::new(binary())
        .args(["-q", "-f"])
        .arg(target)
        .args(["mask", "-m", "x"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
}

#[test]
fn office_password_namespace_prefix_is_not_significant() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("renamed.docx");
    std::fs::copy(example("test.docx"), &target).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&target)
        .unwrap();
    {
        let mut compound = cfb::CompoundFile::open(file).unwrap();
        let mut stream = compound.open_stream("EncryptionInfo").unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        let xml = std::str::from_utf8(&data[8..]).unwrap();
        let renamed = xml
            .replace("xmlns:p=", "xmlns:q=")
            .replace("<p:", "<q:")
            .replace("</p:", "</q:");
        assert_eq!(renamed.len(), xml.len());
        stream.seek(std::io::SeekFrom::Start(8)).unwrap();
        stream.write_all(renamed.as_bytes()).unwrap();
    }
    let verifier = password_cracking::formats::office::OfficeVerifier::new(&target).unwrap();
    assert!(verifier.verify(b"92eo").unwrap());
    assert!(!verifier.verify(b"wrong").unwrap());
}

#[test]
fn winzip_aes_strengths_verify_through_full_archives() {
    for mode in [
        zip::AesMode::Aes128,
        zip::AesMode::Aes192,
        zip::AesMode::Aes256,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("aes.zip");
        let mut writer = zip::ZipWriter::new(std::fs::File::create(&target).unwrap());
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .with_aes_encryption(mode, "92eo");
        writer.start_file("fixture", options).unwrap();
        writer.write_all(b"authenticated fixture contents").unwrap();
        writer.finish().unwrap();
        let verifier = password_cracking::formats::zip::ZipVerifier::new(&target).unwrap();
        assert!(verifier.quick_check(b"92eo"));
        assert!(verifier.verify(b"92eo").unwrap());
        assert!(!verifier.verify(b"wrong").unwrap());
    }
}

#[cfg(unix)]
#[test]
fn signals_cancel_stdin_without_waiting_for_eof() {
    for (signal, expected) in [("-INT", 130), ("-TERM", 143)] {
        let mut child = Command::new(binary())
            .args(["-q", "-t", "1", "-f"])
            .arg(example("test.zip"))
            .args(["dictionary", "-w", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut writer = child.stdin.take().unwrap();
        writer.write_all(b"wrong-password\n").unwrap();
        writer.flush().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(child.try_wait().unwrap().is_none());
        assert!(
            Command::new("kill")
                .args([signal, &child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        assert!(wait_bounded(&mut child));
        let output = child.wait_with_output().unwrap();
        drop(writer);
        assert_eq!(output.status.code(), Some(expected));
        assert!(output.stdout.is_empty());
    }
}

#[cfg(unix)]
#[test]
fn signal_cancellation_leaves_a_valid_resumable_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = dir.path().join("progress.ck");
    let target = example("test.docx");
    let mut child = Command::new(binary())
        .args(["-q", "-t", "1", "-f"])
        .arg(&target)
        .arg("--checkpoint")
        .arg(&checkpoint)
        .args([
            "brute-force",
            "-c",
            "digits",
            "--min-length",
            "8",
            "--max-length",
            "8",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !checkpoint.exists() && Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !checkpoint.exists() {
        let _ = child.kill();
        panic!("initial checkpoint was not created");
    }
    std::thread::sleep(Duration::from_millis(30));
    assert!(
        Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert!(wait_bounded(&mut child));
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(130));
    let mut source = password_cracking::generators::brute_force::BruteForceSource::new(
        "0123456789".into(),
        8,
        8,
    )
    .unwrap();
    checkpoint::restore_checkpoint(&checkpoint, &target, &mut source, VerifyOptions::default())
        .unwrap();
    assert!(source.remaining_estimate().unwrap() > 0);
}
