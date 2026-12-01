//! 端到端集成测试:通过公开 API 驱动完整破解流程,断言破出已知密码 `92eo`。
//! 不依赖 target/release 二进制,不使用 shell。

use password_cracking::engine::CrackerEngine;
use password_cracking::generators::rules::Rule;
use password_cracking::generators::{GeneratorMode, create_source};
use std::io::Write;
use std::path::PathBuf;

/// 例子文件的已知密码。
const KNOWN_PASSWORD: &str = "92eo";

/// 定位 crate 根下的例子文件,避免依赖当前工作目录。
fn example(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join(name)
}

/// 写一个临时词表文件,返回持有它的 NamedTempFile(离开作用域即删除)。
/// 词表包含若干干扰词 + 已知密码。
fn wordlist_with_password() -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().expect("create temp wordlist");
    writeln!(f, "wrong1").unwrap();
    writeln!(f, "wrong2").unwrap();
    writeln!(f, "{KNOWN_PASSWORD}").unwrap();
    writeln!(f, "wrong3").unwrap();
    f.flush().unwrap();
    f
}

/// 用给定 GeneratorMode 对给定文件跑一次破解,返回找到的密码。
fn crack(file: &std::path::Path, mode: GeneratorMode) -> Option<String> {
    crack_with(file, mode, password_cracking::formats::VerifyOptions::default())
}

/// 同上,但可指定验证选项(如 PDF owner 密码)。
fn crack_with(
    file: &std::path::Path,
    mode: GeneratorMode,
    options: password_cracking::formats::VerifyOptions,
) -> Option<String> {
    let source = create_source(mode).expect("create source");
    let engine =
        CrackerEngine::new_with_options(file, source, Some(2), options).expect("build engine");
    let result = engine.crack(true).expect("crack runs");
    result
        .password
        .map(|bytes| String::from_utf8(bytes).expect("fixture password is UTF-8"))
}

#[test]
fn dictionary_cracks_zip() {
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test.zip"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_pdf() {
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test.pdf"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_docx() {
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test.docx"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_xlsx() {
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test.xlsx"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_pptx() {
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test.pptx"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn brute_force_cracks_zip() {
    // "92eo" = 数字数字小写小写,落在 alnum 长度 1..=4 空间内。
    let mode = GeneratorMode::BruteForce {
        charset: password_cracking::utils::charsets::alphanumeric(),
        min_length: 1,
        max_length: 4,
    };
    assert_eq!(crack(&example("test.zip"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn hybrid_cracks_zip() {
    // 词表里放小写形式,靠原词直出命中(hybrid 总是包含原词)。
    let mut f = tempfile::NamedTempFile::new().unwrap();
    writeln!(f, "decoy").unwrap();
    writeln!(f, "{KNOWN_PASSWORD}").unwrap();
    f.flush().unwrap();
    let mode = GeneratorMode::Hybrid {
        dictionary_path: f.path().to_path_buf(),
        rules: vec![Rule::Capitalize, Rule::L33t],
    };
    assert_eq!(crack(&example("test.zip"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn wrong_wordlist_returns_none() {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    writeln!(f, "nope1").unwrap();
    writeln!(f, "nope2").unwrap();
    f.flush().unwrap();
    let mode = GeneratorMode::Dictionary {
        path: f.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test.zip"), mode), None);
}

#[test]
fn dictionary_cracks_pdf_r6() {
    // test_r6.pdf 是 PDF 2.0 AES-256 R6(Algorithm 2.B 硬化哈希)。
    // 修复前当前实现只做单轮 SHA256(R5 算法),对 R6 会失败。
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test_r6.pdf"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_pdf_aes128() {
    // test_aes128.pdf is PDF 1.6 AES-128 (V=4 R=4). Regression test for
    // top-level /Length parsing (the /CF filter length is in bytes) and
    // signed /P permissions parsing.
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test_aes128.pdf"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_pdf_xref_stream() {
    // test_xref.pdf has no classic `trailer`: its trailer entries live in a
    // cross-reference stream dictionary (PDF 1.5+). Regression test for the
    // xref-stream fallback parser.
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test_xref.pdf"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_zip_multi_entry() {
    // Both entries are encrypted; the password must decrypt all of them.
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test_multi.zip"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_zip_mixed_entries() {
    // First entry is stored unencrypted, second is encrypted. The verifier
    // must locate and verify the encrypted entry, not assume entry 0.
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test_mixed.zip"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_pdf_owner_password_r4() {
    // The user password is not in the wordlist; "92eo" is the owner password.
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    let options = password_cracking::formats::VerifyOptions {
        try_pdf_owner: true,
    };
    assert_eq!(
        crack_with(&example("test_owner_r4.pdf"), mode, options).as_deref(),
        Some(KNOWN_PASSWORD)
    );
}

#[test]
fn dictionary_cracks_pdf_owner_password_r6() {
    // Owner password recovery for AES-256 R6 (Algorithm 2.B with U as udata).
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    let options = password_cracking::formats::VerifyOptions {
        try_pdf_owner: true,
    };
    assert_eq!(
        crack_with(&example("test_owner_r6.pdf"), mode, options).as_deref(),
        Some(KNOWN_PASSWORD)
    );
}

#[test]
fn mask_cracks_zip() {
    // "92eo" = ?d ?d ?l ?l
    let mode = GeneratorMode::Mask {
        mask: "?d?d?l?l".to_string(),
    };
    assert_eq!(crack(&example("test.zip"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn mask_cracks_pdf() {
    let mode = GeneratorMode::Mask {
        mask: "?d?d?l?l".to_string(),
    };
    assert_eq!(crack(&example("test.pdf"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_zip_aes() {
    // AES ZIPs report the inner compression method after the zip crate parses
    // the AES extra field; the verifier must still detect AES and skip the
    // ZipCrypto header check.
    let wl = wordlist_with_password();
    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test_aes.zip"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn dictionary_cracks_office_unicode_password() {
    // Office passwords are UTF-16LE; non-ASCII candidates must be decoded
    // from UTF-8 before hashing.
    let mut wl = tempfile::NamedTempFile::new().expect("create temp wordlist");
    writeln!(wl, "wrong").unwrap();
    writeln!(wl, "密码92eo").unwrap();
    wl.flush().unwrap();

    let mode = GeneratorMode::Dictionary {
        path: wl.path().to_path_buf(),
        dedup: false,
    };
    assert_eq!(crack(&example("test_unicode.docx"), mode).as_deref(), Some("密码92eo"));
}

#[test]
fn hybrid_toggle_case_cracks_zip() {
    let mut wl = tempfile::NamedTempFile::new().expect("create temp wordlist");
    writeln!(wl, "wrong").unwrap();
    writeln!(wl, "92EO").unwrap();
    wl.flush().unwrap();

    let mode = GeneratorMode::Hybrid {
        dictionary_path: wl.path().to_path_buf(),
        rules: vec![Rule::ToggleCase],
    };
    assert_eq!(crack(&example("test.zip"), mode).as_deref(), Some(KNOWN_PASSWORD));
}

#[test]
fn cli_stdin_dictionary_and_toggle_case_and_resume_validation() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_password-cracking");

    // 1. Stdin wordlist `-w -`
    let mut child = Command::new(bin)
        .args(["-q", "-f"])
        .arg(example("test.zip"))
        .args(["dictionary", "-w", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary for stdin test");
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(stdin, "wrong1").unwrap();
        writeln!(stdin, "{KNOWN_PASSWORD}").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), KNOWN_PASSWORD);

    // 2. Hybrid CLI `--toggle-case`
    let mut wl = tempfile::NamedTempFile::new().unwrap();
    writeln!(wl, "92EO").unwrap();
    wl.flush().unwrap();
    let out = Command::new(bin)
        .args(["-q", "-f"])
        .arg(example("test.zip"))
        .args(["hybrid", "-w"])
        .arg(wl.path())
        .arg("--toggle-case")
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), KNOWN_PASSWORD);

    // 3. `--resume` rejects mismatched config_signature (line 4) and accepts matching signature.
    let ckpt = tempfile::NamedTempFile::new().unwrap();
    let target = example("test.zip").canonicalize().unwrap();
    let mut checkpoint_source =
        password_cracking::generators::mask::MaskSource::new("?d?d?l?l").unwrap();
    password_cracking::generators::PasswordSource::restore(&mut checkpoint_source, "9,2,4,0")
        .unwrap();
    password_cracking::checkpoint::save_checkpoint(
        ckpt.path(),
        &target,
        &checkpoint_source,
        password_cracking::formats::VerifyOptions::default(),
    )
    .unwrap();

    let mismatch = Command::new(bin)
        .args(["-q", "-f"])
        .arg(example("test.zip"))
        .args(["--checkpoint"])
        .arg(ckpt.path())
        .args(["--resume", "mask", "-m", "?d?d?d?d"])
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("do not match"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&mismatch.stderr)
    );

    let resumed = Command::new(bin)
        .args(["-q", "-f"])
        .arg(example("test.zip"))
        .args(["--checkpoint"])
        .arg(ckpt.path())
        .args(["--resume", "mask", "-m", "?d?d?l?l"])
        .output()
        .unwrap();
    assert!(resumed.status.success(), "stderr: {}", String::from_utf8_lossy(&resumed.stderr));
    assert_eq!(String::from_utf8_lossy(&resumed.stdout).trim(), KNOWN_PASSWORD);
}
