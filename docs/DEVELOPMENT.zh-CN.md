# 开发指南

[English](DEVELOPMENT.md) | **中文**

## 环境

需要 Rust 1.89 或更高版本，以及 `rustfmt` 和 `clippy`：

```bash
rustup component add rustfmt clippy
git clone https://github.com/LiangLliu/password-cracking
cd password-cracking
cargo build --release
cargo test
```

`./scripts/install-hooks.sh` 会安装可选的 pre-commit 钩子，在有暂存的 Rust 文件时运行
`./scripts/fmt.sh --check --skip-tests`。

## 目录

```text
src/
  main.rs          程序入口和退出码
  cli/mod.rs       clap 定义和 run()
  engine/mod.rs    FIFO worker 池、自适应批次、检查点
  formats/         ZIP（zip/）、PDF（pdf/）和 Office（office.rs）验证器
  generators/      字典、暴力、Mask 和混合候选源
  utils/           字符集和格式化
tests/e2e.rs       examples/ 的端到端测试
examples/          加密测试文件和 Python 生成脚本
docs/              使用和开发文档
packaging/         Homebrew、AUR、APT 和 nfpm 模板
scripts/           发布、安装、manifest 和 APT 脚本
```

## 检查

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test
cargo audit
cargo machete
bash scripts/test-package-manifests.sh
python3 scripts/test-distribution.py
actionlint
cargo +1.89.0 check --locked --all-targets --all-features
cargo publish --dry-run --allow-dirty
```

`./scripts/fmt.sh` 会运行格式化、clippy 和测试。加上 `--check` 只检查，不修改
文件。

## 架构

- `PasswordSource` 通过 `take_shard`（用于暴力、Mask 和 mmap 字典切片的紧凑区间描
  述）或 `fill_batch`（扁平连续字节缓冲 `CandidateBatch`）生成候选，不会把整个密
  钥空间放进内存。
- `PasswordVerifier` 通过 `quick_check`、`verify`、`verify_batch` 和
  `verify_prefix_group` 校验候选。
- 生成线程通过有界 FIFO 通道把分片或批次交给固定数量的 worker 线程。FIFO 顺序让
  检查点可以保存最早一个未完成任务的起点。
- 引擎写入初始、周期和中断检查点，只有完整验证的批次才能推进前沿。前沿记录窗口有界，完成时立即清理。
- 批次大小从 32 开始，按约 250 毫秒的目标调整，上限为 65,536。
- `quick_check` 对 ZIP ZipCrypto（12 字节加密头）和 WinZip AES（仅计算包含 2 字
  节校验值的单个 PBKDF2-HMAC-SHA1 块）进行快速过滤。PDF 和 Office 使用默认的
  `quick_check() -> true`，直接在 `verify_batch`、`verify_prefix_group` 和
  `verify` 中完成校验。

## 格式验证

- ZIP（`src/formats/zip/`）：读取所有加密条目。ZipCrypto 使用 12 字节头检查与前
  缀组增量密钥更新；AES 先通过单块 PBKDF2-HMAC-SHA1 过滤，再由 `zip` crate 做完
  整条目校验。密码必须能打开所有加密条目。
- PDF（`src/formats/pdf/`）：解析 trailer、`/Encrypt` 字典和 `/ID`，再检查 `/U`
  哈希（R2–R4 采用 4 路 SIMD MD5，R6 Algorithm 2.B 采用零分配栈缓冲）。
  `--pdf-owner` 还会检查 `/O`。
- Office（`src/formats/office.rs`）：从 OLE2 容器读取 Agile `EncryptionInfo`，使
  用底层 SHA 压缩块执行迭代哈希校验。候选按 UTF-16LE 编码，因此支持 Unicode 密
  码。旧版 CryptoAPI/ECMA-376 和 Office 97–2003 文件会被拒绝。

## 添加格式

1. 在 `src/formats/` 中实现 `PasswordVerifier`。
2. 在 `src/formats/mod.rs` 中加入魔数识别和构造逻辑。
3. 在 `examples/` 添加测试文件，在 `tests/e2e.rs` 添加端到端测试。
4. 更新使用指南的中英文版本。

```rust
impl PasswordVerifier for MyVerifier {
    fn verify(&self, password: &[u8]) -> anyhow::Result<bool> { Ok(false) /* 最终校验 */ }
    fn format_name(&self) -> &'static str { "MyFormat" }
    fn encryption_info(&self) -> &str { "..." }
}
```

## 添加候选源

1. 实现 `PasswordSource`。
2. 在 `src/generators/mod.rs` 中添加 `GeneratorMode` 变体和工厂分支。
3. 在 `src/cli/mod.rs` 中添加子命令或选项。
4. 为顺序、边界和检查点往返添加单元测试。
5. 添加端到端测试。

`fill_batch()` 返回 `Result<bool>`，false 时仍可能包含最后一个批次，调用方应先处理批次。
`verify()`、`verify_batch()` 和 `verify_prefix_group()` 返回 `Result`，错误不能当作密码不匹配。
阻塞输入源通过 `set_cancellation()` 响应停止，并通过 `input_paths()` 声明需要保护和核对的文件/目录。
`checkpoint()` 和 `restore()` 使用不透明位置字符串；版本化 JSON 同时绑定 SHA-256 输入指纹、
生成配置和 `VerifyOptions`。旧四行格式不接受。`CrackResult.password` 是 `Option<Vec<u8>>`，
可用 `password_utf8()` 获取有效 UTF-8 文本；`new_with_verifier()` 支持注入验证器测试调度。

## 测试

单元测试放在代码旁边的 `#[cfg(test)] mod tests` 中。端到端测试位于
`tests/e2e.rs` 和 `tests/regressions.rs`，覆盖真实文件、路径保护、原始字节、持续 stdin、信号取消和恢复。

除 `test_unicode.docx` 使用 `密码92eo` 外，其他测试文件的密码都是 `92eo`。
只接受 owner 密码的 PDF 需要 `VerifyOptions { try_pdf_owner: true }` 或
`--pdf-owner`。

```bash
cargo test
cargo test --test e2e
cargo test --lib generators::mask
```

## 发布

1. 修改 `Cargo.toml` 中的版本号，运行 `cargo check` 更新 `Cargo.lock`。
2. 同步更新面向用户的中英文文档。
3. 运行上面的检查。
4. 提交版本变更。
5. 运行 `./scripts/release.sh patch`、`minor`、`major` 或 `vX.Y.Z`。

推送标签后会启动 8 个构建：6 个 Linux 目标和 2 个 macOS 目标。CI 创建 GitHub
Release，然后运行 `publish.yml` 更新各个软件包渠道。

仅修改文档时不要发布新版本。推送到 `master` 只运行检查，不会创建标签，因此
不会触发发布或更新软件包。

| 渠道 | 状态 |
|------|------|
| Homebrew | 已上线 |
| GitHub Pages 上的 APT 仓库 | 已上线，已签名 |
| GHCR 多架构镜像 | 已上线 |
| `install.sh` | 已上线 |
| GitHub Release 压缩包和安装包 | 已上线 |
| AUR `password-cracking-bin` | 已生成，待提交 |
| crates.io | 流水线就绪，需要 token |

不重新构建，直接重跑现有 release 的发布流程：

```bash
gh workflow run publish.yml -f version=0.2.1
```

发布任务从 GitHub Release 下载产物。未配置凭据的渠道会跳过，不会让整个发布
失败。

### Secrets

| Secret | 用途 |
|--------|------|
| `APT_GPG_PRIVATE_KEY` | 签名 APT 仓库元数据 |
| `HOMEBREW_TAP_DEPLOY_KEY` | 推送 formula 到 `homebrew-tap` |
| `AUR_SSH_PRIVATE_KEY` | 推送 AUR 包（可选） |
| `CARGO_REGISTRY_TOKEN` | 发布到 crates.io（可选） |

APT 公钥地址为
`https://lianglliu.github.io/password-cracking/key.gpg`。轮换密钥会破坏现有用户
配置，因此需要提前公告新密钥，并在过渡期保留旧密钥。

## 风格

- 提交前运行 `cargo fmt` 和 `cargo clippy --all-targets -- -D warnings`。
- 遵循 Rust 命名约定，热循环中不要为每个候选分配内存。
- 使用 `anyhow::Result` 和 `.context(...)` 返回用户能处理的错误。
- 使用语义化提交信息，例如 `fix(pdf): parse /EncryptMetadata` 或
  `docs: trim the usage guide`。
- 同一次修改中同时更新中英文文档。
- 优先写实测数字和具体命令，不写宽泛的结论。

## 安全

本项目仅用于授权的密码恢复和安全测试。不要提交凭据、私钥、token 或真实用户
数据。发现漏洞时请私下报告，不要在公开 issue 中附带利用代码。

## 更新依赖与性能复测

在仓库根目录执行（需要 Python 3.11+、Cargo 和 uv）：

```bash
uv run --project examples python scripts/update-dependencies.py --sync
uv run --project examples python scripts/update-dependencies.py --check
uv run --project examples python scripts/update-dependencies.py --verify-msrv
cargo build --release --locked
python3 scripts/benchmark.py --threads 4 --runs 3 --output benchmark.json
```

更新器查询当前稳定发行版，更新 Rust/Python 清单及锁文件，并核对最低 Rust 版本。
基准使用固定候选空间、预热和多次测量，保存计数、参数、机器信息和中位速度。
发布脚本原子推送分支和标签；手动分发从指定标签检出，缺少 APT 签名密钥时跳过该渠道。
