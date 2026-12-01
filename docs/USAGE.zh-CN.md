# 使用指南

[English](USAGE.md) | **中文**

## 快速开始

`examples/` 中的测试文件密码为 `92eo`：

```bash
cargo build --release
./target/release/password-cracking -f examples/test.zip \
  dictionary -w wordlists/common-passwords.txt
```

程序会输出识别到的格式、攻击模式、速度和结果。在终端中运行时会显示进度条，
通过管道或写入 CI 日志时不显示。

## 文件格式

程序先读取文件魔数，无法判断时回退到扩展名。扩展名还用于区分未加密的 OOXML
文件和普通 ZIP 压缩包。

| 格式 | 扩展名 | 加密方式 |
|------|--------|----------|
| ZIP | `.zip` | ZipCrypto、AES-128/192/256 |
| PDF | `.pdf` | RC4-40、RC4-128、AES-128、AES-256 R5/R6 |
| Office | `.docx`、`.xlsx`、`.pptx`、`.docm`、`.xlsm`、`.pptm` | Agile AES-128/192/256 |

PDF owner 密码默认不检查，需要显式开启：

```bash
password-cracking -f document.pdf dictionary -w passwords.txt --pdf-owner
```

owner 检查会让每个候选的工作量增加到约三倍。Office 支持 Office 2010 及更高
版本使用的 Agile 加密。旧版 CryptoAPI/ECMA-376 文件会返回错误。

## 攻击模式

### 字典

```bash
# 单个文件
password-cracking -f document.zip dictionary -w passwords.txt

# 目录中的所有 .txt 文件，按名称排序
password-cracking -f document.zip dictionary -w wordlists/

# 去重（内存占用随唯一候选数量增长）
password-cracking -f document.zip dictionary -w rockyou.txt --dedup

# 从标准输入读取词表
cat passwords.txt | password-cracking -f document.zip dictionary -w -
```

文件和目录使用 mmap 按字节读取，不把整份词表复制到堆；实际 RSS 受操作系统映射页面影响。
默认去掉首尾空白，跳过空行和 `#` 开头的行。加入 `--raw` 只去掉行结束符，保留
空格、`#` 前缀和空密码。候选保留原始字节，支持非 UTF-8 词表。
`--dedup` 按完整字节去重，内存随唯一候选的总字节数增长。
stdin 会及时提交已读候选，命中或取消时无需等待 EOF；stdin 不支持检查点。

### 暴力破解

```bash
# 4 位数字 PIN
password-cracking -f document.pdf brute-force -c digits --min-length 4 --max-length 4

# 1 到 6 位数字
password-cracking -f document.zip brute-force -c digits --min-length 1 --max-length 6

# 自定义字符集
password-cracking -f document.zip brute-force -c "abc123!@#" --min-length 1 --max-length 8
```

自定义字符集按 Unicode 字符枚举并去重，长度按字符计算，最大 20 个字符。

单个长度的密钥空间为 `字符集大小 ^ 长度`。每增加一位，工作量就乘以字符集大小。

### Mask

Mask 为每个位置指定字符集。

```bash
# 两位数字加两位小写字母
password-cracking -f document.zip mask -m "?d?d?l?l"

# 固定文本加两位数字
password-cracking -f document.zip mask -m "admin?d?d"

# 密码中包含字面量问号（what?）
password-cracking -f document.zip mask -m "what??"
```

| 标记 | 字符集 | 数量 |
|------|--------|------|
| `?d` | 数字 | 10 |
| `?l` | 小写字母 | 26 |
| `?u` | 大写字母 | 26 |
| `?s` | 可打印特殊字符 | 33 |
| `?a` | 可打印 ASCII | 95 |
| `??` | 字面量 `?` | 1 |

其他字符按字面量处理并保留 UTF-8 编码，输出密码最多 128 字节。`?s` 包含空格和反斜杠，`?a` 覆盖全部 95 个可打印 ASCII 字符。

### 混合

混合模式对每个词表单词应用变异规则，原单词始终包含在候选中。

```bash
# 首字母大写并应用 l33t 替换
password-cracking -f document.zip hybrid -w passwords.txt --capitalize --l33t

# 为每个单词追加 0 到 99
password-cracking -f document.zip hybrid -w passwords.txt --append-digits 99

# 同时使用多条规则
password-cracking -f document.zip hybrid -w passwords.txt \
  --capitalize --upper --lower --toggle-case --l33t --reverse --duplicate --append-digits 99
```

使用 `--append-digits N` 时，每个单词会生成原词、每条实际改变单词的规则对应的
变体，以及 `N + 1` 个追加数字的变体。未启用追加数字时不含最后一组。规则各自
作用于原单词，不会叠加。使用 `--capitalize --l33t` 时，`password` 会生成
`password`、`Password` 和 `p@$$w0rd`。

显式加入 `--chain-rules` 后，规则按固定顺序叠加：首字母大写、upper、lower、
toggle-case、l33t、reverse、duplicate，最后追加数字。原词仍会尝试。例如：

```bash
password-cracking -f document.docx hybrid -w passwords.txt \
  --chain-rules --capitalize --append-digits 99
```

`password` 会生成 `password`、`Password`、`Password0` 到 `Password99`。
大小写和反转规则支持 Unicode 字符；非 UTF-8 词的反转保留字节语义。

## 选项

| 选项 | 短选项 | 说明 |
|------|--------|------|
| `--file <PATH>` | `-f` | 目标文件 |
| `--threads <N>` | `-t` | worker 线程数（默认使用全部逻辑核心） |
| `--quiet` | `-q` | 输出原始密码字节及一个行结束符 |
| `--password-hex` | | 用十六进制输出密码 |
| `--raw` | | 字典/混合模式保留原始词表行 |
| `--chain-rules` | | 混合模式叠加规则 |
| `--checkpoint <PATH>` | | 将进度保存到文件 |
| `--resume` | | 从检查点继续 |
| `--checkpoint-interval <SECS>` | | 写入检查点的间隔秒数（默认 5） |
| `--pdf-owner` | | 同时尝试 PDF owner 密码 |
| `--help` | `-h` | 显示帮助 |
| `--version` | `-V` | 显示版本 |

全局选项可以放在子命令之前或之后：

```bash
password-cracking -f document.zip -t 4 dictionary -w passwords.txt
password-cracking dictionary -w passwords.txt -f document.zip -t 4
```

## 检查点

字典文件/目录、暴力、Mask 和混合攻击都支持中断续跑。stdin 不支持检查点选项。

```bash
password-cracking -f document.pdf brute-force -c alnum --min-length 1 --max-length 8 \
  --checkpoint progress.ck

password-cracking -f document.pdf brute-force -c alnum --min-length 1 --max-length 8 \
  --checkpoint progress.ck --resume
```

引擎在开始时写入检查点，运行时定期更新，收到 SIGINT/SIGTERM 后保存已验证前沿再退出。
前沿是最早一个尚未完成批次的起点。续跑可能重试该批次和后面乱序完成的批次，
不会主动跳过尚未验证的候选。强制终止可能丢失最近一次周期写入之后的进度。

检查点采用版本 1 JSON，包含攻击模式、模式内部位置、生成参数指纹、目标及所有
词表的 SHA-256 内容指纹和规范化路径，以及 `--pdf-owner` 等校验选项。路径按字节
编码，支持非 UTF-8 文件名。创建或恢复检查点时会扫描输入文件计算指纹，大词表会
增加启动时间。输入内容（包括等长修改）、文件集合、攻击参数或校验选项变化时会
拒绝续跑。

检查点路径不能与输入文件重名，也不能通过符号链接或硬链接指向输入。
词表目录内的 `.txt` 检查点会被拒绝，因为下一次运行会把它当作词表。
写入使用唯一的同目录临时文件和原子替换，不覆盖或删除无关文件。成功或穷尽后
清理本次运行的检查点，中断和失败时保留。

旧四行检查点无法核对输入内容和校验选项，因此不再接受；升级后请开始新的检查点。
运行期间保持所有输入文件不变。续跑不重建去重集合，因此可能再次检查重复词。

## 字符集

| 名称 | 字符 | 数量 |
|------|------|------|
| `digits` | `0123456789` | 10 |
| `lower` | `abcdefghijklmnopqrstuvwxyz` | 26 |
| `upper` | `ABCDEFGHIJKLMNOPQRSTUVWXYZ` | 26 |
| `special` | 标点和符号 | 33 |
| `alnum` | 数字、小写和大写字母 | 62 |
| `all` | 数字、小写、大写和特殊字符 | 95 |

其他值会作为自定义字符集，其中的重复字符会自动按首次出现的顺序去重。

## 变异规则

| 规则 | 选项 | `password` 变为 |
|------|------|-----------------|
| 首字母大写 | `--capitalize` | `Password` |
| 转为大写 | `--upper` | `PASSWORD` |
| 转为小写 | `--lower` | `password` |
| 大小写翻转 | `--toggle-case` | `PASSWORD` |
| L33t | `--l33t` | `p@$$w0rd` |
| 反转 | `--reverse` | `drowssap` |
| 重复 | `--duplicate` | `passwordpassword` |
| 追加数字 | `--append-digits N` | `password0` 到 `passwordN` |

L33t 替换规则：`a` 替换为 `@`，`e` 替换为 `3`，`i` 替换为 `1`，`o` 替换为
`0`，`s` 替换为 `$`。

## 脚本调用

静默模式把原始密码字节写到 stdout，并追加一个换行；诊断信息写到 stderr。
二进制密码或包含行结束符的密码可加入 `--password-hex`，得到可安全存入脚本变量的十六进制文本。

```bash
PASSWORD=$(password-cracking -q -f document.zip dictionary -w passwords.txt)
```

| 退出码 | 含义 |
|--------|------|
| `0` | 找到密码 |
| `1` | 搜索完成，未找到密码 |
| `2` | 输入无效或运行错误 |
| `130` | SIGINT 中断（保存可用检查点） |
| `143` | SIGTERM 中断（保存可用检查点） |

使用 `-q` 且未找到密码时，stdout 为空，stderr 输出 `not found`。

## Shell 集成

```bash
# Bash
password-cracking completions bash > ~/.local/share/bash-completion/completions/password-cracking

# Zsh
password-cracking completions zsh > "${fpath[1]}/_password-cracking"

# Fish
password-cracking completions fish > ~/.config/fish/completions/password-cracking.fish

# Man page
password-cracking man > /tmp/password-cracking.1
man /tmp/password-cracking.1
```

`.deb`、`.rpm`、`.apk` 和 Homebrew 包会自动安装补全脚本和 man page。

## 示例

ZIP 密码由 4 个小写字母组成：

```bash
password-cracking -f backup.zip brute-force -c lower --min-length 4 --max-length 4
```

ZIP 密码以 `pass` 开头，以两个小写字母结尾：

```bash
password-cracking -f backup.zip mask -m "pass?l?l"
```

PDF 只接受 owner 密码：

```bash
password-cracking -f statement.pdf dictionary -w passwords.txt --pdf-owner
```

Office 文件应优先使用字典和混合攻击：

```bash
password-cracking -f report.docx dictionary -w wordlists/common-passwords.txt
password-cracking -f report.docx hybrid -w wordlists/common-passwords.txt \
  --capitalize --append-digits 99
```

批量处理可以利用退出码：

```bash
#!/usr/bin/env bash
set -u

for file in ~/documents/*.{zip,pdf,docx,xlsx,pptx}; do
    [ -f "$file" ] || continue
    printf 'Cracking %s ... ' "$file"
    password-cracking -q -f "$file" dictionary -w wordlists/ || echo "not found"
done
```

## 调优

1. 优先尝试字典。
2. 使用能满足要求的最小字符集。
3. 限制长度，每增加一位都会成倍扩大密钥空间。
4. 已知密码形状时使用 Mask。
5. 机器没有其他负载时，线程数保持默认。
6. 大型词表且重复项不多时，不要使用 `--dedup`。

## 排错

| 现象 | 原因或处理 |
|------|------------|
| 退出码为 1 | 程序已遍历完密钥空间。检查词表、字符集和长度范围。 |
| 词表中的行被跳过 | 程序把以 `#` 开头的行当作注释，并忽略空行。 |
| 只能使用 owner 密码的 PDF 未找到 | 加上 `--pdf-owner`。 |
| `Unsupported Office encryption version` | 文件使用旧版 CryptoAPI/ECMA-376 加密。 |
| `Checkpoint belongs to target ...` | 检查点属于另一个文件。使用新的检查点路径。 |
| `Checkpoint parameters do not match ...` | 字符集、掩码、词表或规则与保存检查点时不一致。 |
| 续跑提示内容变化 | 输入的 SHA-256 指纹不同，请开始新的检查点。 |
| 旧检查点被拒绝 | 四行格式缺少完整身份信息，请开始新的检查点。 |
| Office 耗时很长 | 每个候选约需 10 万次哈希迭代。请使用字典或混合攻击。 |
| 没有进度条 | stdout 不是终端。 |
