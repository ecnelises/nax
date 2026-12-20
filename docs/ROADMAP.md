# NAX 项目进度与路线图 (Roadmap)

Linux 发布提供 amd64、arm64、riscv64 的单文件可执行程序与 Debian 包。RPM 只做 CI 测试。

---

## 已完成

- **发布验证**
  - Apple Silicon 独立版与静态依赖统一使用 macOS 13.3 部署目标，CI 在 macOS 15 上运行同一份安装包。
  - GitHub Actions 构建 macOS 独立版与 Linux DEB、RPM，运行安装及格式兼容性测试。
  - 独立构造 v1.0 和 v1.1 样本，双向跨版本测试覆盖 v1.0。归档、校验、整包解压与单文件提取基准记录负载、中位数和中位绝对偏差，详见[实验记录](../benchmarks/README.md)。
  - 更新索引时拒绝丢弃未知元数据，追加时按压缩参数和页大小选择分组。

- **归档完整性与恢复验证**
  - 创建、追加、删除与整理在替换原包前重新解码临时包，校验页摘要、范围和文件摘要。整理保留加密页 ID，更新硬链接主文件时保留其余链接的数据。
  - 原生解压在暂存目录内回读校验普通文件并创建链接。新建单个顶层目录时可一次性改名安装，合并及筛选解压仍逐项安装。筛选时保留所选硬链接关系。安装或设置元数据失败时，目标目录可能只完成部分更新。
  - 回归测试覆盖页边界、空文件、去重、加密索引与明文索引、损坏和截断、文件错序、路径冲突及多轮更新。

- **现代 C++23 纯模块工程体系**
  - 基于 CMake 3.28+ `FILE_SET CXX_MODULES` 与 Ninja 构建，项目内部 **100% 使用命名模块（`.cppm`）**，零内部 `.h`/`.hpp` 头文件。
  - 所有第三方 C 库（OpenSSL、Zstd、libarchive）及系统头均隔离在各模块的 Global Module Fragment 中。
- **Group + Page + Trailing Index 二进制格式 (`v1.0` 和 `v1.1`)**
  - 160B `FileHeader` + 数据 Page 区 + Zstd/加密尾部 `ArchiveIndex` + 64B `FileFooter`。
  - 未加密 `Store` 组 Page 按 `16 KiB` 对齐，压缩/加密 Page 按 `64 B` 对齐。
  - 元数据采用可扩展的 TLV（Tag-Length-Value）编码 + 去重 `.strtab` 字符串表。
- **智能文件分组（Magic + 信息熵采样）**
  - 按前 4 KiB 的魔数、熵及文件名分类。文本使用 512 KiB 固实页，大页取 16 KiB 试压后在 Zstd 1 和 9 之间选择。其余组默认 2 MiB 分页，二进制及普通数据用 Zstd 3，媒体和高熵文件默认直存，页内低熵时尝试 Zstd 1。
  - 若某压缩后 Page 体积不降反增，自动降级为 `Store` 存储。
- **平台与 CPU 优化**
  - macOS 批量读取目录属性，POSIX 暂存文件使用 `openat`，Windows 支持并发分片写入。新增只读映射、顺序预读及普通读取回退。
  - x86-64、AArch64、RV64 加速文本采样。RV64 无向量扩展时按对齐字读取，可选 Zbb 和 Zbs。小文件并行预读和计算摘要，按输入顺序组页。大文件校验可提前解码，Zstd 上下文按线程复用。
- **文件和整页去重与多核并行**
  - 小文件按批次预读和计算整文件 SHA-256，预读受文件数和字节数双重限制。超过 2 MiB 且跨页的文件按整页并行读取和去重，追加时可复用旧包中的整页。
  - v1.1 的 `PageDigest` 按文件顺序汇总页长和 SHA-256，允许并行校验和回读。首次使用时升级格式，旧版读者会拒绝打开。重复页复用仍依赖相同的分块边界。
  - 单片文件在写入句柄关闭前回读校验，全零页可保留空洞。大文件 `cat` 有界预解码，`diff` 并行核对磁盘文件。
- **内置认证加密（AES-256-GCM + Argon2id）**
  - 信封密钥机制（Random 256-bit Master Key + Argon2id KEK 包裹，支持 Scrypt 回退）。
  - 每个 Page 绑定 `(UUID, GroupID, PageID, Codec, RawSize)` 作为 GCM AAD，防篡改、防块重排与防截断。
  - 默认加密文件目录索引，支持 `--plaintext-index` 选项，以及无需重加密数据页的 `nax passwd` 改密。
- **APFS / Btrfs / XFS CoW 优化**
  - macOS `clonefile(2)` 与 Linux `ioctl(FICLONE)`：用于 `append`/`rm`/`passwd` 的克隆更新（不支持时回退到文件复制），以及解压阶段对重复大文件的 CoW 独立副本提取。
- **现代安全性、路径规范化与跨平台元数据**
  - 自然的路径规范化：单绝对路径自动锚定父目录，多绝对路径自动剥离最深公共父目录；支持 `-C`、`--keep-parents`、`--strip-components`、`-P` 与 `--git-ignore`。
  - Anti-Tar-Bomb 智能解压目录防护 + 全量前置路径穿越（`..`）与符号链接逃逸校验。
  - 跨平台权限双向映射（POSIX `mode/uid/gid/uname/gname`、macOS `st_flags` 与原生 `xattr` 收纳、Windows `READONLY/HIDDEN/SYSTEM/ARCHIVE` 与免提权符号链接），告别 macOS `._*` 垃圾文件。
- **传统归档兼容 & 现代 CLI**
  - 通过 `libarchive` 支持只读 `list` 与 `extract`（`.tar.gz`、`.tar.bz2`、`.tar.xz`、`.tar.zst`、`.zip`、`.7z` 等），并复用 Anti-Tar-Bomb 与路径安全校验。
  - 支持 `c/compress`, `d/decompress`, `list (--long/--tree/--json)`, `append`, `rm`, `info`, `verify`, `compact`, `passwd`。
  - 单输入自动命名，多输入用 `-o` 指定输出，兼容首参数为 `.nax` 的旧写法。创建默认拒绝覆盖，`-f` 可替换普通文件。
  - 按子命令分层帮助、按包内路径筛选解压，以及 `nax completion bash|zsh|fish` 和 CMake 安装补全脚本。
  - Ninja 风格单行动态进度条，自动识别 `isatty`、`NO_COLOR`、`TERM=dumb` 与 Windows VT 模式。

- **安装、手册与打包**
  - Linux 容器打包静态链接 libstdc++ 和 libgcc，检查 ELF 依赖。amd64 和 arm64 系统包检查 glibc 2.34 符号基线，riscv64 交叉构建后由 QEMU 运行。
  - 安装 nax(1)、三种 shell 补全及格式文档。CTest 验证安装后的命令行、JSON 与 ZIP 选择性解压，检测到 mandoc 时检查手册。
  - macOS 支持只依赖系统动态库的 portable 构建与 TGZ，Linux 支持 CPack DEB 与 RPM。在 macOS 上可用 Docker 构建 Linux 包，在容器中完成安装与还原测试。

- **自动化与查询**
  - 版本化 JSON 响应、稳定退出码、非交互密码输入、命令能力查询和 JSONL 分页列表。
  - 创建、追加、提取和删除支持预演，提取支持拒绝覆盖。原生归档支持按路径读取文件和对比恢复目录。
  - `probe` 批量辨认文件，检查 NAX 首尾并报告索引加密状态。`peek` 可按字节范围或从末尾预览包内文件，返回实际读取范围、页数和校验范围。
  - 打包优先看内容，直存页在高熵时也搜索重复片段，命中后再尝试压缩。
  - 按归档、成员、字节范围查询。直接用 HTTP(S) URL 打开支持 Range 和强 ETag 的 NAX，单次命令固定版本，只读取索引与所需页。
  - 用 `grep` 跨页查找文本，命中附行号与字节偏移。`peek` 可自动挑选项目入口或批量读取指定文件，两者按实际输出字节限制上下文。

---

## 遗留与后续迭代 (Backlog & Future Work)

1. **增量目录备份与多代快照 (`nax backup` / `nax snapshot`)**
   - 在现有 `ArchiveIndex` 尾部索引与内容去重基础上，支持记录多次快照（Snapshot Manifest），基于 `(mtime, size)` 快速跳过未变更文件并共享历史 Page Extent。
2. **子文件区间 CoW 克隆 (`FICLONERANGE` / Windows ReFS)**
   - 在 Linux Btrfs/XFS (`FICLONERANGE`) 与 Windows Dev Drive/ReFS (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`) 上，利用 `16 KiB` 对齐的 `.store` Page 实现超大未压缩媒体文件的零磁盘读写打包与提取。
3. **可执行文件 BCJ 过滤器与小文件 Zstd 字典**
   - 为 `.binary` 组增加 x86/ARM64 BCJ（Branch-Call-Jump）预处理提升压缩率；为 `.text` 组极小文件探索 Zstd 字典自动训练。
4. **内容定义分块（FastCDC）**
   - 对发生局部修改的超大文件（如虚拟机镜像、SQLite 数据库），通过 FastCDC 变长切块实现跨文件/跨快照的子文件级去重。
5. **高级平台 ACL 扩展 TLV**
   - 增加 Windows DACL/SDDL 安全描述符与 POSIX ACL (`posix1e`) 的可选 TLV Tag 持久化。
6. **纯流式管道模式与 PowerShell 补全**
   - 支持 `stdin`/`stdout` 流式输入输出（如配合 `ssh` 管道传输），以及 `nax completion pwsh` 生成。

## 待验证的使用场景

- **交接与复现**。让后续请求带上首次读取的索引指纹。归档被更新时拒绝沿用旧偏移，避免把两次构建的内容拼在一起。
- **解释包体积**。按目录区分独占页和共享页，预估删除后再整理实际可回收的字节。两个引用同一页的文件不能各自计入全部节省量。
