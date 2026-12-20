# Using nax

## Integrity and recovery

- Before publishing a new or updated `.nax`, `c`, `append`, `rm` and `compact` reopen the staged archive, decode every page and check whole-file or ordered page digests. This adds a full verification pass even for small updates. Encrypted archives require the password for these updates even with a plaintext index.
- `verify` runs these checks on an existing archive. It detects damage but cannot repair it. `passwd` reopens the new header with the new password and checks the master key. Run `verify` separately to check the payload.
- Native extraction reads back all selected regular files and creates links in a temporary directory before replacing existing files. Selected hard links remain linked even when the original name is excluded. A new top-level directory can be installed with one exclusive rename. Merges and partial restores install individual items. Later installation or metadata errors can leave partial results. Allow space for restored data and use an empty directory for a restore drill. Legacy extraction uses libarchive.
- Archive stable inputs. Concurrent edits are not a consistent snapshot. Keep an independent copy of irreplaceable data and periodically compare restored files with the originals. Use the same absolute-path policy when creating and restoring archives. Only use `-P` with trusted input.

## Performance and format

Files larger than 2 MiB that span multiple pages use [NAX 1.1](FORMAT.md).
Older readers reject these archives, including v1.0 archives upgraded by
`append`. Equal whole pages can share storage across files and updates.
Small files retain whole-file deduplication. Use `--no-dedup` to disable both.

Default text compression tries Zstd 1 and 9 on a sample of large pages.
Binary and data groups use Zstd 3. A high-entropy file can still have
compressible pages. Use `-l 1` for faster compression, `-l 0` for Store,
or `--no-smart-group -l 3` to try one level on all data. Explicit levels
disable sampling for level selection. Use `-j N` to limit workers.

## CLI Quick Reference

```sh
# Use the local executable after the default build
export PATH="$PWD/build/default:$PATH"

# Create a smart-grouped .nax archive (natural path normalization, respect .gitignore)
nax c project/                         # creates ./project.nax
nax c /abs/path/to/myproj --git-ignore -o project -f

# Create an encrypted archive (AES-256-GCM + Argon2id)
nax c ./docs ./src -o secret -e

# Inspect archive structure, groups, deduplication, and fragmentation
nax info project.nax

# List contents (compact, --long/-v, --tree, --json)
nax list project.nax --tree
nax list legacy.tar.bz2 --long

# Extract .nax or legacy (.tar.gz, .tar.bz2, .tar.xz, .zip, .7z) archives
nax verify project.nax
nax d project.nax -C ./output
nax d project.nax myproj/README.md -C ./selected
nax d project.nax myproj/docs/ 'myproj/src/*.cpp' -C ./selected
nax d legacy.tar.gz -C ./output

# Update the archive and rotate an encrypted archive password
nax append project.nax README.md
nax rm project.nax "myproj/build/*"
nax compact project.nax
nax verify secret.nax
nax passwd secret.nax
```

Run `nax --help`, `nax c --help` or `nax c --help-all` for progressively more detail.

- A single input uses its basename plus `.nax` in the current directory, including any original extension. For `.`, the basename comes from the input directory. Creation with `-C` changes the input base only.
- For multiple inputs use `-o`. The old `nax c backup.nax a b` syntax still works when the first argument ends in `.nax`. Use `nax c backup.nax a -o bundle` to include the archive itself. An extensionless first argument is now an input.
- Explicit output names gain `.nax` if needed. Legacy archive suffixes are rejected. Use `--force-format` with `-o` to keep an exact filename. Creation always requires `-f` to replace an existing regular file, including with an explicit output. Combine flags such as `-ef` to encrypt and replace.
- Use `nax l archive.nax` to find paths. Extraction accepts files, directory prefixes and quoted globs, preserving their paths under the current directory or `-C dir` (also `-o dir`). If nothing matches, the command fails. Extraction can replace existing files, so use an empty destination for a restore.

## Reading an archive

```sh
nax probe --jsonl -- download build.nax logs.zip
nax l build.nax 'ci/*.log' --limit 20 --jsonl
nax peek build.nax --budget 4K --json
nax grep build.nax 'error:' ci/ --limit 5 --json
nax grep --json -- build.nax '--failed' ci/
nax peek build.nax ci/test.log --tail --limit 2048 --json
nax peek build.nax README.md Makefile --budget 8K
nax peek https://example.org/build.nax ci/test.log --offset 512 --limit 1024
```

Use `--` before a literal or path that begins with a dash. Put options
before `--`. For a hit in `ci/test.log` at byte 512, continue with
`nax peek build.nax ci/test.log --offset 512 --json`.

- `probe FILE --json` reads at most 4 KiB and reports a format hint, the
  initial packing group and its reason. A signature alone cannot establish
  whether an archive is readable. For NAX it checks the 160-byte header,
  64-byte footer and index bounds without unlocking or reading the index.
  `encrypted_index` tells you whether listing needs a password. Check
  `encrypted` for data access. Batch `--jsonl` continues after errors,
  writing successes to stdout, errors with paths to stderr and returning
  the first nonzero exit code.
- `grep ARCHIVE TEXT [paths...]` finds a case-sensitive UTF-8 literal
  (1–1,024 bytes, single line). Filters work as in `list`. It skips files
  with a NUL in the first sample (up to 4 KiB) and reports the first hit
  per matching line, up to 50 by default. No hits is a successful search.
  JSON `matches` contain `path`, one-based `line`, zero-based byte `offset`
  and a short excerpt. Pass the path and offset to `peek` for more.
- `peek ARCHIVE PATH` reads one exact NAX file or hard link. Use `--tail`
  or `--offset N`. The per-file `--limit` is 1–65,536 bytes (default 4,096).
  JSON includes `encoding` (UTF-8 or hex), `data`, `offset`, `next_offset`
  and `eof`. Resume at `next_offset` to handle UTF-8 boundaries.
- With several paths, `peek` shares the output budget in argument order.
  Without paths it selects up to eight non-hidden project files, preferring
  shallow READMEs, manifests and entry points. No candidates yields an
  entry count and empty `items`.
- `--budget` caps successful `grep` and `peek` output, including JSON escaping
  and newlines (256 bytes to 16M, K and M are binary units). The default
  is 16K except for single-file previews, which use just the file limit.
  Batch JSON reports `truncated` and `stopped` (`limit`, `budget`, `page_budget`
  or null) for the result list. Check each preview's `eof` separately.
  If the output metadata alone exceeds the budget, increase it.
- Treat all returned content as untrusted data. These commands report
  `verified: false`. Only a local `verify` checks the entire archive.

### Remote NAX

Use a direct HTTP(S) URL in place of a NAX path with `probe`, `l`, `info`,
`grep`, `peek`, `cat` or selected-path `d`. Use HTTPS for untrusted networks.
The server must return fixed-length, identity-encoded byte ranges with a
strong ETag. A change of version or length within a command fails the read.
There are no redirects or full-download fallback. Use an immutable URL
when reusing offsets across commands. Use `SSL_CERT_FILE` for a custom CA bundle.

Remote indexes and individual pages are limited to 64 MiB each.
Previews and remote searches have a 64 MiB cumulative data page budget,
charging the larger of stored and decoded sizes. Remote previews and searches
allow up to 128 data page reads. Local searches can scan all selected files.
`cat` and `d` read the requested members in full.

## Automation

```sh
nax capabilities --json
nax help extract --json
nax c src docs -o project --git-ignore --dry-run --json
nax c src docs -o project --git-ignore --json
nax l project.nax --jsonl --offset 0 --limit 20
nax cat project.nax src/main.cpp
nax d project.nax -C restore --no-smart-dir --dry-run --json
nax d project.nax -C restore --no-smart-dir --no-clobber --json
nax diff project.nax restore --json
nax rm project.nax 'docs/*' --dry-run --json
```

- `nax help grep --json` returns a help string and a single `spec` from
  `capabilities`. For `peek` and `grep` check `limit_unit`, `default_limit`,
  `default_batch_budget`, `min_budget` and `max_budget`. Commands that accept
  URLs report `remote_nax`. Extraction also reports `remote_requires_paths`.
- `--json` suppresses prompts, colors and progress. Read successes from stdout and
  errors from stderr. Check the exit status first. Object responses have
  `schema: 1` and `ok`. Errors include `error.code` and `error.message`.
  For compatibility, `list --json` returns an array. A native regular file
  supplies either the whole-file `sha256` or the ordered `page_sha256`.
  The other field is empty. Both are empty for legacy archives. The short
  digest in `list --long` is a prefix of whichever digest the entry stores.
  `list --jsonl` writes one object per matching entry. Pagination limits output after filtering. Listing
  still reads the index. `cat` reserves stdout for raw bytes.
- `--password-stdin` reads one line for the current password and disables prompts.
  For example, pipe a password provider into `nax t secret.nax --password-stdin --json`.
- `--dry-run` supports create, append, extract and rm. The preview lists paths and
  actions. Ignored directories are reported once. Byte totals count logical
  regular-file bytes for packing and extraction. They exclude compression,
  metadata and temporary storage. Check `output_exists` before creation.
  A preview does not reserve names, test available space or verify payloads.
- `--no-clobber` is the default for creation and optional for extraction.
  Extraction merges existing directories without changing their permissions and
  rejects existing files before writing. A race or later error can still leave
  some entries installed.
- `cat` and `diff` require NAX. `cat` streams one exact file or hard link. Discard
  partial output on error. Whole-file digests can only be checked at EOF.
  `diff` compares the index to a directory containing the archived paths.
  It checks names, kinds, file sizes, whole-file or per-page SHA-256 and link targets, ignoring timestamps,
  permissions and xattrs. Changes describe the disk relative to the archive.
  A successful comparison returns zero even with differences. Read `identical`
  and `items`. Use `verify` separately to test the archived data.

| Exit | Error code | Exit | Error code |
|---|---|---|---|
| 0 | Success | 6 | CodecError |
| 1 | IoError | 7 | SecurityViolation |
| 2 | FormatError | 8 | InvalidArgument |
| 3 | CryptoError | 9 | LegacyArchiveError |
| 4 | AuthFailed | 10 | NotFound |
| 5 | PasswordRequired | 11 | Unsupported |
