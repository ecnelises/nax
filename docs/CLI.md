# Using nax

## Integrity and recovery

- Before publishing a new or updated `.nax`, `c`, `append`, `rm` and `compact` reopen the staged archive, decode its pages and check each regular file's SHA-256 in logical byte order. This adds a full verification pass even for small updates. Encrypted archives require the password for these updates even with a plaintext index.
- `verify` runs these checks on an existing archive. It detects damage but cannot repair it. `passwd` reopens the new header with the new password and checks the master key. Run `verify` separately to check the payload.
- Native extraction reads back all selected regular files and creates links in a temporary directory before replacing existing files. Selected hard links remain linked even when the original name is excluded. Allow space for the restored data. Installation uses per-file renames, so a later filesystem or metadata error can leave a partially updated directory. Extract into an empty directory for a restore drill. Legacy extraction uses a separate libarchive path.
- Archive stable inputs. Concurrent edits are not a consistent snapshot. Keep an independent copy of irreplaceable data and periodically compare restored files with the originals. Use the same absolute-path policy when creating and restoring archives. Only use `-P` with trusted input.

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

- `--json` suppresses prompts, colors and progress. Read successes from stdout and
  errors from stderr. Check the exit status first. Object responses have
  `schema: 1` and `ok`. Errors include `error.code` and `error.message`.
  For compatibility, `list --json` returns an array. For legacy archives,
  `sha256` is empty because listing does not hash file contents. `list --jsonl` writes one
  object per matching entry. Pagination limits output after filtering. Listing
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
  partial output on error because the final digest check happens at EOF.
  `diff` compares the index to a directory containing the archived paths.
  It checks names, kinds, file sizes, SHA-256 and link targets, ignoring timestamps,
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
