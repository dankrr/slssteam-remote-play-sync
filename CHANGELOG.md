# Changelog

## Unreleased · December 2026

### Changes

- Cache the parsed library index and its current manifest jobs. Check inode, size and modification time on each scan and reread changed files. Remember missing files while continuing to check for their reappearance.
- Drop cached jobs when the library list changes and preserve full-width inode values in cache signatures. The scanner uses a separate timestamp layout for compatibility with existing LuaJIT FFI declarations.

### Validation

The branch fixture exercised missing, restored and removed files, changes to the job list, adjacent inode numbers above 2⁵³ and a scanner reload in the same Lua process. Across six scans of 200 titles, including a one-hour clock step, it recorded 200 manifest opens, one index open and 1,206 metadata lookups.

The independent baseline opened 1,200 manifests and six indexes in the same workload. Median scanner CPU time changed from 9.81 to 2.91 ms on Arch and from 28.48 to 9.84 ms on the CachyOS Deck. These timings cover read-only discovery with synthetic files. The single-file plugin in this branch is 114,016 bytes.

To reproduce the fixture from the repository root, run the following command.

```sh
(
  set -eu
  fixture=$(mktemp -d)
  trap 'rm -rf -- "$fixture"' EXIT
  env -i PATH=/usr/bin:/bin HOME="$fixture" \
    luajit tests/test_manifest_discovery.lua remote_play_sync.lua "$fixture"
)
```

From the repository root, run `sha256sum -c SHA256SUMS` to verify the changed source, tests and documentation.
