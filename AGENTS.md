# Agent instructions

@AGENTS.development.md
@AGENTS.git.md

- `$GHIDRA_INSTALL_DIR` identifies the installation
- Use `$GHIDRA_SOURCE_DIR` when source can replace guesswork
- Run GhidraMCP-next's Java tests with `mvn -Dghidra.test.install.dir="$GHIDRA_INSTALL_DIR" test`; the environment variable alone does not activate Maven's Ghidra runtime-library profile.
- Maven must run on JDK 25 (set `JAVA_HOME` to a JDK 25 install; newer JDKs fail before compilation).
- For listing-wrap tests, assert the expected line breaks and that each automatic wrap fits as many whole words as the configured width allows.
- Record public-contract changes in `CHANGELOG.md`; release via `tools/release <major|minor|patch>`, following semver

- Target Ghidra 12.2 and JDK 25 only; do not retain support for older Ghidra or Java releases.
