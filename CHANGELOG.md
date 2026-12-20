# Changelog - GhidraMCP-next


Complete version history for the GhidraMCP-next project.

---

## Unreleased

## 0.125.0

- `export_full_listing` renders complete byte and unsigned-char arrays, including zero bytes and bytes after them.
- Structure creation and field insertion reject conflicting field specifications. Type-only edits retain field names and comments. Resizing protects the entire span of each defined field and rejects explicit size changes on packed structures.
- Prototype edits preserve the function name and roll back if applying the calling convention fails. Variable renames resolve explicit function names by name, and disassembly follows the function body ranges.
- Array and pointer creation and renaming reject custom names. Unknown `P`-prefixed type names no longer resolve to a pointer. Use a typedef to name either type. Fixed-width integer aliases resolve to the requested width, and `size_t` follows the target pointer width.
- Label deletion treats any supplied name as an exact selector. Fully failed label batches report an MCP error with per-item diagnostics.
- Listing byte requests identify the program by path and provide `bytes_next_start` when a unit exceeds the read limit. Memory inspection and equate results retain overlay address identity.
- Annotation snapshots round-trip untyped pointers and target-sized built-in types. Program snapshots expose external entry-point status on symbols.
- Connection refresh updates the active project. Instance discovery includes paths for open programs with shared names. Debugger memory displays DWORDs in target byte order. Memory history rejects matches with bytes that were never recorded at the start of the match.
- Byte patches, data-region pointer references, and address-encoding searches use addressable word offsets on word-addressed targets. Program information reports byte capacity without scaling it twice.
- String listing filters by the defined value. Coverage counts duplicate generic prefixes once. Enum creation rejects integers exceeding a 64-bit value.

## 0.124.0

- `export_data_objects` and `export_program_snapshot` accept `overwrite=true` to replace existing destinations. Export tools describe existing-destination behavior and use a consistent refusal message.
- `export_full_listing` omits the symbol index unless `include_symbol_index=true`.
- The bridge rejects undeclared tool arguments and publishes schemas that disallow additional properties.

## 0.123.1

- Clarify that `export_data_objects` fails if the destination path already exists.

## 0.123.0

- `delete_data_type` refuses types with dependent types or program uses unless `force=true`. Use a category-qualified path for ambiguous names.
- `remove_struct_field` leaves undefined bytes in unpacked structures by default, preserving size and later field offsets. Pass `shrink=true` to remove those bytes. Packed structures repack.
- `create_project` and `create_and_connect_project` return the absolute `.gpr` path accepted by `open_project`. Project creation errors that report a destination also use the marker path.
- The bridge rejects empty tool schemas before publishing tools, preserving the existing connection on a failed refresh.
- The bridge caps HTTP response bodies at 8 MiB. Oversized responses return an error without retrying the Ghidra operation.
- Resolve explicit programs by exact project path or unique name. Closing, exporting, and debugger operations reject missing or ambiguous selectors.
- Reopening a program saves only when explicitly running auto-analysis. Structure editors accept qualified type paths, and placeholder replacement preserves existing uses and rolls back on failure.
- Use the project path for listing page replays and preserve reference order for xref continuations. Update the DOS integration check for the current debugger status response.

## 0.122.0

- Breakpoint edits interrupt a running target and report whether it was resumed. Set `resume_after_interrupt=true` to resume after a successful edit.
- Derive debugger execution state from the target snapshot and distinguish a wait timeout from an observed stop. Selected snapshot coordinates remain separate from live execution.
- Add `debugger_close_trace` to release open traces for deletion. Target-method discovery and validation explain the `object_path` argument format for detach and other trace objects.
- Declare the existing numeric input bounds for `inspect_memory_content`, `debugger_search_memory_history`, `get_listing_range`, and `export_full_listing` in the MCP schema.

## 0.121.2

- `debugger_read_memory` now declares its existing 1–4,096 byte limit in the MCP input schema.

## 0.121.1

- Project archive exports retry briefly when a changed file has an active transaction.

## 0.121.0

- Structured target-method failures now report MCP errors while retaining the complete error payload.
- Debugger status and target-method state expose the selected trace snapshot's PC as `snapshot_pc`. Their `pc` is null because the live stop cannot currently be matched reliably to that snapshot; `pc_freshness` is `unverified` or `unavailable`. `target_snapshot` is the backend's observed snapshot counter, not proof of a committed stop. `debugger_wait_for_stop` reports `trace_stop_committed: "unverified"`: observing a live stop does not establish that its trace snapshot has been committed and activated.

## 0.120.0

- Add `set_comments` to atomically replace or clear multiple listing comments in one program.

## 0.119.0

- Cleanup of failed or cancelled `debugger_launch` and `debugger_attach` requests terminates the local PTY launcher's process group on Linux and macOS. This releases GDB processes that can otherwise outlive their launcher shell.
- Set the JVM property `ghidra.mcp.debugger.launchLog` to append JSONL diagnostics for `debugger_launch` and `debugger_attach`, including the launcher process groups, cleanup results, and group status about 10 seconds later.

## 0.118.0

- `debugger_attach` cancels timed-out backends and releases failed or late results. Errors include the failure type when available and the launcher terminal's last lines.

## 0.117.0

- `debugger_launch` releases failed launches and cancels timed-out launches. Errors include the failure type when available and the launcher terminal's last lines.
- `debugger_launch` with `gdb remote` (target type `remote`, not `extended-remote`) requires a target thread before reporting `launched`. An empty trace produces an error with the launcher terminal's last lines.

## 0.116.0

- debugger_launch no longer requires executable_path for offers that do not require an image (e.g. "gdb remote"), accepts launcher_args names without their "env:" prefix, and the no-debugger message names the GDB-stub recipe.
- import_file accepts base_address for raw-binary imports; set_image_base's segmented-offset error names the import_file and move_memory_block alternatives.

## 0.115.0

### Changed

- Named debugger offers require a unique exact or substring match across launch, offer details, and attach; `debugger_attach` now accepts a unique substring.

## 0.114.1

### Fixed

- `debugger_launch` and `debugger_launch_offers` ignore surrounding whitespace in offer names when matching exactly.

## 0.114.0

### Changed

- **Breaking:** `debugger_launch_offers` lists only `title` and `config_name` per offer, dropping `icon`, `description`, `supports_image`, `requires_image` and `parameters`. Pass `config_name` (matched by name or title, as `debugger_launch` does) to get one offer with `title`, `config_name`, `requires_image`, `supports_image` and `parameters`.
- **Breaking:** `disassemble_flow` returns `instructions` as compact `"<address> <text>"` strings, suffixed ` [existing]` for instructions already in the listing; the per-instruction objects (`length`, `status`, `fall_through`, `flows`, `flow_type`) are removed.

## 0.113.2

### Fixed

- Share program, built-in, alias, and array type lookup across `get_type_size`, `search_data_types`, `apply_data_type`, and `apply_data_regions`. A string region defines one string within its inclusive address range.
- A program type such as a typedef named `DWORD` takes precedence over a matching well-known built-in name.

## 0.113.1

### Fixed

- `close_program` refuses unsaved changes whatever holds the program (previously only MCP-held ones), and both `close_program` and `delete_project_file` re-check on the Swing thread, so a headless close can't open the modal save dialog.

## 0.113.0

### Added

- Export and import annotation snapshots with source and mapped-byte identity checks, guarded replacement, and transactional overlay.
- Add `export_program_snapshot` for native program snapshots.

### Fixed

- Roll back variable retypes when the requested type is not persisted, including readback after stack storage changes.
- Retry saves briefly when an active transaction prevents locking.
- Report native decompiler initialization errors and dispose failed interfaces.

### Changed

- Signal failed bridge and management calls as MCP errors.
- Reject fractional and out-of-range integer parameters instead of truncating them.

## 0.112.0

### Changed

- `apply_data_regions` and `describe_jump_table` replace existing data contained in the union of requested object bytes by default; `clear_conflicts` also permits clearing instructions and expanding to whole units and functions.
- **Breaking:** replace `set_equate` with atomic `apply_equates`, accepting ordered assignments and guarded replacements.

## 0.111.0

### Added

- Add `export_data_objects` to export the complete data-object inventory as JSON.

## 0.110.0

### Changed

- **Breaking:** remove the optional loopback TCP transport; local clients use Unix-domain sockets.

## 0.109.0

### Changed

- **Breaking:** pin the MCP Python SDK to 2.3.0 and migrate the stdio bridge to `MCPServer`, using current-protocol subscriptions for dynamic tool-list updates.

### Tests

- Cover tool-list subscriptions, dynamic tool calls, failed schema refreshes, and rollback after partial tool registration.

## 0.108.0

### Changed

- **Breaking:** support Ghidra 12.2 and JDK 25 only. Read installation metadata, require an exact version match, remove older-install selection and partial JAR installation fallbacks, and propagate debugger Python setup failures.
- **Breaking:** breakpoint creation accepts `kind` (`x`, `X`, `R`, `W`, `RW`) and `length`, reports compact kinds, validates target support, and waits for placement to complete.
- Compile and test with Ghidra's bundled Gson 2.13.2 and Commons Collections 4.6.0. Run the required Ghidra fixture profile in CI; missing fixture configuration fails instead of skipping coverage.

### Fixed

- Read trace memory state before returning bytes: uncaptured memory is fetched from the live target at the matching snapshot instead of silently returning zero-filled data.

### Added

- `debugger_search_memory_history` searches exact bytes across recorded snapshots using the 12.2 API, with explicit address bounds and clipped lifespans.
- Native DOS COM import coverage and a disposable-emulator integration runner for both debugger stacks.


## 0.107.1

### Changed

- Build and run the extension against Ghidra 12.2 with Java 25; update CI, setup guidance, and the live-fixture runtime dependencies to match.

## 0.107.0

### Added

- `debugger_terminal_output` reads recent text and status from retained debugger terminals, including terminated sessions.

## 0.106.0

### Changed

- **Breaking:** `export_full_listing` indents wrapped data and operands instead of prefixing them with `;`. Actual comments retain comment continuations, including EOL comments following wrapped operands.

## 0.105.0

### Changed

- **Breaking:** `export_full_listing` renders scalar arrays as compact typed values, preserving enum names and resolved targets, and omits duplicate raw hex for scalar arrays and strings. Only data objects explicitly marked with the native Ghidra property `listing.opaque` are summarized by type and byte count. Undefined uninitialized space is grouped at annotation, code, data and memory boundaries as `uninitialized (N bytes)` instead of emitting 16-byte rows; initialized undefined rows also stop at annotations.

## 0.104.1

### Fixed

- `export_full_listing` starts plate comments and their decorative borders at column 1, wrapping text at `column_width` and shortening borders to fit narrow widths.

## 0.104.0

### Changed

- **Breaking:** `export_full_listing` now reflows overflow across the full available width and emits presentation-only ordinary assembly-comment continuations instead of machine-identifiable `;>` markers.

## 0.103.3

### Changed

- `export_full_listing` defines each Ghidra equate used by an exported operand once, in stable order.

## 0.103.2

### Changed

- `export_full_listing` now reports numeric address operands and emitted pointer values that target non-default symbols, capped at 100 candidates with the total retained. Pointer-array elements are emitted instead of being mistaken for redundant scalar elements; numeric scalars remain unchanged.

- **Breaking:** `export_full_listing` now requires `column_width` and hard-wraps every physical line without dropping content, splitting long tokens across `;>` continuation comments; this replaces the optional cross-reference-only `xref_wrap_column`.

## 0.103.1

### Fixed

- The bridge discovers Ghidra sockets in the current POSIX user's runtime directory even when its launcher omits `XDG_RUNTIME_DIR`.
- `export_full_listing` outgoing-reference groups now say `XREF to` and render each destination. They previously said `XREF from` and repeated the current source address, producing tautological and misleading listing lines.
- The live-fixture test profile uses Ghidra 12.1.3's Log4j 2.26.1 runtime jars.

## 0.103.0

### Added

- Added `delete_project_file`, which refuses unsaved program changes, closes the matching program, and deletes one exact absolute project file path.

### Changed

- `analyze_coverage` now defaults `generic_prefixes` to `BYTE_,DAT_,FUN_,LAB_,SUB_,UNK_,WORD_`. The previous default omitted `BYTE_` and `WORD_`, so a caller who accepted it could be told the generated-name backlog was empty while names under those two prefixes survived.

## 0.102.0

### Fixed

- `create_memory_block` can add a non-overlapping block to an explicitly qualified existing overlay when `overlay=false`; nested overlays remain unsupported.
- `open_program` and `import_file` no longer launch a CodeBrowser, so hidden Ghidra instances cannot block on launch-time dialogs; their new `held_by` and `is_current` fields report ownership and effective current-program state.
- Instance metadata now includes programs discovered through running CodeBrowsers and programs retained by MCP.
- MCP-held programs survive MCP service-owner handover and are released before project replacement or final shutdown.

### Changed

- `close_program` identity-deduplicates its count across tools and refuses to discard unsaved changes in MCP-held programs; `list_open_programs` now reports each program's `held_by` owner.
- `create_project` now applies the same operation-neutral unsaved-data and tool-close preflight as `open_project` before replacing an active project.
- `open_project` now reports session-tool close preparation failures as `project_close_failed`, with operation-neutral unsaved-data wording.

### Added

- Added `restore_project_archive`, which restores one native GAR into a fresh local project for subsequent `open_project` use.

## 0.101.2

### Added

- Added `open_project` with one absolute `.gpr` path; it refuses unsaved data or busy tools, saves project state best-effort, then closes the active project before opening the requested local project.
- Restored application-level plugin registration so the local server remains available across project switches.

## 0.101.1

### Fixed

- The bridge exposes slash-delimited debugger endpoints with valid underscore tool names.

## 0.101.0

### Removed

- **Breaking:** Removed headless mode, script execution and bundled scripts, MCP HTTP/SSE serving, bearer authentication, lazy tool profiles, symbol profiles, comparison/emulation products, heuristic composites, duplicate aliases, synthetic dry-run behavior, `open_project`, `/run_analysis` (use `/reanalyze`), and obsolete endpoint-specific workflows.
- Removed unused schema metadata, export seams, Python integration scaffolding, and test-only dependencies. The stdio bridge supports POSIX hosts; the extension's optional loopback TCP transport remains available to local clients.

### Changed

- The bridge now exposes five management tools and forwards each generated endpoint exactly once.
- Dynamic GET operations allow 120 seconds and POST operations 300 seconds.
- Unrestricted JSON inputs publish valid JSON Schema; unknown schema types are rejected.
- Xref results use normalized source kinds and numeric address ordering.
- `get_listing_range` continuation uses `next_start`.
- `list_segments` returns a paged envelope with total, offset, and limit.
- `set_comment` selects any listing comment kind; `set_equate` handles value equates.
- `batch_create_labels` accepts optional nested namespace paths.
- Datatype creation uses structured function parameters and refuses unknown fields, unknown parameter types, and same-named existing types instead of dropping or replacing data.
- `tools/release` builds, commits, tags, and atomically pushes without GitHub API authentication or release-asset machinery.

### Fixed

- `get_entry_points` no longer misreports the image base as a program entry.
- `disassemble_flow` commits continue through repeated-byte instruction runs exactly as preview does instead of stopping at Ghidra's repeat-pattern guard.

## 0.100.0
### Removed

- **Breaking:** Removed the headless-only `archive_project`; use the shared `export_project_archive`.
- **Breaking:** Removed `deploy --test` and its benchmark, contract, catalog, debugger, multi-program, negative, and release modes; removed `GHIDRA_MCP_DEPLOY_TESTS`, static endpoint catalogs, benchmark fixtures, and repository/build/setup/configuration/deployment/release contract tests. Retained tests exercise shipped runtime behavior only.

### Added

- Added `export_project_archive`, which saves and exports the active GUI or headless project through Ghidra's native GAR writer. It takes one absolute `output_path`, verifies the completed GAR, and safely replaces an existing destination only after export succeeds.
- `tools/release` now accepts an exact `X.Y.Z` release version as well as `major`, `minor`, or `patch`, and no longer runs test suites before building and publishing a release.

### Fixed

- `export_full_listing` now emits authored comment lines without trailing spaces or tabs. A blank line previously rendered as `; `, so an otherwise clean generated listing failed `git diff --check`; blank offcut lines also retained the separator after their location marker, and function-variable comments could reintroduce the same defect. Empty and whitespace-only listing-comment lines remain present as bare comment lines (or an offcut marker); zero-content variable comments are omitted; other variable-comment content is normalized consistently with EOL-comment output. Multiline variable comments now continue on aligned assembly-comment lines instead of emitting raw physical lines. Other control bytes remain verbatim and remain covered by the completeness audit, including PETSCII colour and cursor codes `$1C`–`$1F`.
- `apply_symbol_profile` now treats Ghidra's generated dynamic primary label as the absence of a stored definition when a profile requests a real primary label at that address. Under the default error policy the generated name was reported as `different primary symbol already exists`; under the replace policy the planner advertised a replacement, but dynamic labels have no database record and cannot be deleted through `Symbol.delete()`, so commit rolled back with `failed to replace symbol BYTE_*`. Planning now matches Ghidra's supported `createLabel` path, which retires the dynamic label automatically; dry-run and commit agree without requiring replacement authority for a definition that does not exist.
- The real-Ghidra scoped-analysis fixture now retains and joins the headless analysis worker before final scheduler assertions and before disposing its program on a failed assertion. Seeing the expected function proved that the asynchronous worker had started, but an immediate `AutoAnalysisManager.isAnalyzing()` read could race with it after the status poll. `analysis_status` remains a non-blocking point-in-time observation: `analyzing=false` does not promise that a separately queued analysis transaction has closed or finished flushing events.
- `disassemble_flow` commits now give every planned direct-call subtree its own commit root when `follow_calls=true`. The frontier previously rooted only the normalized seeds and flows out of pre-existing instructions, so a wholly new callee had no root and the commit depended on Ghidra's stock traversal rediscovering it from the caller; where it does not, the endpoint detects a preview/commit divergence and rolls back otherwise valid disassembly. Commit roots are also restricted to planned instruction starts, so an unfollowed call whose operand lands inside another planned instruction cannot become an off-cut disassembly seed.
- `apply_data_regions` now resolves fixed well-known datatypes such as `byte`, `word`, and target-sized `int` even when a pristine program has not registered them, restoring split-pointer tables on fresh 6502/C64 imports and preserving the target program's data organization. Split source bytes no longer depend on caller-visible datatype lookup. Before a cloned built-in reaches Ghidra's destructive canonical-path resolution, the endpoint now reuses an equivalent program datatype, preserves compatible fixed one-byte program occupants for split sources, or rejects an incompatible occupant with the requested name or split-source usage, canonical path, occupant length, and remediation; this also protects case variants and aliases such as `BYTE` and `uint8` resolving to an occupied `/byte`.
- The real-Ghidra manual-control-flow fixture now keeps its ordinary direct-jump target separate from the jump table it later types and explicitly restores the table bytes to their intended raw state after instruction setup. Once another fixture had loaded Ghidra's analyzer extensions, disassembling the fixture's `JMP ($2000)` could classify its pointer operand at `$2000` before `describe_jump_table` ran, making the full suite order-dependent and fail with a code/data conflict even though the control-flow implementation was unchanged.
- The real-Ghidra `get_references_into_range` aggregate-data regression fixture no longer tries to create a second memory block over an address already covered by its `.text` fixture block. The overlap made the otherwise valid renderer test fail during setup on Ghidra 12.1.
- `export_full_listing` no longer falsely rejects programs with external entry points. Ghidra represents each one as a synthetic reference whose source address renders as `Entry Point`; the completeness audit split reference tokens on spaces and therefore searched for two fragments instead of the emitted `Entry Point(*)`. The audit now parses the comma-delimited reference groups and their wrapped continuation lines, preserving spaces inside address text while retaining its artifact-level loss check.
- `debugger_launch` can now set the offer-specific parameters published by `debugger_launch_offers`. The endpoint previously hard-coded only executable, argument, working-directory, and Python fields, so connector offers could expose parameters such as VICE's `env:OPT_PRG_FILE`, `env:OPT_PORT`, and `env:OPT_EXTRA_VICE_ARGS` without any MCP call being able to supply them; launching VICE over MCP therefore always used the saved/default machine state. The new optional `launcher_args` JSON object is keyed by the exact published parameter names, accepts scalar string/number/boolean values, validates every key against the selected offer, and passes the values through Ghidra's own typed launcher decoder. Explicit `launcher_args` values override the endpoint's convenience fields and the offer's saved/default values.
- `apply_symbol_profile` can now plan a profile's symbols and comments inside the memory blocks that the same profile creates. A profile declaring the C64 hardware and KERNAL blocks at `$D000-$FFFF` and naming the registers inside them failed against a program whose memory stops at `$CFFF`, with `Failed to apply symbol profile: invalid symbol address: Address is not mapped in program memory: d000` — even with `create_memory_blocks=true` **and** `dry_run=true`, so the caller could not preview what the endpoint would do without committing, and committing failed identically. The cause was ordering: `plan` resolved namespaces, symbols, equates and comments *before* `planBlocks`, so every address was validated against memory as it stood rather than as the plan would leave it. Blocks are now planned first, and the ranges of the blocks whose action is `create` are threaded into the address resolution the other planners use, as an explicit `additionalMapped` argument on `AddressCommentCore` that defaults to empty — no other caller's validation is weakened. Application is reordered to match, creating blocks before the symbols and comments that land in them. Only blocks actually being created count, so `create_memory_blocks=false` still rejects an address in a declared-but-uncreated block exactly as before and still reports the `memory_blocks were validated but creation is disabled` warning; overlay blocks are excluded, because an overlay maps a new address space rather than the base one; and an address in no block at all still fails with the unchanged message. Equate applications are unchanged in effect — a freshly created block holds no instructions, so an application inside one is still refused, now with the accurate `is not an instruction` rather than a misleading unmapped-address error.
- **Breaking:** mutating endpoints now refuse an unqualified address whose offset is mapped in more than one address space, instead of silently writing to the default physical space. Only the comment endpoints carried this check; everything else called `ServiceUtils.parseAddress` directly and got no guard, so on a program with an overlay block `set_plate_comment` at `9762` correctly refused with "Ambiguous unqualified address '0x9762' maps to multiple program address spaces: [9762, SND_PLAYER::9762]. Use a qualified `<space>:<hex>` address", while `create_label` and `apply_data_type` at the same address quietly succeeded — against the other occupant. That is the whole harm: the two occupants of an overlapped offset are different code or data (on the motivating target, a resident disk loader in RAM and the recovered sound player that displaced it at runtime), so a mutation aimed at the overlay lands on the physical occupant and corrupts the analysis of the one the caller meant, with no error, no warning, and nothing in the response distinguishing it from having worked. The check moved out of `AddressCommentCore` into `ServiceUtils` — `ambiguousUnqualifiedAddressError`, `parseMutationAddress`, `probeMutationAddressAmbiguity` and `firstAmbiguousUnqualifiedAddress` — so there is one implementation and one message rather than a rule enforced in one corner of the codebase. It now applies to `create_label`, `delete_label`, `rename_label`, `rename_or_label`, `rename_data`, `rename_external_location`, `batch_create_labels`, `batch_delete_labels`, `apply_data_type`, `apply_data_classification`, `set_global`, `set_decompiler_comment`, `set_disassembly_comment`, `clear_function_comments`, the per-line addresses in `batch_set_comments`, `add_memory_reference`, `remove_reference`, `write_memory_bytes`, `patch_bytes`, `undefine_range`, `disassemble_flow`, `set_bookmark`, `delete_bookmark`, `set_image_base`, `create_function`, `delete_function`, `clear_flow_and_repair`, `set_function_prototype`, `set_local_variable_type`, `set_parameter_type`, `set_decompiler_variable_type`, `set_function_this_type`, `set_function_no_return`, `set_variable_storage`, `set_variables`, `rename_variable`, `rename_variables`, `rename_function_by_address`, `batch_rename_function_components`, `add_function_tag`, `remove_function_tag`, `batch_add_function_tags` and `batch_remove_function_tags`, alongside the comment, reference, entry-point, jump-table, self-modified-operand, data-region and symbol-profile paths that already had it through `AddressCommentCore`. Batch endpoints check every address before opening their transaction and fail the whole request naming the offending one, so a partially applied batch is not a possible outcome. Parameters that may carry a function *name* rather than an address are probed rather than parsed, so a name still resolves. `set_image_base` additionally moves its address resolution out of the Swing lambda, where the thread-local parse error it reported was invisible to the caller, and `apply_data_type` now returns a refused mutation as an error rather than as plain-text output. **Reads are deliberately unchanged**: a bare hex address still resolves to the physical space on every read-only endpoint, which is the documented convention, and a regression test pins it. Four mutating memory-block parameters are also deliberately unguarded — `create_memory_block`'s `start`, `split_memory_block`'s `split_address`, `move_memory_block`'s `new_start` and `resize_memory_block`'s `new_end` — because each either places a block that does not exist yet or is scoped to a named block whose space mismatch is already rejected outright, so no bare offset can silently select the wrong occupant.

### Added

- `batch_update_references` now round-trips every reference type Ghidra considers valid for a memory reference, including `READ`, `READ_WRITE`, their indirect forms, conditional flows, parameters, and override references. Adds remain restricted to `RefTypeFactory.getMemoryRefTypes()`, while removals accept any public `RefType` field or emitted name so existing analyzer and legacy references can be named exactly; the non-user-removal gate, dry-run preview, primary validation, and atomic transaction remain unchanged. Response type names are valid input for a later request, including Ghidra's `EXTERNAL_REF` / `EXTERNAL` mismatch. Explicitly qualified in-bounds overlay targets remain in the overlay, while an offset outside its block is rejected rather than silently landing in the base-space occupant. The four override reference types can intentionally alter decompiler call/jump interpretation as well as navigation and should be used only when that semantic override is intended.
- Added `audit_stale_comment_names`, a read-only whole-program audit for Ghidra-generated address names that remain in listing comments after the addressed code or data receives a meaningful symbol. It scans all five comment kinds in mapped memory, resolves both default-space and overlay-qualified dynamic names through Ghidra, suppresses names that are still current or whose targets have only generated symbols, and reports the current primary name plus aliases. Results are deduplicated, deterministically ordered, paged, tied to a program modification number, and include a Unicode-safe excerpt centered on the stale mention. Deliberate historical mentions can still be reported and require human review; deleted labels with no resolvable generated address are outside the audit's scope.
- Added `analyze_coverage`, which answers "how many bytes are still unexplained, and where" for the whole program. Nothing in the API could answer it: `find_code_gaps` and `find_next_undefined_function` both report what is not covered by a *function body*, so a project that deliberately creates no function objects — labels, comments and data only, a recurring convention for 6502 snapshots — has its entire image reported as a gap. Deriving real coverage on the motivating target meant exporting a 953 KB listing and parsing every code-unit line by hand; the answer was 30,020 of 53,888 bytes undefined, in 28 runs, none of them in the project's own documented list of unknowns. The endpoint classifies every initialized byte as instruction, data or undefined per address space, with the three always summing to the space total, and reports the undefined runs themselves: length, preceding and following labels as objects carrying address, name and distance (or `null` at a block edge), the primary labels *inside* the run inclusive of its first and last byte, and the number of references landing in it. Classification uses `Undefined.isUndefined(dataType)` and never `Data.isDefined()`, which returns true for an explicitly applied `undefined1`…`undefined8` and would report exactly the bytes this endpoint exists to surface as data — on the motivating target that mistake splits the largest unclassified region into three and shrinks it from 21,427 bytes to 17,418. Initialization comes from `Memory.getAllInitializedAddressSet()` rather than `MemoryBlock.isInitialized()`, which is false for byte- and bit-mapped blocks whose bytes are initialized; the uninitialized remainder is reported separately in `uninitialized_ranges` and never counted as undefined. Runs close at both kinds of boundary — every memory-block boundary, even where adjacent blocks coalesce inside an address set, and every initialized-range boundary inside a block — so a run never merges two blocks or bridges a hole. Overlay spaces get their own row, since a blended percentage is meaningless on a banked target. A second namespace, `annotation_backlog`, tallies generic symbol prefixes (`DAT_`, `SUB_`, `LAB_`, `FUN_`, `UNK_`, configurable) and unknown markers — labels and comments of every type carrying a configurable prefix, `TODO` by default, because hard-coding one project's convention would import it into a tool that knows nothing about the project. Exact byte facts and convention-based audits are kept in separate namespaces on purpose: they are different kinds of claim and must not read as one metric. Statistics are always whole-program, and `undefined_runs` and `unknown_markers` page independently, each with its own `offset`, `limit`, `returned` and `has_more`; there is no top-level `truncated`, which would conflate rows skipped before the page with rows remaining after it. The listing is walked by merging the instruction and defined-data iterators and deriving the gaps arithmetically, never through `listing.getCodeUnits`, which synthesizes one unit per uncovered address and would make the walk proportional to every undefined byte. The read spans several passes, so the modification number is pinned before and checked after: a program edit landing mid-read fails the call rather than returning mixed numbers, and the number is echoed so two pages from different revisions are detectable.
- Added `search_address_encodings`, which finds byte windows that numerically decode into a destination address range whether or not Ghidra recorded a reference — untyped pointer tables, operands the analyzer left unresolved, pointers sitting in undefined bytes. `get_references_into_range` reports what the reference database holds and says so; this is the independent pass that closes that blind spot, and the two are separate endpoints because they answer different questions with different parameters. The destination range fixes which rows can appear, and `matching_references` counts a reference only when its destination equals the decoded target in **both space and offset**, so on an overlaid program a RAM query and an overlay query over the same offsets return different references — the overlay query shows the player call with its reference and the disk-loader window with an empty array, and the RAM query inverts exactly that. Each row reports where the window sits as `inside_instruction`, `inside_data_unit` or `undefined`, deliberately not as an operand claim: a window beginning inside an instruction may start on the opcode or straddle a code-unit boundary, and Ghidra's API does not portably map operand indices to byte spans, so `matching_references` carries the semantic evidence instead. Reference origins are defined for all three site kinds — the instruction start, the containing primitive component's start for a data site (a dispatch-table entry, not the whole array), and the encoding address itself when there is no containing unit. Widths of 1 to 8 bytes and both byte orders are supported, decoded through unsigned `BigInteger` so no width is a special case, and a destination bound not representable in the chosen width is rejected rather than silently producing an empty result that reads as a clean sweep. Every offset is tested, unaligned included, and overlapping windows are separate rows, because either could be the real operand. Paging uses an HMAC-authenticated cursor rather than an offset, since the traversal itself is the expensive part: the page is established by finding one match beyond it, and *that* match's own address is bound as an inclusive resume point, so the lookahead row is returned as the first row of the next page instead of being lost, and a run that ends exactly on the page boundary returns `cursor: null` rather than a trailing empty page.

### Changed

- `tools/release` now exits successfully when HEAD already carries its release tag, reporting that there is nothing to release rather than failing. A release tags its own commit, so a tagged HEAD is the record that this commit was released — and until now a re-run over one was an error: either `ensure_tag_absent` refused, or `resumable_version` fired first and re-attempted `gh release create` for a release that already existed, which fails. That is what made a sweep over several repositories unrepeatable, and `~/code/scripts/release_ghidra_tools` (which runs this script alongside the connector's and c64-mcp's) depends on the skip: a repository with nothing new is a no-op, not a failure that stops the sweep. Only `v<semver>` tags count, so neither this repository's `build-*` tags nor the older upstream `v1.x`–`v6.x` line at other commits can be mistaken for a release of the current version line. The publish-only resume path is removed with it: a publish that fails after the push now leaves a tagged HEAD that reads as released, so finish that case by hand with `gh release create` — no local state can distinguish it from a completed release, and guessing wrong in the other direction would re-publish.
- **Breaking:** `search_byte_patterns` returns an object instead of a bare array, and its response shape has changed. The old array carried truncation and empty-result notices *as elements* — `{"note": "Limited to 1000 matches"}` and `{"note": "No matches found"}` — which a naive consumer counts as matches. Now `matches` is a plain array (empty is data, not a note) inside an envelope with `total_matched`, `returned`, `limit`, `offset`, `has_more`, the echoed `pattern` and `effective_mask`, a `wildcard_count`, a `scope` block naming the searched spaces, and `program_modification_number`. Four real defects are fixed with it. The declared `mask` parameter was accepted and completely ignored; it is now honoured with Ghidra's bit-mask semantics, ANDed with the wildcard default so neither mechanism can re-enable a bit the other waived, and echoed as `effective_mask`. `start`/`end` scope a search to one inclusive range in one address space, with the *whole* match required to fall inside it. The old implementation read each block into a single `byte[]` and skipped a failed `block.getBytes` with a bare `continue`, so a count presented as exact could silently omit an entire block; the new bounded chunk scanner reads fixed-size chunks with pattern-length overlap and reports a read exception *or* a short read as a structured error naming the block and address. It deliberately does not use `Memory.findBytes`: that API catches its own read errors and returns null, making a failure indistinguishable from a miss, and it constrains only a candidate's start against the end address. Ordering is total — address-space name, then offset — and defined before paging, so `offset` means something; paging streams rather than accumulating, since an all-wildcard pattern matches at nearly every offset. A program edit landing mid-scan fails the request rather than returning a total that was never true of any single program state. One related claim is retracted: a project note that the endpoint "returned a single hit for `20 ?? 97` when several exist, so it does not match exhaustively" was retested against the program it was written about and is false — it returns all 14 matches, 11 in RAM and 3 in the overlay, each correctly space-qualified.
- The `search_byte_patterns` annotation now declares category `search` rather than `analysis`, matching `tests/endpoints.json`, which already carried `search`. The catalog value was the better one, so the annotation moved to it rather than the catalog being regenerated to the drift.
- **Breaking:** `get_references_into_range` replaces its `truncated` flag with `offset` paging. A single address carrying more than `limit` incoming references previously had no route to the rest: the flag announced incompleteness without offering a way out. The response now carries `offset`, `limit`, `returned` and `has_more` alongside the unchanged whole-range `count`, plus `program_modification_number` so two pages taken from different revisions are detectable rather than silently stitched. A negative `offset` is rejected rather than clamped, and `offset + returned` is computed in long arithmetic so a near-maximum offset yields an empty page instead of a wrapped `has_more`. The implementation already collected and sorted the whole result, so the page is a slice of it and `count` stays exact.

### Changed

- Renamed the bridge Python package `bridge_mcp_ghidra` to `ghidra_mcp_bridge` and its console script `bridge-mcp-ghidra` to `ghidra-mcp-bridge`, matching the wheel, which was already `ghidra-mcp-bridge`. The same three words previously appeared in three different orders across the wheel, the package and the script. **This changes the command MCP clients launch**: update any `.mcp.json` entry from `bridge-mcp-ghidra` to `ghidra-mcp-bridge`, and re-sync the virtualenv so the old script is replaced.

### Added

- Added `tools/release <major|minor|patch>`, replacing the retired CI release job. One command: it refuses unless the checkout is on the default branch, clean and exactly in sync with `origin`, then writes the version, rolls the changelog, runs the full gate set against that release candidate, builds and inspects the artifacts' contents, commits, tags, pushes, and creates the GitHub release — in that order, so a gate sees the mutation it exists to catch and everything that can fail runs before the push. A failure before the push restores the working tree, the index and the branch ref, so it is a no-op rather than a mess to unpick; a pushed tag cannot be retracted, so re-running the same command reports that tag as released rather than bumping again. Every `gh` call is pinned with `--repo` derived from `origin`, because `gh` otherwise resolves through `upstream` in this repository — a different project entirely. Publishing verifies the peeled remote tag points at the released commit and that each artifact still hashes to what the build produced, so an artifact rebuilt from another commit cannot be published under the same version.

### Changed

- Versioning moves from build timestamps to semantic versions, starting at `0.99.0`. The extension zip is now `GhidraMCP-next-<version>.zip`, `app.version` and `Plugin-Version` carry the project version, and `extension.properties` gains `pluginVersion` alongside the `version` field Ghidra owns and gates installation on. `build.timestamp` and `build.number` remain real build timestamps: they are surfaced through the bridge handshake, and a field named `build_timestamp` holding a semantic version would lie. The bridge wheel now takes the same version from `pom.xml` rather than deriving its own PEP 440 timestamp, so one release carries one version — and that also removes a latent defect, since PEP 440 strips leading zeros from release segments and a bridge built between 00:00 and 09:59 UTC produced a version its own validation then rejected.

### Added

- Added `get_references_into_range`, listing every recorded reference whose destination falls in an inclusive address range, as a flat list ordered by source address. The question "which references land anywhere in this span" had no expression in the API: answering it for a 640-address overlay window previously meant four `get_bulk_xrefs` calls over a hand-generated list of every address in the range. Each row carries the source, a symbol naming it, a `from_symbol_relation` of `at`/`containing`/`preceding`, the rendered instruction or code unit, the destination, the reference type, the source kind (`user_defined`/`default`/`analysis`/`imported`/`ai`) and the operand index — enough to classify a site and then act on it with `remove_reference` or `add_memory_reference` without a second call per row. Containment and proximity deliberately use different field names: `from_symbol` with `from_symbol_offset` appears only when the offset really indexes into the named thing (`at`, `containing`), while the nearest-label guess is `nearest_preceding_symbol` with `nearest_preceding_distance`. One field plus a qualifier was not enough, because a caller reading only `from_symbol` could still print `PART_FILENAME+475` for code 475 bytes past a five-byte buffer — the preceding-symbol walk is bounded only by the memory block, which on a program laid out as one 53 KiB block never bites. On a labels-only program this is every row, not an edge case: with no Ghidra functions there is no `containing` match at all. `from_instruction` renders through the same `CodeUnitFormat` configuration the full-listing exporter uses rather than `CodeUnit.toString()`, one operand at a time, so an operand resolves to its symbol across address spaces — `JMP SND_PLAYER:SND_V1_STREAM_ADVANCE3`, not `JMP 0x97a9`, which on this endpoint is the difference between answering "which occupant does this site mean" and restating the bytes. Rendering the whole code unit in one call does *not* resolve cross-space operands, and the per-operand form is what does. A reference recorded from the interior of an aggregate renders the primitive at that offset instead of the whole array, so a dispatch-table entry reads as `dw 96A1h` rather than a bare `dw[15]`. Ordering by source rather than destination keeps the two halves of one page-copy loop adjacent, and an indexed store contributing two destination references appears as two adjacent rows sharing a source rather than under two separate keys. Addresses are space-qualified whenever the program has any overlay or more than one physical space; `ServiceUtils.addressToJson` could not be reused for this because `getPhysicalSpaceCount` excludes overlays, so on a one-physical-space-plus-overlay program — the exact shape this endpoint exists for — it would have emitted bare hex and lost the distinction the query is asked to make. `resolved_range` always echoes the range fully qualified, and `overlapping_spaces` always lists the other spaces occupying those offsets (`[]` when none), computed from memory *blocks* rather than address-space bounds: an overlay space spans the full range of the space it shadows, so a space-bounds intersection would name every overlay on every query. That list is symmetric — a physical query names the overlays, an overlay query names the physical space and any sibling overlay — and never includes the queried space itself. Offsets are compared as `BigInteger`, so high-half 64-bit ranges do not mis-order. `count` reports total matches even when `limit` truncates the returned rows, with `truncated` marking that it did. Every response also carries `scope: "recorded_references_only"`, because the completeness boundary has to survive being read without the tool description in view — a stored result saying `count: 7` reads as "there are 7" unless the response itself says what was counted. That boundary is stated narrowly on purpose: the result is complete for what Ghidra's reference database currently holds, and silent on bytes that encode an in-range address without a recorded reference — untyped pointer tables, computed targets, operands the analyzer left unresolved. No single follow-up pass closes the gap, since decoding instructions finds missed control flow but not untyped data pointers, so a wider sweep raises confidence rather than proving exhaustiveness. Verified against a real overlay program: a physical query over the shared range returned exactly the seven references a hand-built sweep had found, an overlay query over the same offsets returned only the other occupant's, and `limit=5` reported `count: 93` with `truncated: true` rather than passing the cap off as the total.

## GhidraMCP-next 20260725-220621

### Added

- Added `export_full_listing`, a complete listing export that drops nothing. `export_ascii_listing` delegates to Ghidra's `AsciiExporter`, which loses material four ways: `clip()` on width-constrained fields, a hardcoded six-line ceiling on EOL comments, a hardcoded twenty-one direct reference ceiling, and stack-variable widths its option list never publishes. Measured on a real 6502 program, a whole-program Ascii export clipped 1164 lines and emitted 21 of the 28 references to one address behind an `XREF[21]` header that misreported the total. This endpoint has no clip step and no ceilings: every authored comment line survives, every reference is listed, offcut annotations are emitted in their own labelled group, and columns are minimum widths so a long operand pushes the comment column right instead of being shortened. Authored newlines are never re-flowed, so aligned tables and diagrams survive. Operands render through `CodeUnitFormat`, keeping symbol substitution and overlay block qualification — `get_listing_range`'s `operand_text` is deliberately raw and would emit a bare address instead. The export fails without publishing if it cannot emit everything it collected, so a future Ghidra release adding a comment kind produces an error rather than a quietly incomplete artifact. Annotation gathering reuses `ListingRangeService.RangeIndex`, already driven from the comment and reference address iterators that make offcut positions visible. No timestamp is written, so repeated exports of an unchanged program are byte-identical and diffable. Like `export_ascii_listing`, it takes no explicit read lock, so both have the same exposure to a concurrent edit. Structures and arrays are traversed, so field names, component types and values appear indented under their parent; an element of a scalar array is not restated, since the parent's byte column already prints every byte of it unclipped. Completeness is checked against the written file rather than against internal counters: every authored comment body line and every reference must be found in the output, so a renderer that emits part of a body, a deleted call to the reference writer, or a sink that silently swallows a line fails the export instead of publishing. A program edit landing mid-export fails it too, the modification number being pinned before any model read.
- Added `diff_memory`, comparing two equal-length ranges that may live in different address spaces — an overlay against the block it shadows — and returning the differing byte runs. Establishing where two occupants diverge previously required reading both ranges out in full and diffing them externally. Only differences are returned, since the gaps between them are equal by construction; `differing_bytes` and `difference_run_count` describe the whole comparison even when the returned list is clipped by `max_runs`.
- Added `get_comment`, returning every listing comment kind (plate/pre/eol/post/repeatable) at any address, plus the first non-empty one and a `has_comment` flag. `get_plate_comment` requires a function, so a comment attached to a data address could not be read back at all. Adapted from upstream `c0d1fb8`; only `get_comment` is taken, and it is reimplemented against Ghidra 12.1's `CommentType` enum because upstream's version calls the removed `CodeUnit` int constants.
- Added `rename_data_type`, renaming a type in place and preserving its existing applications; the previous route of clone, re-apply and delete dropped them silently. Adapted from upstream `0b85f41` with stricter name resolution: qualified names resolve by exact category path, and an ambiguous bare name is refused with the candidate paths listed rather than resolving to whichever type is found first.

### Fixed

- `batch_set_comments` no longer skips malformed items in silence. An item with an unrecognised key, a missing `address` or `comment`, or an unresolvable address previously left the call reporting success with a zero count; every problem is now reported with its field and index, and the request writes nothing. The two arrays are decoded strictly at the wire boundary, so a non-object array element or a non-string `address`/`comment` is rejected rather than dropped or stringified into the comment text, and both the native-array and stringified forms go through the same decoder.
- `batch_update_references` can now remove references whose target address is unmapped, matching `remove_reference`. Such edges are created by Ghidra itself when a computed jump's operand is patched at runtime, and are exactly the ones worth deleting. A removal that matches nothing now also lists the references actually present at the source address.
- `list_instances` no longer returns every program in the project. The roster is replaced by a count plus the open programs, capped with an explicit truncation remainder; upstream measured ~90KB for 626 programs, past MCP result limits. Adapted from upstream `2b2f8fa`.
- `check_tools` distinguishes "no schema loaded" from "no such tool". Every Ghidra tool was previously reported `not_found` when no instance was connected; unconnected lookups now return `unknown` and name the fix.
- The Maven build fails immediately when run on a JDK that cannot build the project, naming both the running and required versions. Previously JDK 26 produced a wall of compiler output ending in `warnings found and -Werror specified`, with nothing indicating the JDK was at fault. The required version is read from the pom rather than hardcoded.
- CI now runs the `com.xebyte.core` Java tests, which no test-selector matched and which therefore never executed.
- Allowed `debugger_launch` to use connector offers that take no executable. `executable_path` is now optional: offers exposing no image parameter — connectors that attach to an already-running emulator or stub — previously failed outright, since the launcher unconditionally required one. Supplying a path to such an offer, or omitting it for an offer that does launch an executable, is reported explicitly rather than ignored. With this the VICE C64 connector launches end to end over MCP.

## GhidraMCP-next 20260725-120446

### Fixed

- Made connector-style launch offers selectable by name. `selectLaunchOffer` filtered candidates by `supportsImage()` before matching the caller's explicit `offer`, so offers that attach to an emulator rather than launching an executable — the VICE C64 debugger connector among them — could never be chosen. The explicit choice is now matched against every offer; the image filter applies only to automatic selection.
- Stopped `debugger_launch` silently substituting an unrelated backend. When an explicitly named offer matched nothing, selection fell through to `candidates.get(0)`: asking for the VICE connector started gdb-over-ssh instead. An unmatched name now fails and lists the available offers, matching the contract `DebuggerAttachSemantics.selectOffer` already enforces on the attach path.

## GhidraMCP-next 20260725-113856

### Fixed

- Made Debugger tool auto-start actually reachable. `debugger_launch_offers` now starts a Debugger tool when none is running, matching `debugger_launch` and `debugger_attach`; previously the natural first call of a debug session failed whenever the tool was not already open, leaving no way to bootstrap it over MCP.
- Stopped `startDebuggerTool` from falling back to the `CodeBrowser` template. Only a tool built from the `Debugger` template provides `DebuggerTraceManagerService`, so the fallback opened a spurious second CodeBrowser window and then failed the service wait regardless.
- Raised the post-launch wait for `DebuggerTraceManagerService` from 5s to 30s. A cold start instantiates the whole Debugger plugin set and, as `debugger_launch`'s own comment notes, can exceed 20s, so the previous budget always expired on first use. The wait still completes inside the callers' 60s timeout.
- Corrected the error reported by endpoints that never attempt a start. `debugger_status`, `debugger_traces` and other read-only endpoints previously claimed GhidraMCP-next "could not auto-start a Debugger tool" when no start had been tried, which misdirects diagnosis. They now state that no Debugger tool is running and name the endpoints that will start one, while genuine start failures report a distinct message.

## GhidraMCP-next 20260724-175549

### Changed

- Made release identities fully automatic and component-specific. Ghidra extension artifacts and server metadata now use the release build timestamp, while Python bridge wheels derive an independent PEP 440 timestamp from the latest bridge-affecting Git commit.

## GhidraMCP-next 20260724-173122

### Changed

- Removed the obsolete semantic-version release checklist and aligned maintained release guidance with the automatic timestamp-release workflow.
- Renamed user-visible product, plugin, bridge, package, and release-artifact branding to `GhidraMCP-next`.

## GhidraMCP-next 20260724-165710

### Added

- Added automatic timestamp publication for release-worthy, fully green `main` pushes. Releases use only timestamp and commit identity, publish the exact tested Ghidra extension ZIP, Python wheel, and source distribution, attach build metadata and SHA-256 hashes, include curated changes in the release notes, and roll those entries into a timestamped changelog section after publication.
- Added compact-by-default `get_listing_range` responses for high-volume verification reads. Large byte payloads use length and SHA-256 summaries, rich text is explicitly capped, incoming references are grouped by destination, and every compact page includes an exact full-detail replay request. Pagination cursors remain valid across compact and full modes.
- Added bridge tool-visibility profiles. `core` is now the default and exposes the `listing`, `function`, and `program` groups plus management tools; `minimal` starts with management tools only, while `full` restores the complete eager catalog. The full manifest remains searchable and loadable in lazy profiles, custom baselines remain supported, and connection metadata reports the configured profile separately from actual loaded groups.
- Added GUI-only `debugger_target_methods` and `debugger_invoke_target_method` as a connector-neutral TraceRMI seam. Discovery binds an opaque token to the exact active trace and owning connection; invocation strictly converts Ghidra schemas, rejects stale or ambiguous owners, bounds and cancels waits, and reports before/after target state in structured envelopes. `debugger_status` now exposes the same target identity and live-state metadata when available.
- Added dry-run-first, function-independent manual control-flow metadata: `update_entry_points`, `set_instruction_flow_override`, `batch_update_references`, `describe_jump_table`, and `annotate_self_modified_operand`. The tools atomically preserve explicit entry, override, computed-dispatch, jump-table, and self-modifying-code evidence without running analysis or guessing targets and layouts.
- Added GUI-only `get_current_address`, `get_current_selection`, and `go_to_address` MCP tools with normalized program/address context, lossless ordered multi-range selections, Swing-safe reads and navigation, named-program activation, and final context on navigation failure.
- Added `emulate_address`, a language-generic, function-independent bounded P-code executor with exact register/memory initialization, stable stop reasons, ordered instruction and semantic memory traces, final memory capture, unresolved-flow evidence, and self-modifying-write classification. Its 6502-family support includes page-one stack behavior, RTS/RTI/BRK terminal policies, and optional collision-checked synthetic return injection without mutating program bytes or listing metadata.
- Added `patch_bytes`, a dry-run-first raw hexadecimal patch endpoint for initialized ordinary and overlay blocks. It supports exact block/space resolution, compare-and-swap guards, temporary read-only writes, bounded annotation-preserving code/data clearing, readback verification, compact digests for large commits, and transaction-wide rollback.
- Added a strict bridge/server capability handshake for GUI TCP, GUI UDS, and headless TCP. Every connection generation validates the shared version payload and complete manifest, reports exact server/bridge identities, manifest and callable-schema SHA-256 digests, eager/lazy callable counts, loaded groups, and notification diagnostics through `get_connection_info`, `refresh_connection`, connect results, and generation-aware `check_tools`.
- Added atomic FastMCP 1.28.1 registry publication. Candidate handlers are built off-registry; connect, refresh, reconnect, load, and unload either publish one complete map or preserve/clear the prior generation according to operation safety. Dynamic handlers validate their captured name/method/path after reconnect, replay only GET requests, and use hidden MCP context for `tools/list_changed`.
- Added `validate_symbol_profile` and `apply_symbol_profile` for strict, versioned, platform-neutral metadata profiles. Profiles can preview or atomically apply labels, nested namespaces, entry points, value and operand equates, address comments, and opt-in memory blocks with deterministic idempotence and explicit `error`, `keep`, or protected `replace` policies.
- Added `apply_data_regions` for atomic fixed data ranges, interleaved records, and generic contiguous or independently addressed split pointer tables with dry-run previews, conflict preservation, cancellation-safe mutation, validated references, target labels, truthful idempotent action plans, and an aggregate one-million-element planning bound.
- Added canonical initialized memory management through `create_memory_block`, `update_memory_block`, `split_memory_block`, `move_memory_block`, and `write_memory_bytes`. The new contract supports ordinary and overlay blocks, bounded file and byte sources, metadata transforms, dry-run previews, SHA-256 write reporting, and atomic rollback. `list_segments` now returns complete structured block descriptors.
- Added dry-run-first `delete_memory_block` and `resize_memory_block`. Destructive previews enumerate bounded listing collateral and inbound references, require an explicit inbound-reference policy, preserve retained bytes and metadata, verify overlay cleanup, and roll back composite split/remove or create/join failures atomically.
- Added `export_ascii_listing`, a GUI/headless native `AsciiExporter` endpoint for whole-program or inclusive bounded listings. It enforces `GHIDRA_MCP_FILE_ROOT`, publishes through a sibling temporary file so failed exports cannot replace a valid destination, and intentionally returns Ghidra's human-readable listing format rather than round-trip assembler source.
- Added `disassemble_flow`, a bounded recursive-descent disassembler with side-effect-free previews, explicit traversal limits, code/data conflict reporting, optional call following and function creation, and opt-in post-commit analysis.
- Added `get_listing_range`, a function-independent mixed instruction, data, and undefined-byte reader with whole-unit pagination, explicit byte and reference limits, annotation coverage, and program-version-bound cursors.
- Added `undefine_range`, a dry-run-first, annotation-preserving listing mutation that expands partial selections to complete instruction/data units, rejects implicit function damage, preserves incoming references, and commits the validated clear plan atomically.
- Added `get_analyzer_configuration` and `configure_analyzers` for exact-name analyzer discovery and ordered, dry-run-first atomic configuration. `configure_analyzer` is now a shared annotated GUI/headless tool. Configuration observes Ghidra's scheduler state, restores every original option on failure, never starts analysis or deletes existing artifacts, and rejects missing or non-boolean mutation controls instead of coercing them to `false`.
- Made `disassemble_flow(enable_analysis=true)` queue scoped analysis through the GUI event thread or a serialized headless analysis worker, returning a request identity while keeping analysis outside the direct mutation transaction.
- Added `debugger_attach` for exact-offer, typed TraceRMI PID attachment. The attach-only flow supports native local GDB without synthesizing debugger commands; required-image Wine launchers remain on the existing launch path.
- Added `debugger_wait_for_stop` for event-driven, bounded waits with explicit stopped, terminated, and timeout results.
- Added `debugger_memory_maps` for sorted current-snapshot region enumeration with optional process-PID filtering.
- Added `copy_debugger_memory_to_program` for copying a fully known active-trace range into a new program memory block with source permissions and transactional rollback.

### Changed

- Raised the Python minimum from 3.10 to 3.11 and updated the compatibility matrix to test Python 3.11 through 3.14.
- Simplified the README introduction to describe this project as a cleaned, tested, restructured, and extended version of the original Ghidra MCP.
- Removed the standalone CodeQL and OpenSSF Scorecard scans, unused pre-release workflow, and self-hosted Windows release-regression workflow. Stable releases no longer depend on the deleted live-regression workflow. Removed the inherited GitHub Sponsors configuration as well.

- Replaced the clear-only `clear_instruction_flow_override` tool with the canonical setter, which accepts every Ghidra flow override including `NONE`, and made multiline address comments exactly idempotent.
- Renamed the bridge management wrappers to `create_and_connect_project` and `import_file_and_notify`. The server manifest's `create_project` and `import_file` now register normally instead of being silently suppressed by static-name collisions. The bridge runtime dependency is pinned exactly to `mcp==1.28.1`, the validated private registry shape.
- Streamlined ghidra-mcp around its local GUI/headless analysis stack, with 249 cataloged endpoints, schema discovery, TCP/UDS transports, and explicit multi-program selection.
- Made Maven the only Java build backend while retaining the uv-packaged Python bridge and setup commands.
- Kept caller-supplied annotations unrestricted and retained generated-symbol filtering without repository-wide naming-policy enforcement.
- Normalized the retained Ghidra TraceRMI surface around 22 debugger tools.
- Restricted MCP script execution to a reviewed generic allowlist and made BSim scripts require an explicit local database URL.
- Targeted the Java extension at Ghidra 12.1.x and removed compatibility with older comment, datatype, script, loader, and emulator APIs.
- Made all Java compiler warnings build failures and configured Mockito as a static test agent so clean builds no longer rely on dynamic agent loading.

### Fixed

- Restored Python 3.10 test collection with the `tomli` compatibility parser, and installed Ghidra's `ProposedUtils.jar` in hosted CI and release builds so clean Maven runners can compile the TraceRMI target-method support.

- `list_globals` and `list_data_items_by_xrefs` now reject unknown filter axes and output formats instead of silently returning partial or empty results. Empty text pages return explicit no-match messages, and their schema identifies `name_substring` as the substring matcher and `include_all_sections=true` as required for flat executable snapshots.
- `set_plate_comment` now sets a plate comment at any valid program address through Ghidra's exact-address listing API, including instruction, data, undefined, label-only, and qualified overlay addresses. The response reports previous/resulting state and idempotency, and batch plate writes share the same atomic writer.
- Kept the live GUI TCP and Unix-socket schemas aligned: both now advertise local project creation/opening plus the retained emulation and 22 TraceRMI debugger tools. Project lifecycle routes are annotation-scanned so their handlers and schema metadata cannot drift apart.
- Mirrored Ghidra's FrontEnd project-close notification when MCP switches local projects, preventing stale listeners from treating the replacement as a second active project.
- Routed function and batch-hash emulation through the shared bounded address engine; batch requests return on faults or step-limit exhaustion instead of leaving a request in an unbounded emulator run.

### Removed

- Removed the redundant `CONTRIBUTING.md`; the repository's concise agent instructions and existing development documentation remain authoritative.
- Gradle, Docker, the alternate build-backend selector, and their CI paths.
- The linear `disassemble_bytes` contract, replaced by bounded, flow-following `disassemble_flow`.
- The fun-doc/performance stack, documentation archive/propagation/indexing services, repository-server administration/version-control endpoints, the standalone dbgeng HTTP proxy, naming-policy configuration and prompt automation, application-specific scripts, remote BSim defaults, and obsolete documentation describing those surfaces.

### Preserved

- Local project creation/import/save/switch workflows in GUI and headless modes, including the tools needed for local FileZilla reverse engineering.
- Ghidra TraceRMI and ghidratrace workflows used for Wine debugging.
- Local hash, signature, fuzzy-match, diff, and optional explicitly configured local BSim capabilities.
- SecurityConfig script gating and the seams needed for future debugger extensions.

### Testing

- Added protected-workflow, negative architecture, endpoint parity, packaging, script-allowlist, dynamic-debugger, local-comparison, and documentation contracts across the Python and offline Java suites.

---

For older release details, see the [docs/releases/](docs/releases/) directory.
