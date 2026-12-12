# AGENTS.md: using c2scope to match decompiled functions

For coding agents working on a byte-matching decompilation compiled with MSVC 13.00, 13.10, 14.00, 15.00 or 17.00 (x64). Read this
first; read `docs/c2/tracer.md` for every tool's details. Every tool prints its full usage with `--help`.

## Agent Quick Start: `f4pred` (MSVC 17.00 x64 Predictor & Diagnostics)

### What is separate vs. included here

- **Included (upstream `c2scope`):** `tools/`, `tools/c2rs/`, `tests/`, `docs/c2/`, `setup.py` — the compiler hooks, tracers, and Rust model crates (`symkeys`, `rasim`, `ncolsim`, `slots`, `sched`).
- **Included (this fork's addition):** `predictor/` (`f4pred` Rust binary) and `docs/msvc17-findings.md` — the standalone predictor/diagnostic CLI (`export`, `conv`, `predict`, `doctor`, `route` incl. `--vs`, `order`, `regwhy`, `ripple`).
- **Separate — NOT in this repo (supplied on your machine):**
  - **MSVC 2012 / Windows SDK:** supplied via `F4_MSVC_ROOT` (and staged into `work/` by `c2stage_vs2012.py`, gitignored).
  - **Game / project / SDK headers:** supplied via `--include DIR` or `-I DIR`.
  - **Checker / judge:** e.g. `f4check` or your project's own compiler-diff checker (`f4pred` has no built-in game checker or rule linter; the external checker compiles and produces `.full` diffs, and `f4pred` diagnoses/predicts from them).

If you are working on an **MSVC 17.00 x64** (`cl 17.00.61030`) function using the standalone Rust binary `f4pred` in `predictor/`:

### 1. One-time setup (3 steps)

1. Stage your own VS 2012 x64 toolchain and hooks (never committed/bundled here):
   ```sh
   uv sync
   uv run tools/c2stage_vs2012.py /path/to/vs2012
   uv run tools/c2build.py setup --c2 17.00
   ```
   Set `F4_MSVC_ROOT=/path/to/vs2012` to point at your VS 2012 install.
2. Build and test `f4pred`:
   ```sh
   cd predictor && cargo test && cargo build --release
   ```
   The binary is `predictor/target/release/f4pred` (`.exe` on Windows).
3. Sanity check:
   ```sh
   ./predictor/target/release/f4pred --help
   ```

### 2. Diagnostic & prediction loop (`src.cpp` + `src.cpp.full`)

**Fast path (1 command):**
```sh
f4pred doctor src.cpp --func MyFunc --full src.cpp.full --include path/to/headers
```
`doctor` runs four stages in order (`route` + frame-size check + select operand order + piece score → `conv` + `predict check` with grouped `copy_blame` → `order` (the game's instruction order per scheduling region; only honest `move:X>Y` statement moves are shown, each with its source line; a move inside an inlined helper or macro (cl lists its code under the CALLING line) gets an `inline:` line naming the helper, this copy's call line, the helper lines of the moved values and every copy the edit hits (`all 8 copies of processChildA (call lines 628 x4, 635 x4)`); regions without a move show one line; hot spots by source line) → `regwhy` at the earliest real diff, naming who holds the register near the diff) and lists every lead under **Next Step** (one line per symptom-table row it finds, see the table below; `--symptoms FILE` reads another copy of the table). `--seen FILE|DIR` (repeatable) adds `seen before:` lines: won notes (ready lists, trick notes) that name this function or a twin (same class or method name), a finished twin first. `--order-cap SECS` / `--order-max-ops N` skip the order stage on a function too big or too slow (`order stage skipped (too big|too slow)`); `--whatif-max N` caps the regwhy what-if runs. Without `--flags`, doctor, order and regwhy use the game unit's own flags (the pack's PDB unit flags, else f4check's proven unit sets; a scratch copy finds them beside `F4CHECK_INDEX`) and say so: make the `.full` with the same flags (f4check uses the pack's flags unless given `--flags`; doctor warns when they differ). A first order difference between two of the compiler's own reloads at one priority (`ix$1`, `iy$1`) is a STOP lead (a tie no statement flips), not a move. `Second body:` lists up to 3 class members or templates the game calls whose real body in the same file (`// @f4-second-body 0x<address>`) may change the caller: first members the game calls on a local object, then callees handed a local's address, then small ones (256 bytes or less). `--vs BEFORE.full` adds a before/after compare. When the frames differ, `stack shift` lines up the slots per zone (rbp locals, low rsp, rsp saves), names each game-only slot (size, uses, what ours uses on those rows) and counts the rows again with the shift undone. Stage 3 also gives a byte breakdown (table reads through `__ImageBase`, REX, displacement, SIB, extra or missing instructions) and the and/and-not split copies that differ, by our call line. Stage 1 also says which stack zone (rbp locals, low rsp, saves) holds the frame difference, and `folded constants`: a constant ours folds into `op x, [mem]` where the game loads it into a register first (the game keeps x alive after the op: look for a later use, not another spelling). Stage 3 also lists `our spills by name`: cl names a register value's stack copy `name$1$`, so each of our spills names its value and register, beside what the game does on the same rows (`no stack move` = the game keeps it in a register: something else holds a register longer in ours). `f4pred order SRC --func F --full DIFF.full|ORIG.s` prints the order report alone, with every lever.

Round 12 additions to `doctor`:
- `FILLER:` a try whose source has a filler array (`pad`, `padding`, `fill`, `filler`, `gap`, `unk`, `unknown`, `reserved`, `spare`, an offset may follow: `pad_0028[0xCC]`) does not count: a warning at the top and a first lead. `tries` marks such a try and never picks it as best.
- Real pack flags: with a stand-in pack (a local workspace's `claims\offline\<addr>\pack.json`), doctor finds the real claim pack (`clm_*\pack.json` with the same address, in `--claims DIR` / env `F4PRED_CLAIMS`, else in the first folder above the stand-in with `clm_*` folders) and warns when their flags differ: the site checks with the real pack's flags.
- `frame gap, our names`: when the frames differ, the ours-only slots and the slots ours uses on a game-only slot's rows are named from our listing (`a local`, `a spill` = `name$1$`, `a temp`); the Frame lead repeats them. Needs the order stage's traced build.
- Shape hints: when the regwhy what-if finds no rank change (the regflat STOP), up to 5 won moves from the `*_tricks.txt` notes (found like `--seen`) that fit this diff (a zero in a saved register, null tests, a ref-count block, cmov selects, flag bits, the frame, float maths, calls, memory reads), numbered `H1..`, each with `fits:` saying why. Moves about this address are left out (`seen before` shows those). They are tries, not facts. `--try` builds the hint tries you wrote beside SRC (`SRC.hint1.cpp` ..) with the local checker (`--check CMD`, env `F4PRED_CHECK`, else the project's `f4.bat` above SRC or f4pred, with the pack and this run's flags; never the site) and prints the tries table, `--jobs N` at once.

Round 14 fixes (workers W263/W264 on the r10 build):
- `--check "CMD {cpp} {full}"` (doctor --try, route --try, tries): `{cpp}` / `{full}` become quoted full paths and are added at the end when the line has none; a program that is a file (`chk.bat`, or an unquoted path with spaces) gets its quoted full path (cmd does not search the current folder under NoDefaultCurrentDirectoryInExePath). A check that writes no new `.full` prints its line, exit code and last output lines.
- Exception frame: one side stores the unwind state (`mov qword ptr [rsp + 0x20], 0xfffffffffffffffe`) and the other does not -> a warning, and the frame lead names that (/EHsc or an object with a destructor) instead of slots. 0x141a439f0: ours 0x40 with it, the game 0x20 without; matched on a flag set without /EHsc.
- `--func`: when the name finds no function, the pack's decorated name is tried; a real claim pack keeps it inside its `pdb` text, which is now read too (`operator()` and other plain names).
- Flags: always one `note:` / `warning:` line: the real claim pack's flags (and `accept_also`), whether this run's `--flags` are one of its sets, or why there is no check. `--pack` may be the real claim pack itself.

Round 11 additions (merged 2026-12-09):
- `--try` writes and builds its own tries beside SRC (`SRC.autoN.cpp`): the order stage's statement moves, the statement swaps around a flat region's first difference (tried before its order STOP), and the block edits below. Only whole one-line statements move, never past a line they depend on; the checker judges the rest. Today only the swaps around each flat region's FIRST difference are made.
- regwhy `block prio`: each value's priority per block, and which one more live value in which block flips the pair (`block edit pair`); an edit is offered only when a real declaration or member read can move there (never a dummy local).
- regwhy `bucket what-if`: whether moving one value to another allocation list (aggregates first, then ints) gives the game's registers. Printed as `model term (bucket what-if)`, NOT an edit: only the value's real type or scope (PDB locals, SDK) can do that; never wrap, unwrap or move a value to change its list.
- `f4pred sweep SRC --pack DIR [--check CMD]`: builds every accepted flag set (the real claim pack's sets, each also without /EHsc, the PDB unit set) and names the best; doctor adds a `Flags (sweep)` lead when another set is better.
- `--seen FILE|DIR`: a project folder is read in `claims\offline` and `batchtool\runs` too; a tricks line counts only when its verdict is plain LEGAL.
- `--func` takes plain names, operators and templates everywhere (doctor, conv, order, regwhy): picked by the decorated name's name token; regwhy exports the whole unit once when the text filter sees nothing.
- `route` `entry size` warning: the game's rows after a `ret` look like a second function (the index size is too big); not raised when a switch's jump table follows the code.
- `tries` takes one file too (builds it when stale and prints its line); a check that MATCHes leaves a matching listing as the `.full`.

Other commands:
- `f4pred route --full A.full --vs B.full`: before/after compare of two listings of one function: row score, piece score, wrong select sites, frame, the game ranges fixed or broken, and `our code is the SAME` when an edit changed nothing. Then `shape` / `ripple` / `verdict` lines: `shape broken (...): likely not the real code` (frame, saves, blocks, instructions or calls differ) vs `ripple only: may be the real code, keep as a candidate` (only registers, slots or order moved). When each try has game rows exact that the other has wrong (registers count; a moved jump target does not), `half wins:` names both halves and `merge:` says whether one source can take both: their sources (`X.cpp` beside `X.cpp.full`) differ in one place = `no` (two spellings of the same code: find a third that gives both), in more places = `maybe`. `--try [--pack DIR] [--flags F] [--check CMD] [--jobs 4]` writes B with each of A's changes (`B.mergeK.cpp`), builds them with the local checker (as doctor's `--try`) and prints the tries table.
- Piece score: both columns cut at rows unique on both sides (registers and stack masked, patience diff); a few moved bytes stay inside their piece, so it does not jump like the row score (12150 rows vs 1816 pieces on one variant). The cut-off end (f4check stops our side at the game's length) is left out of the op and piece counts. Jump and call targets are masked too, but a jump row anchors only when the row before it agrees; pieces that are only alignment nops (`nop`, `npad`, `int3`) are counted apart (`+N rows that are only alignment nops, not counted`).
- `f4pred tries BASE.cpp V1.cpp V2.cpp ... [--check "CMD {cpp} {full}"] [--jobs 4]`: one line per variant against the base: rows, piece score, game rows fixed / broken, the verdict, `SAME BYTES as X` when two variants compile the same, then `best:`. `--check` (or env `F4PRED_CHECK`) is your own checker line; it runs only for a variant whose `.full` is missing or older than its `.cpp` (300 s cap each). It makes no variants and keeps no cache.
- `f4pred fulldiff SRC.cpp --pack DIR --out X.full [--func F] [--image EXE]`: when the sizes differ, f4check finds no function and writes no `.full`; this compiles SRC the same way and writes a `.full` in f4check's row format (first line `# sizes differ: game N B, ours M B`), so doctor, route and tries can read it. The game image comes from `--image`, env `F4CHECK_IMAGE`, or `game\Fallout4.exe` in a folder above SRC or the current folder.
- Select operand order (register flow, any function): `V`/`v` value first, `M` mask first, int (`pand`) and float (`andps`) apart.

Or run steps individually (in order — do not guess blindly when a step tells you the root cause):

1. **Classify the diff first:**
   ```sh
   f4pred route --full src.cpp.full --verbose
   ```
   Check `route`, `shape`, `note: our side is cut at the game's length` (the `.full` diff clips a longer compiled function; the cut-off end is left out of the counts), `missing_ops`, `extra_ops`, `comm_diffs`, and `0x800` buckets (`[rip]`/branch target label noise is normalized out). If `missing_ops` shows real missing calls or blocks, fix C++ control flow first.

2. **Trace & pack a `.pk` model:**
   ```sh
   f4pred conv src.cpp --func MyFunc --full src.cpp.full --include path/to/headers --out tmp/func.pk
   ```
   `conv` caches `src.keys.json` and `src.ilk.txt`, reused only while `src.trace.key` matches the source, flags, `--c2`, include dirs (and their header names/sizes/mtimes), `--func` and `--trim` (`--no-cache` to retrace; edits to headers outside the include dirs need it; `regwhy`'s `src.ncol.json` and `order`'s `src.order.json` use the same key and option), and aligns selects (`is_float` / `is_tree`), integer sorts, and SSE intrinsics.

3. **Check model agreement and inspect exact mismatch lines & `copy_blame`:**
   ```sh
   f4pred predict check tmp/func.pk --verbose
   ```
   First verify `model vs our listing 0 of N selects differ` (must be `0`). Then inspect the `sel_wrong`, `copy_blame` (extra copies grouped by `file:line (+Lrel)`), `sel_diagnosis`, `sort_wrong`, and `sse_wrong` output.

4. **Inspect NColor register splits/spills at the earliest diff offset:**
   ```sh
   f4pred regwhy src.cpp --func MyFunc --full src.cpp.full --offset +0x02ff --include path/to/headers
   ```
   Exports the function with its IL (`c2ncol --il --steal`, so the model's walk rules and window steals apply) and caches it as `.ncol.json` by build/flags/function, the source text and the headers under the include dirs (bypass with `--no-cache`; `--light` / `--deep` are accepted and ignored). Functions of 200+ candidates skip the edit search and print the `c2scope ncolsim why` command to run it by hand. When the value at the row is a compiler temp (`tNNN`), read the expression on the hot-spot line, not a variable name. `model term` lines name a rank in the model, not an edit: never answer them with a dummy use or `__restrict`.

**Worker routine (one function):**
1. Before try 1, read the sibling notes and the PDB locals and types.
2. Run `doctor` once, on the first shape that is roughly right.
3. Trust these first: the missing / extra list and the worst piece, the first `order` difference (not the save / restore rows), the frame slot.
4. Ignore swaps and the `+app` / `-app` / `ns` levers as written (never add a dummy use), and skip the regwhy variable name when the row is a temp.
5. Try the table edits first: flag bit, null test, return tail, begin / end of a piece.
6. Judge an edit only with `--vs` (or `tries` for several).
7. Registers only left: run `f4pred regwhy` once (it runs the what-if itself and marks model terms); stop if nothing moves.
8. Stop rule: 3 flat tries of one kind -> switch kind; two kinds flat (6-8 tries) -> library and PDB once more, then give up and name the wall.

### 3. Agent guardrails

- **No bundled SDK/game headers or compiler binaries:** Never copy Microsoft SDKs, Havok/game headers, `work/`, or `target/` into the repo. Point `F4_MSVC_ROOT` to the user's VS 2012 install and pass external header folders with `--include DIR` (or `-I DIR`).
- **Verify against the real compiler/checker:** `f4pred` diagnoses and predicts; always treat an actual recompile + diff against the target binary as the final judge.
- **Reading `file:line (+Lrel)`:** MSVC `c2` IL records line numbers relative to the function's opening `{` minus 1. When `.pk` is built with `conv`, `f4pred` resolves them automatically to `file:line (+Lrel)` so you do not misread `+L45` as file line 45.

## Symptom -> edit table (read by f4pred doctor)

`f4pred doctor` reads this table (built in at compile time; `doctor --symptoms FILE` or env `F4PRED_SYMPTOMS` reads another copy) and
prints a Next Step lead for each row whose symptom it finds in the `.full`. The ID names the detector in the code; the words and
counts below are what it prints, so evidence counts can be updated here. Only honest edits: a row that suggests a trick (dummy
use, filler, restrict / noalias, a private header copy, a local that always holds another variable's value) is dropped at load.
One row per line, 5 cells: `| sym:ID | symptom | edit | evidence | when NOT |`.

| ID | symptom | edit | evidence | when NOT |
|---|---|---|---|---|
| sym:flagbit | the game reads one flag bit on its own (`movzx` + `shr r, k` then `test r, 1`, or a one-bit `test byte ptr [..], imm`) where ours has no such read, or tests a wide mask instead (`test dword ptr [x + 0x17c], 0x1000000`) | read the bit through a bool accessor written `((x >> n) & 1) != 0` (a plain mask test `x & 0x1000000` gives the wide test), or into a named bool | helped on 9 functions in round 8 (0x140d740d0 matched); round 12 0x1403eff60 94->74 with the other fixes | the bit is already read through an accessor or a named bool in ours |
| sym:nulltest | ours tests a pointer for null once more than the game just before a release (`lock dec` / `lock xadd`, or a call through the vtable with edx = 1) | copy the member pointer into a local first, then test and release the local (the plain release idiom) | helped on 6 functions in round 8 (0x14036a4b0 matched) | the pointer is a parameter: never copy a parameter into a second local |
| sym:rettail | the return tail differs: another number of `ret`, one more saved register, or a zero held in a saved register on one side only | change the return shape: one result variable returned at the end, or early returns (operand swaps and one shared loop counter do NOT move this). A separate local instead of reusing a parameter is allowed ONLY when the local can hold a different value than the parameter | 7 matches in round 8 (0x140da4150, 0x1404020f0, 0x1419366d0) | the new local would only ever hold the parameter's value |
| sym:cmovflip | at the start or end of a differing piece the game has `cmovX` / `jX` and ours the opposite condition | write the zero (or default) arm first | helped on 4 functions in round 8 | the arms are already in the game's order in the source you read |
| sym:vslot8 | the same virtual call through `[r + N]`, with N 8 apart | STOP: the shared header may declare the two overloads in the other order; check the PDB / SDK text and report it, do not change the header yourself | 5 functions in round 8 (0x140e05100) | the header order already follows the SDK |
| sym:foldload | the game loads a value into a register first and then uses it (`mov r2, [m]` .. `op r1, r2`) where ours reads it straight from memory in the op (`op r1, [m]`) | read the value into a local before the compare or the maths (a value read from memory, with its own identity) | helped on 4 functions in round 8/9 (0x1424cd1e0 96->32, 0x14255d620 226->144, 0x141c946d0, 0x141d287c0 151->39) | the local would only rename a parameter or another local |
| sym:nullarm | the game joins a null arm before a pointer test (`jmp` / `mov rbx, r14` / `test rbx, rbx`) where ours jumps straight past the test | keep the pointer in its own variable set by a ternary (`p = IsX() ? base : nullptr`), then nest the tests: `if (p && flag) { if (call()) .. }` or `if (p) { if (flag && call()) .. }`; one flat `p && flag && call()`, or an inline accessor holding the ternary, threads the arm away | round 12 0x1403eff60 74->21 rows | ours already nests the tests after a separate pointer variable |
| sym:armdup | the game branches (`jbe` .. `jmp`, a store in each arm) where ours selects with `cmovbe` | write both arms out: `if (d > 30) call(.., &half); else call(.., 0);` cl merges the two calls into the game's branch shape; one call with a ternary argument gives the cmov | round 12 0x141253a80 (the camera caster call) | the game has a cmov there too (see sym:cmovflip) |
| sym:globalfold | the game computes on two constants (`subss xmm1, xmm0`, both read from `[rip ..]`) more often than ours: cl folds two literals, so one of the game's is a global | read the real global (`DAT_<address>`, a non-const float, its value in a comment) where ours writes the literal: the read stops the fold (`1.0 - 0.9`) | round 12 0x141253a80 (DAT_1438052f8, the 0.9 rate) | ours already reads that global, or the value is a true literal in the PDB / SDK |
| sym:pointcopy | ours copies a 12-byte value (a point) through general registers (`mov r13, qword ptr [..]` + `mov ebx, dword ptr [.. + 8]`) where the game keeps the floats in xmm registers | copy the point member by member: the shared header's member-wise copy (`#define NIPOINT3COPY_SPECIAL_MEMBERS` before NiPoint3.h, or the class's own copy constructor) | round 12 0x141253a80 773->547 rows | the type's real copy is a plain block copy (the game copies through general registers too) |
| sym:loopdir | in one differing piece one side counts a loop down to zero (`dec R` then `jne`) where the other counts up (`inc R` then `cmp R, imm` and `jb` / `jl`) | the loop counts the other way: cl counts down to zero when the index is used only to count; compare how the original's body uses the counter (a try, not a fact) | seen on 0x140e137f0 (round 1 test, not a win yet) | |
| sym:reload | the game reads a constant or global again at each use where ours keeps it in a register (the `constant ...` line of [3/4]) | STOP: a repeated load is a known wall; do not spend tries on it | the round 8 wall list | |
| sym:regflat | the regwhy what-if finds no rank change that gives the game's register | STOP: stop register tries here; the cause is the shape, a callee body or a wall | 0x1401523a0: 13 flat register tries in round 8 | |
| sym:orderflat | the order stage finds no DAG change that explains the game's order in a region | STOP: after 2-3 flat statement orders, stop order tries there; the cause is alias knowledge or the front end's own order | 0x141c953e0: about 40 flat order tries in round 9 | |
| sym:walls | nothing but registers is left | the known walls are loop counters, repeated loads, same-unit callee bodies, link-time inlining, inlining limits, and alias knowledge (what cl knows about a callee or a pointer) (about 300 tries on 18 functions in round 8; 0x140d9f8b0, 0x141d008c0 in round 9). Not a wall: a unit built by another compiler; try the other compiler sets first (f4check's `--flags /compiler:vs2005`, `vs2008` or `vs2010` with the unit's flags; f4pred has no compiler switch: 0x141b06ec0 went from 145 rows to MATCH in round 9): follow the stop rule, then name the wall. Loop strength reduction (which pointer the loop steps, one induction pointer or two) is decided before allocation: no register try moves it; `c2trace.py il --diff` names the pass | round 8 | |

## Ground rules

- Run everything with `uv run` from this directory. Setup once: `uv sync && uv run python setup.py --vs2005 DIR`;
  for the other compilers also `uv run tools/c2build.py setup --c2 13.10` (or `--c2 15.00`). Nothing else is needed:
  the build tables carry every c2 function the tools hook (setup checks this at its end), so no
  `work/index/<build>/c2.dll.csv` function index is required for any build. It would only add names for functions no
  tool hooks (hooking one of those by name, `il --at` on it, or a caller printed as its name instead of an address).
- Pick the compiler with `--c2 13.10` (3077), `--c2 13.10.3052` or `--c2 15.00` on any tool, or `C2_BUILD=...`.
  The default is 14.00.50727.762. Using the wrong build gives plausible but wrong answers.
- Pass compiler flags literally after `--`: `-- /TP /MT /GS /EHsc /Gy`. In zsh a `$FLAGS` variable arrives as one
  argument and the compile silently uses the wrong flags.
- `--func` takes a decorated name, a substring of one, `Class::method` or `::free_function`.
- Traced compiles can run on a Windows compile server: `c2trace.py` sends them to the clients listed in
  `~/.config/c2trace-remote` (see the comment above `REMOTE_CLIENTS` in tools/c2trace.py) and says so once per run.
  `C2TRACE_REMOTE=0` keeps them local, for example when a brief says local only or the source must not leave the
  machine. Without a configured client everything compiles locally, and a compile a client does not take is compiled
  locally too. Every tool accepts `--allow-local` (a no-op here; kept so commands written for setups that refuse
  local compiles still run).
- A candidate checked inside a bigger unit (hoisted headers, unit headers, a pragma): pass `--unit SPEC.json` (or
  `--f3pack PACKDIR` for an f3decomp pack) to any tool; SRC is the candidate, the tool traces the composed unit and
  reports candidate line numbers. docs/c2/tracer.md "Composed units".
- A traced compile logs only the compile of the tool's `--func` (symkeys excepted), so a large unit traces about as
  fast as a small one. `C2TRACE_FUNC=PAT` picks another function; `C2TRACE_FUNC=` (empty) logs every function.
- Compiles are cached by content (source, includes, flags, compiler build). `CCACHE=0` bypasses the cache.
- The original's disassembly (`orig.s`) is one instruction per line: `VA mnemonic operands`, capstone style.
- Trust order: a byte comparison against the original, then a traced compile, then a model answer, then a doc
  rule marked [I]. Model answers are hypotheses until one compile confirms them.

## Which tool for which symptom

| Your draft differs from the original by | Start with | Then |
|---|---|---|
| A different instruction count (extra or missing loads, compares, moves, a loop unrolled or not) | `icount.py SRC --func F --asm-vs orig.s` (each extra/missing instruction: its IL tuple, the pass that made, kept or removed it, a verdict class) | the lever printed for its verdict class (docs/c2/icount.md table); `--vs-func G` compares against another function of the same compile; a `structure` extra's `front end:` line names its tuple shape and the mutations that removed it elsewhere (`effectmine mine --want 'fe:SHAPE:-1'`); most `structure` extras are a statement that means something else than the original's (`= 1` where it ORs), so read the original at that line first |
| A whole block missing, the aligned diff shows only scattered replacement rows (structure or allocator?) | `callform.py orig.s my.s` (call census by dispatch form: any nonzero form delta = a structural lead; every form equal = the gap is the allocator, not a missing block) | a flagged slot-0 delta: virtual-dtor teardown; a `direct` delta naming `??1...`: devirtualisation; then read around the first side's calls that have no counterpart (`docs/c2/callform.md`) |
| Same instruction count, the draft is shorter/longer in bytes; which side spills | `ncolspill.py run.json --asm orig.s --asm my.s` (whole / split / unallocated candidates with the split cascade, plus per-slot load/store side by side) | `ncolsim.py whatif run.json 'prio:V=N'` on the split cascade's candidates; `docs/c2/ncolor.md` 13 |
| Registers only (same instructions) | `c2trace.py regmap` (which variable wants which register) | `rasim want SNAP regmap.txt` for the source edits that fix them |
| Two values in swapped callee-saved registers | `c2trace.py regs --why A,B` (priority per block) | `rasim need SNAP 'A>B'` or `reg:A=esi` |
| eax/ecx/edx choices (scratch temporaries) | `c2trace.py scratch --why` | `rasim scratch SSNAP drop:N` / `ins:N`; several `want:` at once: the joint edit set is printed first |
| A variable missing from the `regs` table | its "not in the table" line (volatile, address-taken, propagated away, spilled, left without a register) | the phase named there |
| eax/ecx/edx a step off in many later switch cases | `c2trace.py scratch --phase orig.s` (phase per case, first divergence) | its scan: the one inserted/removed pick that re-aligns most cases |
| x87 compares: `fxch`, the other operand loaded first, an inverted branch; a float stored and reloaded where the original keeps it on the stack | `icount.py` (its `flags:` line names a missing `/fp:fast`) | `rwsweep --families cmp` (`b > a`, `!(a >= b)` for `a < b`) |
| x87 operand order, commutative operand order | `symkeys.py sites` (each row's `K` is `swap FUNC K`'s number) | `symkeys.py levers` for natural edits that move a key; `levers --site L:A>B ...` for several sites at once |
| A load reused in a register where the original reloads it (or the reverse), `op [m], y` against load/op/store | `loadcse.py` (each read: reused or reloaded and the rule; each store: RMW formed or why not) | docs/c2/loadcse.md §4 constructs; `rwsweep --families unalias` |
| Instruction order (loads, stores, cmp placement) | `c2sched.py` (scheduler decisions) | `c2trace.py il --diff` between passes |
| Instruction order inside one scheduling region (a load issued after a store, a reload first) | `schedwant.py SRC --func F --asm-vs orig.s` (the original's order per region, replayed; the DAG changes that give it: `unalias:X`, `alias:X`, `cut:X>Y`, `ns:X+1`) | `unalias` of a copy's loads: copy from the parameters, not an address-taken local (Spore 00598db0); `alias` of a store: a non-literal index or a member's inlined constructor pins earlier stores (sched.md rule 4a) |
| Operand order that `symkeys levers` cannot move (SU or count decides) | `sulever.py SRC --func F --site 'LINE:A>B'` (which weight component decides, what each operand needs, regrouping) | `--spell 'TEXT' --asm-vs orig.s` compiles the catalogue spellings (`(*(unsigned*)&lo & 0xff)`: SU1, same code; Spore 0068c6d0) |
| An aggregate local whose fields sit elsewhere (displacements of one local off, `slots --orig` votes split) | `framefields.py SRC --func F --orig orig.s` (per element: our field offsets against the original's, extent, order-only differences) | a key in front: the original passes `pair<key, value>` (Spore 00e2c840) |
| Reloads after a loop in the wrong order | `rasim check SNAP --predict` (split-piece numbering) | regalloc.md 3.6.9: first-mention order, dead mentions |
| A function that calls others with addresses of its locals | `calleesum.py EXE --caller VA` | `calleesum.py EXE CALLEE_VA --proto '...'` generates the stub body |
| Anything, when you have no idea | `rwsweep.py` over the function (mechanical rewrites, each compiled and scored) | `tsweep.py` with `{{a<|>b}}` alternatives you write |
| Code inside an EH frame (C++ destructors, try) | `helpersweep.py` (reference bindings in inline helpers) | |
| An alignment pad (`npad`, `lea esp,[esp]`, `mov edi,edi`) before a loop label on one side only | `c2trace.py loopheads SRC --func F --orig orig.s` (per loop head: the loop-head flag's history, AlignmentWins' numbers; per pad difference: OFFSET (the code before the loop differs) or FLAG (the original's label had no flag)) | `--search`: loop spellings (also of an inline helper on that line) compiled and traced; docs/c2/layout.md 6a.1 (every natural loop is flagged; 14.00/15.00 x87 loops lose it to an airlock block) |
| A store the original keeps and ours drops as dead | `realize.py edit SRC --func F keep:VAR[@LINE] --asm-vs orig.s` (names the pass that removed it from the IL, then compiles opt.md 6's constructs) | docs/c2/realize.md 2.11: none is code-neutral; each says which use or scope the original's source had |
| A tail shared in one and duplicated in the other (switch cases, if/else arms) | `c2trace.py merges` (each jump pair: merged, or the first difference: call target, register, size) | il_fg.md §7.5: twins called by two symbols, scratch rotation, which copy survives; whether that one choice is the whole difference: `c2force.py ... --force tailmerge:L<a>,L<b>=on\|off` (or `codemotion`, `--derive flow`) |
| Stack offsets differ (`_x$`/`$T`/`tv` slots in other places, same code) | `c2trace.py slots SRC --func F --orig orig.s` (colours, visiting order, every colour refused and why; ours against the original's slots) | `--search` (single edits: uses, visiting position, a conflict) and `c2slots.py what SNAP uses:X=N` to try one; rules: docs/c2/slots.md |
| The original's slots are known and you want the edit that gives them (A should share B's slot, the frame should be N bytes) | `slotwant.py SRC --func F --image EXE --va VA --want with:A,B --depth 3 -- FLAGS` (why each join fails, then scope / share / size levers, each compiled) | name the few wants that matter: wants derived on big functions are noisy; a size lever is a type hypothesis, check it against what the code writes |
| No source yet: a first draft of a function from the binary | `il2c_lift.py lift EXE VA --size N --c2 BUILD` (C++ that may recompile byte-identical; `--partial` / `--outline` for big ones) | names and types are placeholders; use the draft's shape (one base pointer, which copies, block order) for the real source |
| A lifted draft that compiles to almost the original's bytes (registers, copies, instruction order) | `l2c_search.py CORPUS VA` (every semantics-keeping rewrite compiled, the closest kept, `--rounds N`) | a DIFF only the search produced is a lead, not a lift; a MATCH is the original |
| A call inlined in yours and called in the original, or the reverse (cl 13.10) | `c2inline.py SRC --func F --callee C -- FLAGS` (the cost model per site: size, c, d, loop share, block weight, v, the deciding test) | inline.md rule 3: v < 74 inlines; a site the model never reached (no numbers) may be a callee not compiled yet when its caller was, so try the definition order |
| The same for an x64 binary (cl 17.00) | `lift2il64.py check VA --binary EXE` (needs `C2_CL64`); `tidycheck64.py one` for a readable version that still matches | docs/c2/lift2il64.md |
| An Xbox 360 game (PowerPC, XDK 9328: `x360img.py info` says build 8153) | `x360img.py pe GAME.xex OUT.pe`, then `x360check.py OUT.pe VA SIZE f.cpp`; `C2_BUILD=xbox360` for `il`, `regs`, `rasim`, `c2sched.py`, `symkeys.py` | docs/c2/port-x360.md (no lifter for PowerPC; `scratch`, `slots` not ported) |
| /GL + /LTCG code | `c2ltcg.py` (links an LTCG probe and gives the other tools its listing: `c2ltcg.py regmap`, `c2ltcg.py tsweep`) | `ltcgstub.py callees EXE VA` (each callee's kill set, read from the original), `ltcgstub.py stubs` (/GL stubs that reproduce them), `ltcgstub.py cmp` (the target linked with the stubs, against the original); tracer.md "LTCG builds" |
| A statement that differs from the original's (icount `structure`; you need to know what the original does at that line) | `lift.py SRC --func F --asm-vs orig.s` (the original's code lifted to c2's IL at Lower's entry and compared with ours through our own code: `line 280 ours st, original rmw.or` = the original ORs). icount prints the same under its runs | docs/c2/lift.md; trust it where the self-check (our own code lifted back) is 80% or more |
| x64 (cl 17.00, VS2012 Update 4/5 x86_amd64): set up the compiler | `c2stage_vs2012.py ROOT` (ROOT: the unpacked VS2012 ISOs) then `c2build.py setup --c2 17.00`; every tool takes `--c2 17.00` | docs/c2/port-1700.md: what is ported; the x64 back end is a different allocator, scheduler and frame packer |
| x64: which register did each value get, and why | `c2ncol.py SRC --func F [--why] --c2 17.00` (candidates in priority order, the register per region; `--why`: the priority formula per block) | docs/c2/ncolor.md: NColor is not x86's Color; priority = appearances weighted by free registers per block |
| x64: what source change would give variable V register R | `c2ncol.py SRC --export run.json` once, then `ncolsim.py whatif run.json --func F +app:V:B:N / -app:V:B:N / prio:V=P` | docs/c2/ncolor.md 9: about 95-97% of choices as traced; ties go to the lower lifetime index |
| x64: why are instructions in this order | `c2sched17.py SRC --func F [--ready] --c2 17.00` (issue cycle, static priority fields, pairing bonus, unit); `--check` replays the K8 model | docs/c2/sched17.md: 98% of regions exact; macro-fusible compares are held until just before their jcc |
| The instructions are right but registers, eax/ecx/edx picks, stack slots or issue order still differ, and the source-edit searches above found nothing | `c2force.py SRC --func F --asm-vs orig.s --write-directives F.c2force --minimize -- FLAGS` (x64: `--c2 17.00 --image EXE --va VA --size N`): retail's choices derived and forced in a patched c2; `bytes: MATCH` / `bdiff 0` means those choices are the only difference | the section "c2force" below: record the function as *equivalent* (source + directive file), never as a match; each directive is a target for rasim / schedwant / realize |
| Is a non-matching draft equivalent to the original, or does it differ (and where)? Rank candidates by whether they are right before how close their bytes are | `judge.py SRC --func F --asm-vs orig.s -- FLAGS` (both codes executed symbolically, block by block: registers, frame slots, instruction selection, independent order and branch sense factored out; stores, calls, branch conditions and the returned value compared). Batches: `judge.py export` here, `judge.py run` anywhere (standard library only) | docs/c2/judge.md: EQUIVALENT is sound up to the instruction model and the symbol pairings it reports as assumed; MISMATCH names the first differing effect, confirm with an emulator; frames whose locals' addresses escape give false MISMATCHes |
| You have the IL you want (a function's IL at Lower's entry) and need C++ that compiles to it | `il2c.py emit SRC --func F -- FLAGS` (the IL written back as C++: one statement per tuple, structured control flow, calls by undecorated name; needs llvm-undname) | docs/c2/il2c.md: what round-trips (70% of the compiled sample byte for byte) and what the tuples do not carry (alias classes, 15.00 unrolling) |
| A model answer (`ref:V:B`, `extend:V:B`, `P:B:+1`, `add:frame@V:n`) you cannot spell in C++ | `realize.py edit SRC --func F EDIT` (each catalogued construct applied at the block's source lines, compiled, checked) | `realize.py --from-rasim auto SRC --func F --asm-vs orig.s` runs regmap, `rasim want` and the rewrites until one matches; catalogue: docs/c2/realize.md |
| A model answer realize has no construct for (`drop:N`, `uses:X=N`, `conf-:A,B`, `pref:V:REG`, `before:A:B`, `sched:A>B`, a key count) | `effectmine.py mine SRC --func F --want EFFECT --asm-vs orig.s` (generic mutations of the function and its unit, each compiled traced, every model's effect recorded in a database) | `effectmine.py table`: per mutation class, how often it produced each effect elsewhere; docs/c2/effectmine.md |

`SNAP` comes from `c2trace.py regs SRC --func F --export snap.json -- FLAGS`; `SSNAP` from `c2trace.py scratch ...
--export s.json`. `rasim` is `tools/c2rs/target/release/rasim`.

## c2force: when the choices are the only difference

`tools/c2force.py` (docs/c2/c2force.md) compiles with a patched c2 that takes c2's register, slot, scratch-pick and
issue-order choices from a directive file and applies each one only where c2's own legality test allows it (a
refused directive keeps c2's pick). If the forced code is the original's, the source is right and only those choices
differ. **A forced build is never a byte-exact match.** Projects that accept it record the function as
*c2force-equivalent*: the source, the directive file, and a check that re-runs the forced compile against the
original. Results so far: Spore (15.00) 15 functions, the x64 game (17.00) 57, Mount & Blade (13.10.3052) 5.

**Caveat: a forced match can hide a missing return value.** A forced pick also fills registers our source leaves
dead. If our function is `void` and a `scratch ... eax` or `reg VAR eax` line leaves a value in eax at the `ret`, the
bytes equal a retail that returns that value while our source drops it (Spore 0x00ebbd70: retail returns `o`; with
`return o` stock cl produces the forced code). c2force checks this on every forced compile: such a row prints
`# REVIEW: retail returns a value in eax; our source returns void` and ends `# verdict: REVIEW (exit 7)`, never
MATCH (exit 0). Do not record a REVIEW row as equivalent: read retail's callers (do they use eax after the call?),
then add the return value to the source, or show the value is a dead temporary. The same holds for edx:eax beside a
32-bit return, and for rax / xmm0 on x64. A `# NOTE:` about eax (stock cl leaves the same value there) does not
change the verdict.

**The same at a call: a forced match can hide a missing register argument.** If our source declares a callee with
fewer register arguments than retail's (a free function where retail calls a method, a `__fastcall` missing its
second parameter), a forced pick can leave a value in ecx / edx (x64 rcx, rdx, r8, r9, xmm0..3) at the call: the
bytes match, retail's callee reads it, ours takes nothing. c2force reads which registers each of our calls passes
from c2's IL and checks the registers it does not: such a row prints `# REVIEW: retail's call may pass a value in
ecx; our source's callee takes nothing there` and ends `# verdict: REVIEW (exit 7)`. Read retail's callee (does it
read the register before writing it?) and declare it so in the source, or show the value is a dead temporary. A
`# NOTE:` (stock cl leaves the same value there, or edx at a call to a `__thiscall` member, which retail reads only if
its callee is a `__fastcall` method) does not change the verdict.

Directives (`C2FORCE` file; `--force KIND:...` on the command line):

    reg     FUNC VAR[#k] REG        # x86 Color / x64 NColor: VAR's register (regs / c2ncol row name; x64: also a
                                    # partial cover where c2's own pick is NColBestCoverage's). VAR alone
                                    # hits every web of that name; #k picks one (the k-th coloured web or piece)
                                    # x86: a constant kept in a register is k<value> (k0, k-1, k1: the zero,
                                    # minus one, one; regs shows `imm0 ... = 0 (const, 4 bytes) k0`)
    scratch FUNC tN[#k] REG [keep]  # x86 RegAssign's eax/ecx/edx pick for temp tN (keep: leave the rotation cursor)
    slot    FUNC VAR OFF            # frame element VAR at OFF, inside the frame c2 already built (x64: OFF pI =
                                    # parameter home I, or a packed local offset); all slot lines of a function are
                                    # one layout, so two live elements can trade slots
    sswap   FUNC A B                # x86: A and B trade slots (the two slot lines, checked as one layout)
    spill   FUNC VAR[#k]            # x86: VAR stays in memory (every use reads its home): Color's own path for a
                                    # value not worth a register; a value the original keeps in a register only part
                                    # of the time is a split, which this does not choose
    unspill FUNC VAR[#k]            # x86: the other way: a web Color spilled or deferred for a benefit <= 0 (regs
                                    # `spill/defer`; a constant's: each use an immediate) gets the least positive
                                    # benefit and is coloured (`unspill FUNC k0`: the zero loaded once, `xor ebx, ebx`)
    prio    FUNC VAR[#k] MODE       # x86 Color's pop order: MODE first | last | before:OTHER | after:OTHER | N. The
                                    # order two webs wanting one register get it in; usually one prio line explains
                                    # two reg lines (kind prio, in the default under its guard, tries `prio V before:C` for `reg V R`, C the
                                    # web that took R). Splits follow from the order (no directive of their own)
    riscify FUNC K REG|none         # cl 13.10: Riscify's K-th GetReg call (the R rows of `c2trace.py scratch`) gives
                                    # the split-off load REG, or no split; refused reserved / busy / byte / reset
    order   FUNC R L1 < L2 [< ..]   # x86 region R: these DAG nodes (lex numbers) issue in this order where the DAG allows
                                    # (x87 nodes too: c2's FP stack order and SchmdBadForFPSch are re-checked)
    hold    FUNC R L1 < L2 [< ..]   # x86: `order` that also holds back: while an earlier node is not ready, a later
                                    # one waits and c2 issues another ready node (a real DAG edge is still refused)
    swap    FUNC K                  # x86: the K-th commutative operand sort (OptLeftWeightTree; add, mul, and, or,
                                    # xor, ==, !=, x87 too) the other way round; a float chain of 3+ is refused `assoc`;
                                    # an add folded into an address: which register is the SIB base. K is printed on
                                    # every row of `symkeys.py sites` / `events` and opsites (`K 311 ...`)
    fpreg   FUNC VAR[#k] st|mem     # x87: keep the float value VAR on the stack (st: popped first, kept if c2's own
                                    # tests pass: 13.10 FPColor's colourability, 14.00 / 15.00 Color's class 1 with
                                    # its 8-slot split counter and call kills) or drop it to memory (mem); a struct
                                    # local's field is VAR+OFF (`t+4`: its regs row is an unnamed local<key>); #k as
                                    # for reg
    corder  FUNC A < B [< ..]       # frame: the colours (slots) of elements A, B in this address order, in the
                                    # positions they hold (when slot lines are refused overlap / noslot as a group;
                                    # x64: local colours only, a frame size change is refused `frame`)
    cwidth  FUNC VAR N              # frame: VAR's colour aligned to N, its size rounded up to N (13.10: a 1-byte
                                    # colour at +3 of its dword where the original has +0; x64: a char's colour)
    csplit  FUNC VAR                # x86: VAR gets a colour (frame slot) of its own instead of the one c2 put it
                                    # in: one more frame element of VAR's size (an element the original keeps apart)
    cjoin   FUNC A B                # x86: A and B share one colour (one element fewer), when c2's own test passes
                                    # (not live at once, size within 2x); refused `conflict` / `size` otherwise
    pad     FUNC OFF N              # TEST ONLY: an N-byte hole below frame offset OFF, to test a reading of the
                                    # original's frame. Never an equivalent: counted `test-only pad`, exit status 3
    tailmerge  FUNC L<a>,L<b>[#k] on|off   # x86 cross-block placement (after allocation; SITE = the jumps' source lines
    codemotion FUNC L<a>[#k] on|off        # relative to the function, as `c2trace.py merges` prints l<n>): a common
    blockmove  FUNC L<a>[#k] off           # tail of two jumps merged or kept (the 20-byte size rule either way), a
    headmerge  FUNC L<a>[,L<b>][#k] off    # small join copied over a jmp or not (FgCodeMotion), a block not pulled to
    ftail      FUNC L<a>[#k] off           # its jump, a head / fall-through tail merge or a cross jump not made.
    crossjump  FUNC L<a>[#k] off           # `flowlog FUNC` lists every site; `--derive ...,flow` tries the flips
                                           # (nearest the differing code first; --flow-cap N, --flow-time SEC). No
                                           # `on` for headmerge / crossjump / ftail / blockmove: they have no size
                                           # rule, so a site they skipped has code that differs (refused; `c2trace.py
                                           # merges SRC --func F --pairs` says per site which test failed)
    inline  FUNC CALLEE[#k] yes|no  # 13.10, 14.00, 15.00, 17.00 x64: the inliner's choice at one call site, before
                                    # Globopt. no: the call stays a call (always legal, __forceinline too); yes:
                                    # only the cost model is overridden, and a site c2 stops for another reason is
                                    # refused with it (not a candidate, depth, il-path, later: _alloca, frame size;
                                    # 17.00 also budget: the caller's IL past c2's inlining budget).
                                    # #k counts the callee's sites with the same enclosing chain; a site inside
                                    # inlined copies is A#i/B#j/CALLEE#k. `inlinelog FUNC` (--force inlinelog:)
                                    # lists every site as a line names it. Every other kind is named on the compile
                                    # these lines give: the derive does inline first (kind `inline`, default)

Workflow:

1. Use it last, on a draft whose instruction count and shape already match (icount, aligned diff with registers
   masked). It cannot fix a missing instruction, a different block, a frame size or an instruction choice. One shape
   difference it can force: a call the original makes where ours inlines the callee, or the reverse (`inline`; the
   default derive tries it first, `# inline derive against ...`, and `c2inline.py` says why c2 chose as it did).
2. Derive, minimize and write the file in one run, with the original's listing and the row's own flags:
   `uv run tools/c2force.py --c2 BUILD SRC --func DECORATED --asm-vs orig.s --write-directives F.c2force --minimize
   --keep K -- FLAGS`. x64: `--c2 17.00 --image GAME.exe --va 0xVA --size N` instead of `--asm-vs` (no `--minimize`
   on x64; its files are 1 to 6 lines). Pass the full decorated name for long C++ names.
3. Read the report: every directive `applied` or `same`; `bytes: MATCH` (x64) or `forced bdiff 0` (x86) and the last
   line `# verdict: MATCH (exit 0)` (exit 7, REVIEW: the caveats above; 4 not eligible: the calls or branches differ,
   nothing derived; 5 stuck; `--json FILE` writes the verdict, residual class and counts for a script); on x64
   no `NOT SAVED`, no `UNDONE later ... NColPostspill`, no `HIGH-BYTE CONFLICT`. x64 slot lines are
   `slot FUNC VAR pI` (parameter home I) or `slot FUNC VAR N` (a packed local offset: the listing's `name$` minus the
   argument area); the derive tries them after the registers, on the register-forced compile, and `# frame check:
   the saves moved` is c2's own follow-up, not a problem. Directives that were refused or not
   reached are left out of the file, kept as `# REFUSED: LINE` / `# NOT REACHED: LINE` comments followed by why
   (`#   refused A<B: not-ready ...` and, for an order chain, the dagdiff's `BLOCKS cut:X>Y` edges). A line applied only
   in part (an order chain with a refused pair, a PARTLY fpreg / spill) is left out or cut to the part that applied
   (match or not), each re-verified to give the forced code (`# trimmed ...`), and the kept set is compiled once more
   (`re-verified (one compile)`), so a replay reproduces the forced bytes and a check that requires every line
   applied passes; a line that cannot be trimmed stays with a `# WARNING: kept a directive applied in part`.
   Progress goes to stderr, one line per phase (`c2force: [94.9 s] check 1: ... (7 compile(s), 1 cached)`). Under a
   shell timeout pass `--budget SEC` (about 20 s under the timeout: no kind starts past it, the forced compile and
   the file still come, with `# budget: ... not done: ...` naming what was skipped); `--jobs N` (default 2) compiles
   independent trials at once, `--jobs 1` on a host whose cores are all busy.
4. Not a match yet? The derive is one pass and a forced register can move other values:
   - derive again on top of what worked: `--directives F.c2force --derive scratch,order` (a second round);
   - drop the registers: `--derive scratch,order` (Spore 00957710 went from 30 to 103 differing bytes with them);
   - the report's `# WARNING: the derived <kind> directive(s) made the forced code worse` names lines it left out
     (scored by bdiff / rdiff, aligned measures); a mislocated order chain is the usual one. A chain that puts a
     node before a predecessor it waits on in our DAG (`#     not-ready in our DAG: lex A waits on B, C`) is first
     closed over them (`# order chain(s) closed over the DAG predecessors ...`) and dropped only if that is worse;
   - slot lines each refused `overlap` by the element in the wanted slot: the derive adds that element's partner
     line (the two trade slots, `(pair: ...)`); by hand, `sswap FUNC A B`;
   - the original keeps a value in memory where ours has a register (`mov ecx, [esp+N]` against `mov ecx, edi`):
     the derive searches `spill` lines (kind `spill`, last);
   - an `order` refused `not-ready`: the report prints that region's `schedwant --dagdiff` under the chain (the
     edges that block the original's order, `cut:X>Y`, memory edges first, and whether cutting them gives it);
   - two webs of one name (two scopes, a split): `reg VAR REG` moves them all, `VAR#k` one; the derive writes `#k`
     itself, a hand-written line needs it (M&B 0x4c25e0 `reg a#2 edx`: aligned 21 -> 10). Constants: `k0` is every
     web of the zero (`imm0` every constant); when the zero's webs want different registers, the derive tries
     `k0#k REG` per colouring (`# k0 web search`; M&B 0x5261e0 `reg k0#1 ebx`: aligned 2052 -> 1781). Any other
     value whose votes are mixed (`skip t1211: mixed votes`) gets the same search (`# t1211 web search`; M&B
     0x5284a0 `reg t1211#1 esi`: aligned 52 -> 4 in round 1);
   - `skip tN -> REG: not a Color web: RewriteAsReal or RegSimpleAssign ... (a destination that takes its source's
     register)`: no directive picks that register; the line names the source it inherits from (`it takes its
     register from t1211, a Color web`), whose `reg` line moves the whole chain;
   - the original keeps a constant in a register where ours has the immediate (`mov byte [esi+0x188], bl` against
     `, 0`) and the regs row is `spill/defer`: `unspill FUNC k0` (kind `unspill`, derived); a `reg k0` line reaches
     only the coloured webs and says how many others were spilled. The reverse (ours holds the zero in a register
     the original gives a variable): `spill FUNC k0` reaches coloured constant webs too, but usually what is missing
     is the variable: a member re-read after calls (`cmp [esi+N], 3`) where the original keeps a local copy in that
     register (`int mode = kind;`: a source spelling; then `reg FUNC mode REG`, M&B 0x4b7460);
   - `spill VAR#k` / `unspill VAR#k` count regs rows (pop order); `not reached: k0 has 1 web(s) in the regs report,
     not #2; SpillObvious looked at 2 web(s)`: the extra web was cut before its pop and only plain `spill k0` names it;
   - the original has one frame element more or fewer (frame 4 bytes larger with two elements apart that share in
     ours, or the reverse): `csplit` / `cjoin` (kind `colour`: `# colour membership search`). A `cjoin` refused
     `conflict` or `size` means the original's liveness or sizes differ (a source question: slotwant). A slot skip
     `their bytes overlap at different offsets` is never a cjoin: the original's lower element is smaller (M&B
     0x51a420: `vector4 pt` where the original's is an 8-byte pair; slotwant's model says `size:_pt$=8`);
   - `# pad/alignment difference at +X`: a loop or label pad one side has (npad); no directive changes it;
   - a tail shared on one side and duplicated on the other, a join copied or not, a block pulled up to its jump:
     `--derive ...,flow` (not in the default set) lists the flow sites (`flowlog`) and tries each flip on top of the
     rest, one forced compile each, nearest the differing code first (c2force.md "Flow"); a kept flip that moves
     the scheduling regions renames the given `order` / `hold` chains to its regions (or drops them for the order
     derive to redo), so a second round's chains name the compile they run on;
   - an `order` chain refused `not-ready` whose node waits on a predecessor c2 has not issued: `hold` (same syntax);
     the derive tries it when the chain closed over our DAG is worse, and for every pair refused not-ready whose
     blocking nodes do not wait on the later node (`# hold lines for the refused pairs: ... kept`; `no hold line:
     every blocking node waits on the later node through our DAG` means a real edge: schedwant's `cut:X>Y`);
   - `skip VAR: mixed votes (...)`: the line names which coloured web wants which register (`#1,#2 (eax) wants
     esi`); `reg FUNC VAR#k REG` moves one web, and the derive's web search tries them; one web with mixed votes is a
     split (`c2trace.py regs --why`, `rasim want`);
   - `skip VAR -> ebp: the original uses ebp as its frame pointer`: a frame-kind difference (alloca, an aligned
     stack, __try / setjmp, inline asm, /Oy-), not a register; `reg ... ebp` refused `reserved` or not reached says
     when ebp is our frame pointer;
   - `reg tN` not reached, `temp names are per source and per compile`: the file was derived on another source or
     round; derive again (the line lists the nearest temps that have a web);
   - `difference is outside these choices` / `still N from the original`: the lines under it name what is left
     (frame size, frame kind, instructions on one side, block layout, issue order, register reads, displacements,
     pads), each with the tool from the table below;
   - write directives by hand from `c2sched.py --log K/sched/c2trace.log --all` (region, lex, temps) and
     `c2trace.py scratch`; the derive misses pairs that no chain names (Spore 00bff010 needed `order 0 12 < 13` added).
5. Try to remove each directive with a real source edit before recording: `schedwant` levers for `order` (a store
   pinned through a pointer, `{ int* q = (int*)(p + off); *q = v; }`, gave 4 Spore stock matches), `rasim want` /
   `realize --from-rasim auto` for `reg`, `realize --c2 17.00 --from-ncol --want-regs VAR=REG` on x64 (plain
   variable names: `ptr`, not `ptr$1`; found 1 real match in 58). Readable source often removes directives too:
   returning a struct by value instead of filling an out pointer, a named result struct, a literal instead of a
   global load (Spore: 2 of 15 became stock matches when rewritten readably).
6. Replay with `--directives F.c2force` (what a project check runs). The directive names (temps, region and lex
   numbers) belong to this exact source: any edit to the function can make them stale, so derive again after
   editing and keep the file next to the source.

What it cannot force, and the tool for the source fix instead (the tools explain the difference; the edit is
yours, and none of them is guaranteed to find one):

| cannot force | use instead |
|---|---|
| an `order` refused `not-ready` (a dependence edge, usually a memory alias the original's source did not have; `hold` covers a node that waits only on a predecessor not issued yet, and reports `it waits on this node through the DAG` otherwise) | `schedwant.py ... --dagdiff` names the edge; `schedwant` levers `unalias:X` / `alias:X` / `cut:X>Y` say which source change removes it. Every M&B not-ready left (0x479980, 0x479e20, 0x4b7460, 0x492530, 0x4832b0) is such an edge |
| an instruction the original holds back while it is the only ready one (c2 never leaves a cycle idle) | `schedwant.py SRC --func F --asm-vs orig.s`: a different dependence, or an earlier instruction count, made the original's ready set differ; if it finds nothing (x87 regions often), compare counts with `icount` |
| an instruction in another basic block decided before allocation: a test range analysis folds, a value hoisted or sunk across a branch, loop strength reduction (two induction pointers or one), jump threading, the early tail duplication, the block order (DFS successor order) | `c2trace.py il --diff` for the pass that moved it; rules in docs/c2/layout.md, il_fg.md sections 1-6. The post-allocation choices are forceable: `tailmerge`, `codemotion`, `blockmove`, `headmerge`, `ftail`, `crossjump` (c2force.md "Flow"; `c2trace.py merges` says why a pair merged or not). A cross jump or head merge c2 did not make is not one of them: no size rule decides it, `merges --pairs` names the shape test that failed (M&B 0x4c25e0: `different destinations`, a store the original's source made before the `if`). FgEarlyTailDup only copies the 1-2 instruction block before the exit (c2force.md "Mount & Blade F18") |
| x87 reversed forms (`fsub` / `fsubr`, `fdiv` / `fdivr`, an inverted compare: c2 never chooses between them); an x87 value kept across a call that kills the stack (`fpreg st` keeps its pieces, never the call's store and reload) | the source's operand order and temporaries (docs/c2/x87.md); a callee that pushes no x87 value (x87.md 12.2); x87 issue order, commutative operand order and stack-or-memory are forceable (`order`, `swap`, `fpreg`, the last on 13.10, 14.00 and 15.00) |
| which operand a two-address op overwrites (`x = x op y` is `op x, y` whatever the sort); a SIB order the derive cannot read: a scaled index (`[p + i*4]`: codegen's), an address of three or more registers' sum, a line whose folded adds and addresses do not pair, an add whose result reaches the address through a copy (M&B 0x4caa40 `swap 844`: give it by hand; an add folded straight into its address is `swap`, derived) | the source's operand order (`a + b` vs `b + a`, `x ^= y` vs `y ^= x`) |
| an add materialised before its first use (`lea esi, [edx+eax]; mov eax, [esi+0x30]`) against folded into it (`mov eax, [esi+edx+0x30]; add esi, edx`, 13.10; opsites says `gone`): the pointer is a single-use temp copied into a local (SubsumePseudos merges it into the index's register, legality tests only), then the scheduler breaks the add's dependence (`order` keeps the use after the add, but the add stays two-address) | the source: read the address once more as an expression (`if ((troops[ids[j]].flags30 & 0x10) != 0)` with the pointer kept for the rest), so the optimiser numbers it as a value of its own that the add defines directly (`lea`). M&B 0x5181c0: 0 / 0 with that one edit; c2force.md "Mount & Blade F17" |
| a store the original keeps and ours drops as dead, or the reverse (c2force never adds or removes an instruction) | `realize.py edit SRC --func F keep:VAR[@LINE] --asm-vs orig.s`: names the pass that removed it (GdfRemoveDeadStores, a copy propagation, or code generation) and compiles opt.md section 6's constructs (an address-taken local before a later call, a destructible local still in scope, a store through a pointer in its own block, volatile, a later use); docs/c2/realize.md 2.11. The reverse (ours keeps one): the same rules, usually an address that escapes in ours and not in the original (callee summaries: `calleesum.py`) |
| an alignment pad (`npad`) one side has before a loop label | `c2trace.py loopheads SRC --func F --orig orig.s` (C2FORCE=directives for the forced build): OFFSET (the original's head lies where the rule does not pad: the code before the loop differs) or FLAG (the original's label had no loop-head flag), with the flag's history; `--search` respells the loop. docs/c2/layout.md 6a, 6a.1. `pad` only tests a frame reading, never a code pad |
| copy-propagated base registers | `c2trace.py il --diff` between passes; often a named local vs a re-read |
| 13.10's Riscify registers | `rasim` / `realize --from-rasim auto` |
| a frame element c2 never made (an extra temp, a dead store's slot) or a different conflict set: `cjoin` refused `conflict` / `size`, a slot that needs bytes no colour has (`noslot`); elements c2 made and only coloured differently are `csplit` / `cjoin`, the order or width of whole colours `corder` / `cwidth`; `pad` only tests whether unnamed bytes explain it, never as an equivalent | `slotwant.py ... --want` (scope, share and size levers) |
| an address-taken struct's fields loaded before a loop in the original and inside it in ours (no regs row, no `spill/defer`: Globregs made no web, because a call or store kills the aliased fields over the loop in ours; M&B 0x40dc50 `_Tmp`) | `c2trace.py il --at @FoldTooCheapDefs@8` (memory operands at Color's entry = no web); find what kills them (calls reaching the struct's address, `calleesum.py`); c2force.md "Mount & Blade F17" |
| a value the original keeps in a register in one stretch and in memory in another (a split, not a spill) | `regs` / `rasim want` for the split points (register pressure, calls in the range) |
| x64: partial register covers; where c2 puts a callee-saved save in the homes (it follows which homes the locals and parameter uses leave free; a slot move that changes the frame's size or saved set is refused `frame`) | `realize --c2 17.00 --from-ncol`; for saves, the locals and parameter uses that decide which homes are free |

Pitfalls: run c2force from the c2scope directory with absolute paths; write directive files from Python or a quoted
heredoc (`$S5`, `?$vector@` lose their `$` in a shell); take flags from the function's row (one x64 row needed
`/fp:fast`); judge a match with the project's own comparator as well (c2force's listing diff stops at 40 lines and
counts padding).

## Workflow for one function

1. Get the instructions right first: block order, instruction choice and frame size. The rules are in
   `docs/c2/frontend_il.md` (spellings that are identical after the front end, so not worth trying),
   `opt.md`, `isel.md`, `layout.md`, `frame.md`.
2. Check the translation unit, not just the function: callees with bodies in the same unit change the caller's
   allocation (`docs/c2/callee.md`), and so do declarations such as `__declspec(noalias)`.
3. Then registers: `regmap` -> `rasim want` -> apply the cheapest edit -> one compile to confirm.
4. Then scratch picks, operand order and instruction order, with the tools above.
   If only those choices are left and no source edit is found, `c2force.py` tells you whether they are the whole
   difference (section above).
5. If the model names an edit nobody can write in C++, run `rwsweep` with all families before concluding the
   original used something unusual. Record what was ruled out; it is the most useful thing for the next agent.

## Rewrites that are known to matter with identical final code

From `docs/c2/frontend.md`, `immcand.md`, `symkeys.md` and `x87.md`; each is an `rwsweep` family where noted.

- A same-unit callee that only reads through a pointer parameter (`calleesum`).
- `delete p; p = 0;` inside or outside `if (p)` (`--families guard`).
- Redundant parentheses on float expressions (`--families paren`).
- A class temporary in a folded `&&`/`||` arm leaves a zeroing store to a hidden flag (frontend_il.md addendum).
- A narrow constant stored through the other signedness stops sharing a constant candidate (`--families const`).
- A dead mention (`(void)y;`) or first-mention order changes record numbers and reload order.
- An unused local *with* an initialiser costs one symbol key; one without costs none.
- A copy made before a variable is next modified (`int k = n;` then the loop counts `k`; an inline helper that
  walks its by-value parameter) is two more references to `n` and one more candidate in the block of the copy
  (`realize.py`, construct `copy`; docs/c2/realize.md).
- A statement written at the head of both arms of an if/else instead of before it counts in the arms (it is
  merged back after allocation; construct `headdup`); the same at the tail (`taildup`), also making an `else`.
- `if ((int)V & 1) S; else S;` around an existing statement S: one more reference to V there and none in the
  code, also for `this` and read-only parameters (merged after allocation; 13.10 keeps the test when it reads
  memory). Construct `eqif`; conditions in docs/c2/realize.md §0 rule 8. It is not what the original had, but it
  gives the original's code (Mount & Blade `CharSheet::init_screen`).

## Pitfalls

- Do not compare against a listing from another compiler build or other flags.
- `rdiff` ranks variants in tsweep, rwsweep, helpersweep, realize and effectmine, with `bdiff` as the tie-break.
  It is bdiff up to register and frame-slot choice and the scheduler's moves: one changed instruction can shift
  the allocator's registers for the rest of the function, which bdiff counts on every line and rdiff does not. A
  match is still bdiff 0.
- `bdiff` counts aligned instructions that differ
  as the bytes encode them: registers, displacements, immediates, operand order and size; relocations, call/jump
  targets and padding are masked. `regdiff` is the same count over mnemonics and registers only: it cannot see a
  wrong displacement or immediate (an x87 sum in another order scores 0). A shape-only difference (registers
  masked) of 0 means the code is right and only allocation differs.
- Doc rules carry [C] (seen in code, trace or compile) or [I] (inferred). Re-check an [I] rule with a probe
  before building on it.
- x64 big functions (an 18.7 KB game function, 2026-12-04): `ncolsim.py why` / `whatif` predicted `None` for a value the trace put in r8, so its what-if answers were wrong there: confirm any whatif with `c2ncol` on a real compile. `realize --c2 17.00 --from-ncol --want-regs` ran 25 minutes without leaving its base step: on a function this size, try the edit by hand instead.
- x64 register flips between two values whose NColor priorities are within about 1% (`c2ncol --why`): one more live value in a hot block moves them. A load moved earlier in the statement order (a mask set before the compare it is anded with) gave the game's callee-saved register back and the missing 16-byte frame slot with it (18.7 KB function: 663 -> 481 rows).
- Model coverage gaps:
  - On 13.10, x87 goes through a separate pass, FPColor (docs/c2/x87.md section 11). It is modelled:
    `rasim check / need 'A>B'` and `need stack:V`.
  - On 14.00 and 15.00, x87 values are coloured in Color like the integer registers (class 1). Their Color
    decisions are read from the trace, not predicted (`c2force fpreg` forces them: a value popped first or
    spilled). The mapping onto the x87 stack afterwards is modelled
    (docs/c2/x87.md section 12: `rasim check --predict`, `need stack:V`): which calls kill the stack, fxch,
    pops, fldz and airlocks.
  - Split points made between rounds are still read from the trace.
  - Reference costs of split pieces are checked on all four builds; on 13.10 one tied-destination cost rule still
    misses (regalloc.md 3.6.11).
