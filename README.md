<div align="center">

# c2scope-predictor

**Standalone Rust `f4pred` predictor & MSVC 17.00 x64 diagnostic CLI, forked from and built on [NoahBPeterson/c2scope](https://github.com/NoahBPeterson/c2scope).**

<p>
  <img src="https://img.shields.io/badge/Version-v3%20(Rust)-orange?style=flat-square" alt="Version: v3 (Rust)" />
  <img src="https://img.shields.io/badge/Language-Rust%20%C2%B7%20Python%203-00599C?style=flat-square" alt="Language: Rust · Python 3" />
  <img src="https://img.shields.io/badge/Target-MSVC%2017.00%20x64-5C2D91?style=flat-square" alt="Target: MSVC 17.00 x64" />
  <img src="https://img.shields.io/badge/Upstream-NoahBPeterson%2Fc2scope-2EA44F?style=flat-square" alt="Upstream: NoahBPeterson/c2scope" />
  <img src="https://img.shields.io/badge/License-MIT-0078D6?style=flat-square" alt="License: MIT" />
</p>

[What It Can and Can't Do](#what-it-can-and-cant-do) · [What Is Separate vs. Included](#what-is-separate-vs-included) · [What Is New in v3](#what-is-new-in-v3-f4pred) · [Build & Setup](#build--setup) · [How to Use It](#3-how-to-use-it-on-one-function) · [Using with AI / Coding Agents](#using-with-ai--coding-agents) · [f4pred CLI Reference](#f4pred-cli-reference) · [Upstream c2scope](#upstream-c2scope) · [Made Here vs. c2scope](#made-here-vs-c2scope) · [Credits and License](#credits-and-license)

</div>

> [!IMPORTANT]
> **Use upstream `c2scope` first:** **[NoahBPeterson/c2scope](https://github.com/NoahBPeterson/c2scope)** is the main project and gets updated much more often than this fork. Go there first if you are looking for the active upstream toolset.

> [!WARNING]
> **Experimental research sandbox — treat as experimental / unmaintained.** This fork extends `c2scope` with the standalone Rust predictor/diagnostic CLI ([`predictor/`](predictor/)) focused on `MSVC 17.00 x64` (`cl 17.00.61030`). I plan to run **Claude Fable (max effort)**, **Claude Opus 5.5 (high effort)**, and **Gemini 4 Neon (high effort)** on it periodically against updated versions of `c2scope` to gather missing data, edge cases, and measurements that may help with upstream pull requests — or that upstream `c2scope` or anyone else can freely reuse under MIT, with credit to [DovaSinS](https://github.com/DovaSinS) and [c2scope](https://github.com/NoahBPeterson/c2scope). Treat this repo as **experimental** — **use at your own risk**, as-is, with no warranty (see [LICENSE](LICENSE)).

> [!NOTE]
> **No proprietary code, headers, or binaries bundled:** Neither Microsoft binaries/SDK headers nor third-party game/SDK headers (such as Havok) are included in this repository. Point `F4_MSVC_ROOT` at your own Visual Studio 2012 toolchain and pass `-I` / `--include` for any external headers on your machine.

---

## What It Can and Can't Do

In plain English: think of this tool (`f4pred`) as a **magnifying glass for compiler mismatches**, not an auto-fixer.

### What it CAN do
- **Tell you what kind of problem you have:** Reads your assembly diff and tells you whether you are missing C++ logic/calls or only have swapped registers or operation order.
- **Point to the exact line in your C++ file:** Shows the real `file:line` where the compiler chose a different order than the original binary.
- **Judge an edit you made:** Compares the listing before and after a real edit (`--vs`) and says whether the change only shuffled registers and order ("ripple only": may be the real code) or broke the function's shape ("shape broken": likely not the real code).
- **Explain why registers got swapped or spilled:** Shows which variables competed for registers at a specific diff spot.
- **Work smoothly with AI coding agents:** Includes [AGENTS.md](AGENTS.md) and a copy-paste prompt so an AI agent can run the tool step by step.

### What it CAN'T do
- **Fix wrong C++ logic or missing code:** If your math, branches, or helper functions do not match the original, this tool cannot write the right logic for you.
- **Check game rules or pass/fail a match:** It is not a game checker or rule linter — you still use your own external checker (like `f4check`) as the final judge.
- **Edit your C++ automatically:** It only diagnoses and predicts; you (or your AI agent) still make the C++ edits and recompile to verify.
- **Include Microsoft's compiler or game/SDK headers:** You point it at your own Visual Studio 2012 install and your own header folder.

---

## What Is Separate vs. Included

This repo is organized into **three clear layers** — two live inside this repository, and one lives **separately on your own machine**:

| Layer | Where it lives | What it contains | Status in this repo |
|---|---|---|---|
| **1. Upstream `c2scope`** | `tools/`, `tools/c2rs/` (crates `c2scope`, `core`, `metrics`, `ncolsim`, `pyext`, `rasim`, `sched`, `slots`, `symkeys`, `trace`), `tests/`, `docs/c2/`, `setup.py` | Base compiler hooks, tracers, Python tools, the first Rust engine ([NoahBPeterson/c2scope](https://github.com/NoahBPeterson/c2scope)) | **Included** (fork base) |
| **2. This fork (`c2scope-predictor`)** | `predictor/` (`f4pred`), the x64 Rust port in `tools/c2rs/` (crates `c2force`, `c2trace_dll`, `degoto`, `eh64`, `icount`, `il2c`, `il2c_od`, `judge`, `lift2il`, `lift64`, `loadcse`, `merges`, `realize`, `sweep`, plus x64 additions to the upstream crates), `docs/msvc17-findings.md` | Standalone Rust `f4pred` predictor/diagnostic CLI (`doctor`, `conv`, `predict`, `route`, `order`, `regwhy`, `ripple`, `export`) and the Rust port of the Python tools for cl 17.00 x64 | **Included** (fork addition) |
| **3. External toolchain, headers & checker** | On your local machine (outside this repo) | • **MSVC 2012 / Windows SDK** (`F4_MSVC_ROOT`)<br>• **Game / shared / SDK headers** (`--include DIR` / `-I DIR`)<br>• **External checker / judge** (e.g. `f4check` or your own binary diff tool) | **Separate — NOT included** |

- **`f4pred` has no built-in game checker or rule linter:** Your external checker compiles and produces the `.full` diff; `f4pred` inspects that diff and traces your `.cpp` to diagnose register/operand mismatches.
- **Standalone tool:** Nothing in `predictor/` hardcodes game addresses or project rules. To find default headers and the MSVC 2012 copy it walks up from your source file looking for a folder that holds `f4check/` and `tools/vs2012/`; pass `--include DIR` and set `F4_MSVC_ROOT` to use your own instead.

---

## What Is New in v3 (`f4pred`)

- **v3:** the c2scope Python tools are ported to Rust for cl 17.00 x64 (`c2scope <tool>`; x86-only paths say "not ported"). `doctor` and `route --vs` label an edit "shape broken" or "ripple only"; `ripple` checks a real variant's sort flips; `doctor` adds facts on table reads and switches, constant folding and inline-copy stack sharing. Removed: `predict eval` / `serve` / `search` (they scored made-up padding edits, not real code). Caches are keyed on the source and its headers.
- **v2:** the standalone C++17 `conv.cpp` / `predict.cpp` prototype was replaced by the **`f4pred`** Rust binary in [`predictor/`](predictor/), linked directly against `c2scope`'s Rust crates (`tools/c2rs/crates/*`).

### What `f4pred` can do

1. **Trace & Export Symbol Keys (`export`, `conv`)**
   - Hooks MSVC `c2.dll` (`17.00` by default) to capture symbol/key allocation events, pass-2 commutative sorts, IL selects, and SSE intrinsic operand-order events into a compact `.pk` model.
   - **0-mismatch select & SSE alignment:** Separates float (`orps`) vs. integer (`por`/`pand`) streams and `tree=1` (`pshufd`/`shufps` operands) vs. `tree=0` same-line selects so reordered selects align accurately.
   - **Unified diff inputs (`--full` / `--game-full`):** Accepts `--full DIFF.full` directly when building `.pk` models and resolving game operand orders.
   - **Function-relative `file:line (+Lrel)` resolution:** Maps MSVC `c2` function-relative IL line numbers (`+L45`) back to the exact source file and line number (`file.cpp:585 (+L45)`), skipping forward declarations.

2. **Check Operand Orders (`predict check`)**
   - **`check`**: Verifies the `.pk` model against the compiled listing and compares selects, integer sorts, copy counts, and SSE intrinsic operand orders against the target binary (`--verbose` prints mismatches with exact `file:line (+Lrel)`, a grouped **`copy_blame`** breakdown by line, and a `sel_diagnosis` summary).
   - *Scope note:* `predict check` explains operand order (`a + b` vs `b + a`, `pand`, `por`, SSE select operands) when C++ control flow and helper shape already match — `copy_blame` points to the exact C++ lines whose expression/helper shape differs.

3. **One-Command Triage (`doctor`), Diff Routing (`route`), & NColor Register Diagnostics (`regwhy`)**
   - **`doctor`**: Runs all four diagnostic stages in one command (`route` → `conv` + `predict check` with `copy_blame` → `order` → `regwhy` at the earliest real diff) and ends with a single **Next Step** summary.
   - **`route --full DIFF.full [--verbose] [--json]`**: Classifies listing diffs (`route`, `shape`, `comm_diffs`, `other_diffs`, `bag_diff`), filters out `[rip]`/target label noise, warns on truncated diffs (`truncated_diff`), counts opcode deltas (`missing_ops` / `extra_ops`), buckets diffs by `0x800`-byte regions, and recommends the next fix strategy.
   - **`regwhy`**: Traces NColor (`c2.dll` x64 register allocator) split/spill/giveback decisions around a diff offset (`--full DIFF.full --offset +0x02ff`) or specific candidate pair (`--swap MINE:ORIG`). Caches the NColor trace beside the source as `SRC.ncol.json` (`--no-cache` to bypass).
   - **`route --full AFTER.full --vs BEFORE.full`** (also `doctor --vs`): before/after compare of two listings of the same function: row and piece scores, select order, frame, and which game ranges an edit fixed or broke.
   - **`order`**: the game's instruction order per scheduling region and the source moves that give it (`--depth`, `--top`; `doctor` runs it as a stage, results cached by file contents).
   - **`ripple BASE.cpp VARIANT.cpp --func F --full BASE.full`**: predicts which pass-2 sort and SSE sites flip when an edit shifts later symbol keys (`--vs-full VARIANT.full` checks the prediction against the variant's real listing).

4. **In-Process `c2scope` Subcommands (`c2scope`)**
   - Dispatches directly to the underlying `c2rs` engine (`symkeys`, `rasim`, `ncolsim`, etc.) from the same binary.

See also **[docs/msvc17-findings.md](docs/msvc17-findings.md)** for probe-verified research notes on `MSVC 17.00 x64` operand ordering, SSE intrinsics/selects, and final-IL linking.

---

## Build & Setup

### Requirements

- [Rust](https://rustup.rs) (`cargo`, 2021 edition)
- [uv](https://docs.astral.sh/uv/) and `llvm-pdbutil` (if using `c2scope` setup / Python tracing helpers)
- Your own MSVC toolchain (for `17.00` x64: Visual Studio 2012 Update 4 `17.00.61030`)

### Where to get each part

| Part | Where | Needed for |
|---|---|---|
| Rust | [rustup.rs](https://rustup.rs) | building `f4pred` and `tools/c2rs` |
| uv | [docs.astral.sh/uv](https://docs.astral.sh/uv/) | the Python tools and tests |
| `llvm-pdbutil` | ships with LLVM ([LLVM releases](https://github.com/llvm/llvm-project/releases)) | `c2scope` setup (reading the compiler's PDBs) |
| Visual Studio 2012 Update 4 | Microsoft's [older downloads](https://visualstudio.microsoft.com/vs/older-downloads/) page; Microsoft says older versions need a Visual Studio subscription sign-in (my.visualstudio.com downloads). Not shipped here. | every traced compile (`F4_MSVC_ROOT`) |
| Windows SDK headers (`windows.h`) | the Windows 8.0 kit inside your VS 2012 copy; if that copy lacks `windows.h`, any Windows 10/11 SDK (Microsoft's Windows SDK installer; the newest installed version is used) | building the tracer DLL during x64 setup (`c2trace.py`) |
| Headers for the code you compile | your own project (the game's types as you rebuilt them). Not shipped here. | `--include DIR` |
| A checker that writes a `.full` diff | your own; any tool that writes the layout below works | the `--full` input of `doctor`, `route`, `conv`, `order`, `regwhy`, `ripple` |
| Your own copy of the game | only some tests in `tests/` read it; they skip without it | optional |

The tests in `tests/*_rs_diff.py` look for the game, the checker and VS 2012 in `F4_WORK` (default: three folders
above this repo): `F4_WORK/game/Fallout4.exe`, `F4_WORK/f4check/`, `F4_WORK/tools/vs2012/`. Set `C2_CL64` to your
own x64 `cl` command to run their compile cases. Parts that are missing are skipped, not failed.

### The `.full` diff file

One line per instruction row, game on the left, yours on the right, lined up like a text diff (Python's
`difflib.SequenceMatcher` over the instruction text):

```text
  +0x0009  test rdx, rdx                            | test rdx, rdx
! +0x0018  mov ecx, dword ptr [rip -> DAT_145b02960] | mov ecx, dword ptr [rip]
! +0x0020  add rax, 8                               |
!                                                   | lea rax, [rax + 8]
```

- Column 1: a space when both sides are the same, `!` when they differ.
- Then the game's offset from the function start (`+0x` and hex) and the game's instruction; both empty when only
  yours has the row. The right side, after ` | `, is empty when only the game has the row.
- Instructions are Intel syntax, lower case, hex numbers as `0x..`, as the Capstone disassembler prints them.
- Jumps inside the function show `+0x..` offsets. A `[rip ± 0x..]` read on the game side becomes
  `[rip -> NAME]` (a symbol, or `DAT_<address>`); calls out of the function show a name or `FUN_<address>`.
  Your side comes from the unlinked `.obj`, so it shows `[rip]` or your relocation's symbol there.
- `f4pred` reads only this layout (`predictor/src/c2route.rs`, `parse_full_row`): the first character, the text
  before ` | ` and the text after it.

### 1. Stage the compiler hooks (once)

Set up `c2scope` and stage your VS 2012 installation (see [Upstream c2scope](#upstream-c2scope) and `docs/c2/port-1700.md`):

```sh
uv sync
uv run tools/c2stage_vs2012.py /path/to/vs2012
uv run tools/c2build.py setup --c2 17.00
```

Point `F4_MSVC_ROOT` to your VS 2012 install:

```powershell
$env:F4_MSVC_ROOT = "C:\path\to\vs2012"
```

### 2. Build & test `f4pred`

```sh
cd predictor
cargo test
cargo build --release
```

This produces `predictor/target/release/f4pred` (`.exe` on Windows).

### 3. How to use it on one function

You have a C++ function you wrote to match a function in the game, and it does not match yet.

1. **Compile and compare with your checker.** It writes `src.cpp.full`: the game's code on the left, yours on the
   right (layout: [The `.full` diff file](#the-full-diff-file)).
2. **Run the doctor:**
   ```sh
   f4pred doctor src.cpp --func MyFunc --full src.cpp.full --include path/to/headers
   ```
   `--func` is your function's name as the compiler sees it (its decorated name, like `?f@C@@QEAAXXZ`, is safest),
   `--include` your header folder. Add `--flags` if you compile with other flags than `/O2,/GS-,/MD,/GR`. The first
   run traces the compiler and takes a while; later runs reuse the trace until the source or a header changes.
3. **Read the Next Step at the end.** It says what kind of difference is left (missing code, the stack frame, the
   order of statements, operand order, or registers) and points at your `file:line`.
4. **Make one honest edit** that a real programmer could have written (declaration order, statement order, a named
   temporary, a type as the header spells it). No tricks: no dead code or padding just to move the output.
5. **Compare before and after:** keep the old `.full` as `before.full`, recompile, then
   ```sh
   f4pred doctor src.cpp --func MyFunc --full src.cpp.full --vs before.full --include path/to/headers
   ```
   - **"ripple only":** same shape, only registers or order moved. This may be the real code; keep it as a candidate
     even if the row count rose a little.
   - **"shape broken":** the frame, saved registers, branches, instruction count or calls changed. Likely not the
     real code; undo it.
6. Repeat until your checker reports a match. Each command in the [CLI reference](#f4pred-cli-reference) can also
   run alone.

---

## Using with AI / Coding Agents

[AGENTS.md](AGENTS.md) is written directly for coding agents (Claude Code, Codex, Gemini, etc.) and includes the full setup steps, decision rules, and tool-selection table.

### Easy setup checklist for an agent

1. Make sure your VS 2012 x64 path is set in `F4_MSVC_ROOT` (or staged via `c2stage_vs2012.py`), and note where your project's shared headers live.
2. Tell the agent to use `AGENTS.md` and pass `--include` / `-I` for your external header folder — never ask it to copy SDK or game headers into this repo.

### Copy-paste prompt for an AI agent

```text
Read AGENTS.md first. Build f4pred (`cd predictor && cargo test && cargo build --release`), using F4_MSVC_ROOT=<path-to-vs2012> and --include <path-to-headers> when needed.
Then diagnose <src.cpp> (function <MyFunc>) against <src.cpp.full>:
- Start with the one-command triage: `f4pred doctor <src.cpp> --func <MyFunc> --full <src.cpp.full> --include <path-to-headers>`
- Follow its Next Step verdict: fix the C++ expression/helper shape at the `copy_blame` `file:line` sites and check the `regwhy` register splits/spills.
Always verify any edit by recompiling and checking the real diff.
```

---

## `f4pred` CLI Reference

```text
usage: f4pred <subcommand> [args...]
  doctor SRC.cpp --func F --full DIFF.full [--flags /O2,/GS-,/MD,/GR] [--include DIR] [--c2 17.00] [--offset +0x02ff] [--trim] [--no-cache] [--out BASE.pk] [--vs BEFORE.full] [--pack PACK.json|DIR]
  predict check BASE.pk [--verbose]
  export SRC.cpp --func F --out KEYS.json [--trim] [--c2 17.00] [-- CL_ARGS...]
  conv KEYS.json|SRC.cpp --func F --out BASE.pk [--c2 17.00] [--include DIR] [--il ...] [--ilk ...] [--full ...] [--game-full ...] [--want-ref ...] [--want-ilk ...] [--flags ...] [--trace-func ...] [--trim] [--no-cache]
  ripple BASE.cpp VARIANT.cpp --func F --full BASE.full [--vs-full VARIANT.full] [--include DIR]
  route --full DIFF.full [--vs OTHER.full] [--verbose] [--json]
  order SRC.cpp --func F --full DIFF.full|ORIG.s [--flags /O2,/GS-,/MD,/GR] [--c2 17.00] [--include DIR] [--depth 2] [--top 12] [--no-cache]
  regwhy SRC.cpp --func F (--full DIFF.full [--offset +0x02ff] | --swap MINE:ORIG) [--flags ...] [--c2 17.00] [--include DIR] [--trim] [--no-cache] [--json]
  c2scope <subcmd> [args...]   (in-process c2rs router: symkeys, rasim, ncolsim, ...)
```

Typical workflow on a compiled diff (`src.cpp` + `src.cpp.full`):

```sh
# Fast 1-command triage (runs route -> conv + copy_blame -> order -> regwhy)
f4pred doctor src.cpp --func MyFunc --full src.cpp.full --include path/to/headers

# Or run each step individually:
f4pred route --full src.cpp.full --verbose
f4pred conv src.cpp --func MyFunc --full src.cpp.full --include path/to/headers --out tmp/func.pk
f4pred predict check tmp/func.pk --verbose
f4pred regwhy src.cpp --func MyFunc --full src.cpp.full --offset +0x02ff --include path/to/headers
```

---

## Upstream `c2scope`

This repository is forked from `NoahBPeterson/c2scope` and keeps the full multi-compiler tracer, Python tools, `tools/c2rs` Rust engine, regression tests, and compiler internals documentation (`docs/c2/`):

| product | `cl.exe` | `c2.dll` | option |
|---|---|---|---|
| Visual C++ 6.0 SP5/SP6 **with Processor Pack 5** | 12.00.8804 | 13.00.9044 | `--c2 9044` |
| Visual Studio .NET 2003 (VC7.1) | 13.10.3077 / 13.10.3052 | the same | `--c2 13.10` / `--c2 13.10.3052` |
| Visual Studio 2005 SP1 (VC8) | 14.00.50727.762 | the same | default |
| Visual Studio 2008 SP1 (VC9) | 15.00.30729.1 | the same | `--c2 15.00` |
| Visual Studio 2012 Update 4, x86_amd64 (VC11) | 17.00.61030 | the same | `--c2 17.00` |
| Xbox 360 XDK 2.0.9328 (PowerPC) | 15.00.8153 | the same | `--c2 xbox360` |

Setup and upstream tools (`tools/c2trace.py`, `tools/c2ncol.py`, `tools/ncolsim.py`, `tools/c2force.py`, `tools/lift2il64.py`, `tools/c2rs`):

```sh
uv sync
uv run python setup.py --vs2005 /path/to/vs2005
cargo build --release --manifest-path tools/c2rs/Cargo.toml
```

See `AGENTS.md` and `docs/c2/` for full upstream tool documentation.

---

## Made Here vs. c2scope

| Part | Where it comes from |
|---|---|
| Compiler hooking, `c2builds/*.json`, trace formats, `symkeys` / `rasim` / `ncolsim` / `slots` / `sched` Rust crates (`tools/c2rs/`), Python tools, and `docs/c2/` | Upstream **[NoahBPeterson/c2scope](https://github.com/NoahBPeterson/c2scope)** (MIT) |
| Standalone Rust `f4pred` binary (`predictor/`: `conv.rs`, `predict.rs`, `c2route.rs`, `diagnose.rs`, `doctor.rs`, `sym_export.rs`, `trim.rs`) | This fork (**DovaSinS/c2scope-predictor**) |
| `.pk` model conversion, select (`is_float`/`is_tree`) & SSE/integer alignment, `doctor`, `route` (and `--vs`), `order`, `regwhy` caching, `ripple`, and `file:line (+Lrel)` diagnostics | This fork (**DovaSinS/c2scope-predictor**) |
| MSVC 17.00 x64 notes ([docs/msvc17-findings.md](docs/msvc17-findings.md)) | This fork, building on `c2scope`'s docs |

---

## Credits and License

> [!TIP]
> **What you may do (the MIT licence in plain words):** use this code for anything, change it, share it, sell it or
> put it in your own project, free. The one rule: keep the [LICENSE](LICENSE) file (both copyright lines) with any
> copy. There is no warranty: if it breaks something, no one who made it is liable. The licence covers this code
> only, not Microsoft's compiler or any game files you use with it.

> [!NOTE]
> **Accessibility & AI workflow:** I have major reading and writing disabilities, so AI tools help write the code, notes, and documentation here, and most text is read back to me via text-to-speech.

- **Upstream:** built on **[NoahBPeterson/c2scope](https://github.com/NoahBPeterson/c2scope)** (MIT License) by the `vs2005-cpp` contributors. None of this would exist without it.
- **Maintainer:** [DovaSinS](https://github.com/DovaSinS) ([c2scope-predictor](https://github.com/DovaSinS/c2scope-predictor)).
- **AI assistance:** built with AI assistance across v1 (`conv.cpp` / `predict.cpp`), the v2 Rust rewrite (`f4pred`) and the v3 Rust port:
  - **Claude Opus 5.5**, with **Claude Fable 5.2** helper agents, did the v3 Rust port of the c2scope tools for cl 17.00 x64, the `doctor` rules, the shape/ripple labels and the pre-publish safety scans.
  - **Claude Fable 5.2 (max effort)** did most of the v1 findings, analysis, and code, and reviewed the repo for licensing before publication.
  - **Claude Opus 5.5 (high effort)** handled v1 testing, the 2026-11-30 SSE reader, protected-flag, SSE write-back, memory-load address, and final-IL linking updates (`docs/msvc17-findings.md` §4).
  - **Gemini 4 Neon (high effort)** contributed C++ rewrites, README updates, and the v2 Rust `f4pred` updates (select stream/tree alignment, unified `--full`, `route`, `regwhy` caching, and `file:line` source mapping; earlier versions also had a `--local-only` anchor filter and `regwhy` `--light`/`--deep` modes, since removed).
- **Found something wrong?** Please open an issue in the [Issues tab](https://github.com/DovaSinS/c2scope-predictor/issues) with the exact file, line, or function name and what you observed.
- **License:** MIT (`Copyright (c) 2026 DovaSinS` alongside `Copyright (c) 2026 the vs2005-cpp contributors (NoahBPeterson/c2scope)` in [LICENSE](LICENSE)). The documentation describes the behaviour of Microsoft's compiler as observed through the tools; names and addresses of `c2` functions come from Microsoft's public symbols.
