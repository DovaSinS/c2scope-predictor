# c2force: force c2's register, slot, scratch-pick and schedule choices, as an oracle (ticket T32, milestones 1 to 4)

`tools/c2force.py` compiles a function with the traced c2 twice: as it is, and with directives that make
ChoosePhysReg give named values the registers you ask for. The question it answers is **"with these registers
forced, does the rest of the function match?"** Rules carry **[C]** (read in the code, or seen in a traced compile)
or **[I]** (inferred).

**Forced output is never a match.** A match is stock cl compiling the source to the original's bytes. A forced
listing comes from a patched c2 and is an oracle only: it says the forced choices are enough to reach the original's
code, not that a source exists that makes stock c2 choose them. Every c2force run ends with a note saying so. Do not
submit or land a forced build as a match.

## Quick start

```sh
# force i into esi (and see what else moves); check the forced program still computes the same
uv run tools/c2force.py --c2 15.00 tests/data/c2force/force.c --func sum --force reg:i=esi \
    --run tests/data/c2force/driver.c
# the oracle on a near-miss: derive the directives from the original's listing (regmap) and score the result
uv run tools/c2force.py --c2 15.00 near.cpp --func FUN_00924bd0 --asm-vs 00924bd0.s -- /O2 /MD /Gy /TP /GS-
uv run tools/c2force.py --hookchk          # offline: every build's decision point in its pristine c2.dll
# every kind (registers, slots, scratch picks, issue order) derived from retail, the set written to a file to keep
uv run tools/c2force.py --c2 15.00 near.cpp --func FUN_00fe49e0 --asm-vs 00fe49e0.s --write-directives f.c2force -- ..
uv run tools/c2force.py --c2 15.00 near.cpp --func FUN_00fe49e0 --asm-vs 00fe49e0.s --directives f.c2force -- ..
uv run tools/c2force.py --c2 15.00 tests/data/c2force/slots.c --func swap --force slot:a=-4 --force slot:b=-8
uv run tools/c2force.py --c2 15.00 tests/data/c2force/sched.c --func args --force 'order:0:4<2' --force scratch:t134=edx
```

Options: `--force reg:VAR=REG` / `slot:VAR=OFF` / `scratch:tN[#k]=REG[:keep]` / `order:R:L1<L2[<..]` /
`corder:A<B[<..]` / `cwidth:VAR=N` / `swap:K` / `fpreg:VAR=st|mem` (repeatable; these two: "x87" below) /
`sswap:A,B` / `spill:VAR` / `pad:OFF=N` (test only; these three: "Slot pairs, spill, pad" below),
`--derive KINDS` (with `--asm-vs`, default `swap,reg,slot,colour,scratch,order,fpreg,spill`; given with `--directives` /
`--force` it
derives a second round on the compile forced with them), `--write-directives FILE`, `--minimize`, `--directives FILE`
(the C2FORCE format below), `--asm-vs ORIG.s` (`--asm-func DEC`, default: the decorated name c2 compiled), `--run
DRIVER.c`, `--keep DIR`, `--c2 BUILD`, and cl arguments after `--`. Compiles run locally (a compile server's
c2trace.dll may predate the force code).

`--write-directives FILE` is rewritten after the forced compile without the directives that did nothing there
(refused, or not reached: each keeps c2's own choice, so the forced object is the same without them), which stay in
the file as `# dropped` comments; a check that requires every directive applied then passes on the file as written.
When the forced code is the original's, a directive applied only in part (an order chain with a refused pair, a
PARTLY fpreg or spill) is left out or trimmed to the part that applied, re-verified by a forced compile ("Deriving
from the original" below).
`--minimize` (x86, with `--asm-vs` and `--write-directives`, when the forced code is the original's) then leaves out
every directive the match does not need, one forced compile per trial, and shortens each order chain node by node
(Spore 00fe49e0: 5 derived lines -> 4, the two chains 4 and 16 nodes -> 2 and 8; replayed, bdiff 0).

## Where the hook sits, per build, and why **[C]**

ChoosePhysReg (regalloc.md section 4) is the only place a Color web gets its register: it computes weights, walks
`_RegOrders[class]`, keeps the lowest-weight register of the web's avail set (`best`), then writes
`gr.color = &_RegSym[best]` (+0x10), frees the avail set, records `best` in the blocks' bit vectors (+0x54, +0x40,
+0x44) and gives `best` as a preference to the uncoloured copy partners (`_UpdatePrefsBv`). Color then calls
UpdateAffectedGlobregs, which removes `gr.color` from every neighbour's avail set. So the one point to change the
choice is **after the pick loop and before the color write**: everything downstream (block records, partner
preferences, neighbours' avail sets, RewriteAsReal) then sees the forced register, exactly as if c2 had picked it.

| build | `at` (the hook) | web `gr` | where `best` is (all written) | `_regAvail` | displaced instructions |
|---|---|---|---|---|---|
| 14.00.50727.762 | 10b14e1a | `[esp+0x20]` (s8) | ebx, `[esp+0x10]` (s4) | 10d0f9f0 | `mov eax,[esp+0x20]; lea edx,[ebx+ebx*2]` |
| 15.00.30729.1 | 510671d1 | `[ebp+8]` | `[ebp-4]` | 51255a3c | `mov eax,[ebp-4]; lea ecx,[eax+eax*2]` |
| 13.10.3077 | 107834a8 | `[esp+0x20]` (s8) | ebx, `[esp+0x10]` (s4) | 108a7b18 | `mov eax,[esp+0x20]; mov edx,[eax+0x20]` |
| 13.10.3052 | 10785e1a | `[esp+0x20]` (s8) | ebx, `[esp+0x10]` (s4) | 108a7b14 | the same bytes as 3077 |

Each `at` is the join after the loop (the target of the "no register order" branch and the loop's fall-through);
the displaced instructions run after the DLL wrote the new `best`, so the `lea` that indexes `_RegSym` already reads
it. 15.00 builds an ebp frame in ChoosePhysReg and keeps `best` only in memory; 14.00 and 13.10 keep it in ebx and
spill it to `[esp+0x10]` for the code after the block loop. `_regAvail` was read from `CmdAdjustIntRegAvail` (14.00
10c23320, 15.00 511f8aa0) and from `CmdGetNumIntRegs` on 13.10 (3077 10780718, 3052 10784904: `mov eax,[regAvail+4]`).
3052's `at` was found by the masked bytes of 3077's (one match). The table is `FORCE14` in c2trace.py and the key
`force.reg` of `tools/c2builds/<build>.json`.

`c2force.py --hookchk` checks each build offline: at least 5 bytes of whole instructions at `at`, the
`mov [gr+0x10], reg` (the color write) within the next 12 instructions, and **no byte pattern anywhere in .text**
that is a rel8 / rel32 jmp, jcc or call into the displaced bytes (a conservative scan: it over-reports). All four
builds: ok.

## The directive file (C2FORCE)

c2trace.dll reads the file named by the environment variable `C2FORCE` when the trace config has an `fpoint` line
(c2trace.py writes it, with `set regavail`, whenever C2FORCE is set; c2force.py writes the file for you):

```text
reg  <FUNC>  <VAR>[#k]  <REG>     # comment
reg  _sum         i     esi       # FUNC as c2 names it: `_f` (C; `f` matches too), `@f@8`, `?f@@YAHH@Z`
reg  ?f@@YAHH@Z   k#2   ebx       # #k: only VAR's k-th colouring (a split value's pieces, in pop order)
```

VAR is the `regs` row name: the symbol's name without one leading `_`, else `t<key>` (temp), `local<key>`,
`param<key>`, `imm<key>` (c2regs.parse; the DLL computes the same name from the GLOBREG's symbol). REG is
eax..edi or xmm0..xmm7. **`VAR` alone hits every web of that name; `VAR#k` picks one** (the k-th ChoosePhysReg call
for that name, in pop order: the k-th row of `regs` with a register in its `->` column). Two webs share a name more
often than it seems: a variable declared in two scopes, a split variable's pieces, and every constant (`imm0`: the
regs rows of all constant candidates carry key 0). M&B 0x4c25e0 has two webs named `a`: `reg a edx` moves both
(aligned 21), `reg a#2 edx` the one the original has in edx (aligned 10). The other kinds, `slot`, `scratch` and `order`, are sections below. The ccache key includes the
file's text.

Each sighting is a comment line in the trace log (the event parsers skip `#` lines):

```text
# c2force 0 applied _sum i web 8 gr 1a2b3c #1 eax -> esi avail eax,ecx,edx,ebx,ebp,esi,edi
# c2force 1 refused _sum a web 5 gr 1a2b80 #1 ebx want eax avail ebx,ebp fl5 c: interferes (...)
# c2force 3 same ...                           (the compiler's choice already)
```

A directive with no line was **not reached**: c2force says why from the unforced compile's `regs` report (no web of
that name; a parameter or local `regs` lists under "not in the table" with its reason; webs that were all spilled or
deferred; `#k` beyond the number of colourings).

## Legality: what is refused, and how each rule is checked **[C]**

Checked in this order at the hook, against the web being coloured; a refusal keeps c2's own pick.

| reason | check | why it is the right test |
|---|---|---|
| `class` | REG's class (int 1..8, XMM 0x54..0x5b) differs from c2's pick's | the pick is always in the web's class |
| `reserved` | REG is esp, or `_regAvail[REG] == 0` | `_regAvail` is what CmdAdjustIntRegAvail leaves for this function: ebx off when MdmWillUseEbxConservative (aligned frame, some EH), ebp off with a frame pointer (regalloc.md 2.1) |
| `byte` | GLOBREG fl5 & 0x80 and REG is esi, edi or ebp | the byte flag: the web is used as a byte operand; those registers have no 8-bit form. (c2's avail set already lacks them for such a web, `bytes` below, so this only names the reason) |
| `interferes` | REG is not in the web's avail SBV (+0x20; 64-bit chunks, 13.10 32-bit) | avail is the initial class set minus each call's kill set, the fixed registers defined in the range and the register of every coloured neighbour (regalloc.md 3.3): exactly the set ChoosePhysReg itself picks from |

Before any of these, the DLL checks that c2's own pick reads as a member of the avail set; if not (wrong offsets
for a build) it refuses with `layout` and forces nothing. For an `interferes` refusal c2force names the holder from
the forced compile's `regs` events: the earlier colouring that listed this web as a neighbour and got REG
(`t132 holds it (pop 2 ...)`), else "no coloured neighbour has it: a call, a shift count, a division or an argument
register in the web's range" (for eax/ecx/edx) or "a fixed use of REG".

The checks cover correctness, not reachability (ticket risk): a forced choice changes later choices the way a
real pick would (neighbours lose REG, partners prefer it), but no stock compile may ever make it.

## Validation

**Probes** (`tests/data/c2force/force.c`, `driver.c`; `tests/probes/c2force.py`, 9 checks, run by run_tests on the
current C2_BUILD). Identical results on **15.00.30729.1, 14.00, 13.10.3077 and 13.10.3052**:

- `sum` (the tracer demo; all weights 0, so the first free register in eax ecx edx esi edi ebx wins): `rasim need
  reg:i=esi` finds **no source edit** (76 single edits and 2,850 pairs tried; only the abstract `after:i:t` and
  `pref:i:esi`). Forced `i=esi`: **applied**. The listing is the unforced one instruction for instruction (28 -> 28)
  with exactly this renaming: i eax -> esi, t132 (a[i]) ecx -> eax, s edx -> ecx, t esi -> edx; n edi, a ebx and
  the `a[i]*k` temp in ebp unchanged; `push esi`/`pop esi` stay (esi still used). That is the cascade rasim predicted
  for `pref:i:esi` ("also moves: s edx->ecx, t esi->edx, t132 ecx->eax"): a downstream test of the model (ticket
  use 3). Same directives in one run: `a=eax` refused **interferes** (t132 holds eax, pop 2), `n=xmm0` refused
  **class**, `t=esp` refused **reserved**, `k=ebx` **not reached** (k's record was retired after pop 5), `zz=ebx`
  **not reached** (no such web).
- `bytes`: `c` (a byte stored with `mov byte ptr`) `=esi` refused **byte** (fl5 0x8c; its avail is eax, edx, ebx).
  `c=ebx` **applied**: bl holds c, the loop gains `mov al, bl` before and `mov bl, al` after `imul dl` (al is
  imul's fixed operand) and `push ebx`/`pop ebx` (19 -> 23 instructions). Correct code, only longer.
- `across`: `x` lives across two calls: `x=eax` refused **interferes**, no coloured neighbour (the call's clobber).
  With `/Oy-`, `y=ebp` refused **reserved** (the frame pointer).
- **Run-time equality**: for `sum i=esi` and `bytes c=ebx` the unforced and the forced objects are each linked with
  `driver.c` (stock cl and link of the same build) and run under wine: the 28 output lines (sum over 18 inputs with
  the global it writes, bytes over 5 lengths, across over 5 inputs) are equal, on all four builds.

**Real cases: is register choice the only difference?** The Spore rows of the lifter's static benchmark that
diffclass calls `regalloc` (same instructions, only registers differ; `work/lbench/spore/sb_nga_spore_o2_v2`, cl
15.00, 10 rows), each against retail's code (capstone of SporeApp's bytes), directives derived by regmap:

| VA | bytes | unforced bdiff | forced | oracle |
|---|---|---|---|---|
| 00924bd0 | 129 | 16 | `t1009=ebx` applied, `t219=edi` (already) | **bdiff 0: register choice is the only difference** |
| 00bf70b0 | 148 | 10 | `self=ebp` applied, `t1014=ebx` (already) | **bdiff 0** |
| 00fa5490 | 227 | 58 | `t1047=edi`, `t1017=edi` applied, 3 already | **bdiff 0** |
| 00bc17a0 | 130 | 16 | `t1006=edi` applied, `t1003=esi` (already) | 10: `a8` has mixed votes (not derived) and two RewriteAsReal temps differ |
| 00700ff0 | 81 | 6 | `a4=eax` applied | 34: the forced choice moved t1000 / t1018 the wrong way (t1000's votes are mixed): a second cause |
| 006a2c50, 007c55d0, 007d1140, 00a4a220, 0101b0f0 | | 2..12 | nothing derived | every differing value is a scratch pick (RegAssign rotation) or mixed: outside Color, so outside M1 |

So three of ten are now known to need only a register-choice change in Color (the inverse search, rasim
`need`/`want` on their snapshots, is the next step for each: for 00bf70b0 `rasim need reg:self=ebp reg:t1014=ebx`
lists source edits, e.g. `ref:a4:5` or `drop:self:1`, no other register moving; for 00924bd0 `need reg:t1009=ebx
reg:t219=edi` finds no single or paired source edit, only `before:t219:t1009` (a priority gap of 9) and
`pref:` / `noreg:` changes), two have a further cause, and five are scratch-pick
differences (`c2trace.py scratch --phase`, `rasim scratch`). Spore 0x00d473e0 (the ticket's first use, matched by
hand since with a named local) is also a scratch-pick case: the variant without the named local differs only in
scratch pick 3 (t139), which Color never sees. Files: `work/scratch/c2force/spore/` (batch.sh, batch.out).

## Limits

- `reg`: integer and XMM webs coloured by ChoosePhysReg only (scratch picks: `scratch` below). Riscify (13.10) is not
  forced; x87 values are `fpreg` on 13.10 (FPColor's stack-or-memory choice, "x87" below) and not forced on 14.00 /
  15.00 (the stack mapping); a regmap WANTS row for such a value is listed as skipped with its phase.
- `--asm-vs` without directives takes regmap's single-register WANTS rows and does not iterate: a forced choice can
  move other values (00700ff0), and a second round (regmap on the forced compile) is not run.
- Directives are keyed by name; a name shared by several webs applies to each (use `#k`; the derive does, below).
- Forcing changes only the choice: priorities and splits were decided before (a whole spill is `spill`, "Slot pairs,
  spill, pad"), so a forced compile can be a
  state no stock compile reaches (correct code, as the run checks show, but not proof of a source).

## Slots (milestone 2): `slot FUNC VAR OFF`

`--force slot:VAR=OFF` or a file line `slot FUNC VAR OFF` moves frame element VAR to offset OFF after the stack packer
has placed every element. VAR is the listing's name (`_x$802`, `$T815`, `tv12`), a stem (`x`, `_x`, `_x$`: the scope
number left out; ambiguous stems are refused) or `@IDX` (the element number, SYM+0x3c). OFF is in the listing's
`name$ = N` coordinates, the `offset` column of `c2trace.py slots`. The frame size and every other slot stay as
the packer made them: a move only re-uses bytes the frame already has.

**Where, per build, and why [C].** ColorStackElements' exit, after the offset loop and (14.00, 15.00)
`FixOffsetsForEbpAdj`, so the offsets read and written are the final ones (13.10 applies the EBP adjustment inside
the loop). Nothing reads an element's offset before this point; every later reader (the encoder, `StkGetOverlayedSyms`,
`ItfSymsPartialInterf`'s offset compare after `_PostStackPack`) sees the forced one. Table key `force.slot`
(14.00: `FORCE14["slot"]` in c2trace.py):

| build | `at` | displaced | globals (elements, num2sym, LiveOnDef, colours, count, FUNC, overlays) |
|---|---|---|---|
| 14.00 | 10beb703 | `pop edi; pop esi; pop ebp; pop ebx; add esp,0x2c` | 10d0faac 10d0faa4 10d0faa0 10d0fa9c 10d0fa98 10d0d700 10d0dd38 |
| 15.00 | 5113a0dc | `pop edi; pop esi; pop ebx; mov esp,ebp; pop ebp` | 51255af8 51255af0 51255aec 51255ae8 51255ae4 51253cf4 51254334 |
| 13.10.3077 | 10790f31 | `pop edi; pop esi; pop ebp; pop ebx; add esp,0x28` | 108a78a0 108a7898 108a7894 108a7890 108a788c 108a9128 108ac144 |
| 13.10.3052 | 1079d5c5 | the same bytes | 3077's minus 4; overlays 108ac140 |

An element's offset is SYM+0x28 for a temp (kind 3), SSR+0x18 for an auto or a parameter (frame.md 4.8). FUNC
fields: alignment cap +0x48 (13.10 +0x3c), flags +0xac / 15.00 +0xb0 / 13.10 +0x8c (alloca 0x100, 13.10 0x80; GS
copies 1), no-home byte +0x52 (13.10 +0x46), cookie SSR +0x5c (13.10 +0x50), read off the packer's own tests
(14.00 10beb14b..10beb16a, 15.00 51139ad4..51139b71, 3077 10790d16). `c2force.py --hookchk` checks each `at` (whole
instructions, `ret 8` within 8 instructions, no branch into the displaced bytes; a byte pattern inside another
instruction of the same function is not counted).

**Legality, checked in this order [C].** The directives of one function are a target layout and are checked as a
whole: each move passes its own tests, then every candidate is checked against every other element at its *final*
offset (the other candidates moved), failures are dropped and the rest re-checked until none fails. So two live
elements can swap slots.

| reason | check | why |
|---|---|---|
| `missing` / `ambiguous` / `duplicate` | no element of that name (the refusal lists them) / several / a second directive for it | |
| `param` | VAR is a parameter (kind 5) | its home is the calling convention's |
| `gs` | any colour has a GS level (+0x18) | /GS buffers must stay next to the cookie; not checked, so refused |
| `layout` | VAR's own range is in no overlay as read | wrong offsets for a build: nothing is forced |
| `align` | OFF % min(1 << (SYM+0x2c − 1), FUNC cap or 4) | the packer's own alignment for the element (frame.md 4.6) |
| `noslot` | no colour slot (overlay range) holds [OFF, OFF+size) | the frame would have to grow, or the range straddles two slots |
| `param-home` | the range meets a parameter's home and FUNC has a cookie, GS copies, alloca or the no-home bit | the cases where the packer offers no homes (frame.md 4.5) |
| `shared` | another auto with the same SSR overlaps | the two are one storage record |
| `overlap` | an element X whose final range meets OFF's: X ∈ LiveOnDef[VAR] or VAR ∈ LiveOnDef[X], or either never shares (SYM.fl6 & 4) | c2's own conflict test (frame.md 4.3), read from the full LiveOnDef sets (not the trace's 12 nodes) |

**Keeping the rest of c2 right.** Two passes after packing ask "which symbols share a slot": the scheduler's DAG and
the alias test go through `StkGetOverlayedSyms` (the overlay list, one per colour: offset, size, member list) for
address-taken symbols, and `ItfSymsPartialInterf` compares frame offsets for direct stack symbols [C 14.00
10b1c0c5, 10b72534]. So an applied move also takes VAR out of its old overlay's list and appends it to the list of
the slot it moves into (at the tail: `StkUpdateOverlayOffsets` re-reads an overlay's offset from its first member);
an overlay none of whose members still sits in it gets size 0, so it can never be returned for another symbol. On
13.10 the lists hold only address-taken members (3077 10790ec7), and the same rule is followed.

Log lines: `# c2force N applied FUNC NAME elem E size S OLD -> NEW slot BASE SIZE`, `... same ...`, `... refused
FUNC NAME elem E size S OLD want NEW: why`.

## Colours: `corder FUNC A < B [< ..]`, `cwidth FUNC VAR N`

A slot move only re-uses bytes of one colour; what M&B 0x4caa40 and 0x4b9110 need is a different layout of whole
colours (frame.md 4.6 to 4.8): 0x4caa40's 11 slot lines were refused `overlap` / `noslot` because the `i` colour
(key 5000) sorts below sel / a (3250) and the flags (3000..4000) in ours and not in the original; 0x4b9110's char `c`
is a 1-byte colour, which 13.10's allotemp leaves unaligned (+3 in its dword), where the original's (a compiler
temporary: the original passes the char to an inline helper) is aligned (+0), sorting first all the same.

- `corder FUNC A < B [< C ..]` (`--force corder:A<B<C`): the colours holding A, B, C (elements named as for `slot`:
  listing name, stem or `@IDX`) take the positions those colours already occupy, in the chain's **address order**
  (A's slot below B's, in either frame kind); every other colour keeps its place.
- `cwidth FUNC VAR N` (`--force cwidth:VAR=N`): VAR's colour gets allotemp alignment N: its slot is aligned to N and
  its size rounded up to a multiple of N, as allotemp does for a colour one of whose members has alignment N. The
  colour's size (+8) and so its sort key stay; on 13.10 this is the only way a 1-byte colour gets an aligned slot.

**Where, per build, and why [C].** In ColorStackElements, after the colours are in their final order (QSortColors ran
when T > 128 or with /GS, `TryEbpAdjust` chose its adjustment) and before the offset loop reads the first colour: the
loop allocates each colour with `allotemp(colour.size +8, colour.align +0x14)`, gives its members (+0, an SBV of
element numbers) the base, and builds the overlay list (StkGetOverlayedSyms) from the colours in that order, so
nothing has read a colour's place yet; a permutation of whole 0x1c-byte colour records and a wider +0x14 are seen by
every later reader as if the sort and the colouring had made them. Table key `force.slot` (`colour`, `nparams`, the
parameter-colour count, `step`, where the loop's step is: +1 an EBP frame, colour 0 nearest ebp; -1 an ESP frame,
colour 0 nearest esp):

| build | `colour` | displaced | step | nparams |
|---|---|---|---|---|
| 13.10.3052 | 1079d48d | `mov dword [overlays 108ac140], 0` (10 bytes; the join after the sort is 1079d487, c2slots' "after the sort" probe) | ecx | 108a7898 |
| 13.10.3077 | 10790df9 | `mov dword [overlays 108ac144], 0` | ecx | 108a789c |
| 14.00 | 10beb38d | `cmp esi, ecx; mov [overlays 10d0dd38], ecx` (the join of both step paths) | [esp+0x2c] | 10d0faa8 |
| 15.00 | 51139d81 | `cmp esi, ecx; mov [overlays 51254334], ecx` | [ebp-0x20] | 51255af4 |

Probes (`tests/data/c2force/colours.c` + `colourdrv.c`, 7 checks in tests/probes/c2force.py; the probe file 28 / 28
on 13.10.3052, 13.10.3077, 15.00 and 14.00): `three` (three live int colours) `a < c < b` applied, a and b trade
places (-4 / -12), c stays, and with `/Oy-` (an EBP frame) `b < c < a` applied in address order; `zz` missing, the
parameter `n` refused param; `twoin` x and y one colour: same; `onechar` the char's 1-byte colour `cwidth 4`
applied (-5 -> -8), `i` 2 narrower, 8 align, `ch` 3 bad; `gsbuf /GS` both refused gs; derive: the forced `three` and
`onechar` as "the original" give `corder _a$ < _c$ < _b$` / `cwidth _ch$ 4` and bdiff 0; run-time equality: `three`
and `onechar` forced, linked with colourdrv.c and run under wine, print what the unforced ones print.

`--hookchk` checks each: >= 5 bytes of whole instructions, the overlay-list store within 2 instructions, no branch
into the displaced bytes. The point needs the `fslot` globals (colour table, count, elements, FUNC), so it is set up
with the slot point (`# c2force colourpoint N` in the log). x64 (17.00 StackPack): "x64 colours" below.

**Legality, checked in this order [C].** A corder or cwidth only chooses among layouts c2 itself makes: the colour
order is the sort's (or the creation order) for some uses and sizes, allotemp places any order of colours without
overlap (each colour gets its own bytes, members of one colour were made conflict-free by colorElemental), and a wider
alignment is always valid. The frame size can change by the padding allotemp adds, which the forced listing shows.

| reason | check |
|---|---|
| `missing` / `ambiguous` | no element of that name / several (give `@IDX`) |
| `nocolour` | no colour lists the element (it was not packed) |
| `param` | the element's colour is a parameter's (index < the parameter-colour count): its home is fixed |
| `same` | corder: two names are in one colour (a colour is one slot; that is a `slot` question) |
| `gs` | a colour has a GS level (+0x18): /GS buffers must stay next to the cookie in their sorted order; not checked, so refused |
| `bad` / `narrower` / `align` | cwidth: N not a power of two / below the colour's own alignment (its members need it) / above the function's alignment cap (FUNC+cap or 4), which allotemp would cut it to |

Log lines: `# c2force N applied FUNC corder A c2->c0 B c0->c2 (esp frame)` (each colour's index before and after),
`... same ...`, `... refused FUNC corder: why`; `# c2force N applied FUNC cwidth VAR colour C size S align A -> N`.
Directive lines come after the order lines in the file the DLL reads (their index in the report).

**Derive (kind `colour`, part of the default `--derive`).** From the original's offset per element (the slot
derive's map, both readings): a local colour's original base is its members' (the majority of the well-voted ones,
each member's place in the colour taken as ours). `cwidth N` where our base is the original's plus 1..N-1, the
original's is N-aligned and the colour is smaller than N; then `corder` for the colours whose address order differs
(the chain without the ends already in place; colours whose members disagree, or that share an original base, are
left out). With colour lines derived, the slots are traced again on the colour-forced compile and the slot lines
derived from that one. M&B (13.10.3052): 0x4b9110 `cwidth _c$76324 4` (colour 5, one byte at -3277, the original's at
-3280): every element at the original's offset, forced bdiff 2 -> 0; 0x4caa40 `corder _po$ < _pk$ < _twice$ < _ek$ <
_eo$ < _sel$ < _count$ < tv2932` (eight colours by the original's offsets): unforced bdiff 41, forced 18 (37 before
with its 11 refused slot lines); five 1-byte elements are still 2 bytes off, refused `noslot` as slot lines: the
original has 2 bytes between eo and sel and one below po that no aligned instruction names [I: an element or padding
ours does not have].

## Scratch picks: `scratch FUNC tN[#k] REG [keep]`

M1 left registers outside Color unforced; five of the ten Spore `regalloc` rows differ only in scratch picks
(RegAssign, regalloc.md section 6), so this knob forces them. `--force scratch:tN=REG` (`tN#k`: the temp's k-th pick;
`:keep` for `keep`). tN is the temp as RegAssign sees it (SYM+0x1c: `c2trace.py scratch --export`'s `tmp`; the IL
text of the pick can name another temp, "[temp t69 in the final code]").

**Where and how [C].** RegAssign's preference test, after the preference is derived and before the cursor is read
(14.00 10bda895 `mov eax,[ebp+0x30]`, 15.00 51128987 `[edi+0x30]`, 3077 10775b1a and 3052 10794e8a `[edx+0x30]`).
The DLL makes REG the temp's preferred register (SYM+0x30 = &_RegSym[REG]) only when RegAssign's own preference test
will take it, so RegAssign itself makes the pick: REG is not esp and in regAvail (`reserved`), `_RegMap[REG]` is
free (`busy`, naming the holder), not esi / edi / ebp for a byte temp (`byte`), the temp is not in
`_BvConflicts[REG]` (`conflict`: REG is defined bare, clobbered by a call, or holds a value whose last use comes
while the temp lives, regalloc.md 6.2), and the temp is an integer one (`class`). A preference pick does not move
the cursor; unless `keep`, a forced eax / ecx / edx also sets `_NextIntPos` to the entry after REG, which is what a
rotation pick of REG leaves, so the later rotation picks run in the phase the original has. Table key
`force.scratch` (tmp / leaf locations, _RegMap, regAvail, _BvConflicts, _RegSym, _NextIntPos, _IntPhysRegs).

## Schedule (milestone 4): `order FUNC R L1 < L2 [< ...]`

`--force order:R:L1<L2<L3` or a file line `order FUNC R L1 < L2 < L3`: in scheduling region R of FUNC the DAG nodes of
lexical index L1, L2, L3 issue in that order wherever the dependence graph allows. Names: R is c2sched.py's region
number (the R-th `SchSchedGraph` call of the function, 0-based; the DLL counts the same calls), L the node's `lex`
(DAGNODE +0x3a, 13.10 +0x36): both deterministic for one source and compiler, both printed by `c2sched.py` and
`schedwant.py`. They are not stable across source edits; `--asm-vs` derives them afresh from the original's listing
on every run (below), which is the stable form: what is checked in is the source plus the original.

**Where, per build, and why [C].** In `SchSelectInstrs`, the point where the walk of the ready list has chosen node
B (edi) — its unit, busy and earliest-cycle tests passed — just before B is unlinked from the ready list and
issued (14.00 10c72378, 15.00 511da323, 3077 107b520c, 3052 107886ce). A second point in `SchSchedGraph`, after the
region's entry / exit nodes are stored (14.00 10c720f6, 15.00 511da06c, 3077 107b5357, 3052 1078893e), counts regions.
If a chain through B has an earlier node X that is not issued (DAGNODE flags & 0x10) and is in the ready list
(every predecessor issued, or only breakable ones left: c2's own notion of ready), the DLL replaces edi with X (the
earliest such X): the unlink, the issue bookkeeping, `SchmdBreakDep` for its breakable predecessors and the
successors' readiness then run for X exactly as for any pick. B stays ready. Table key `force.sched` (pick, region,
ready head, entry, exit, lex / unit / flags offsets).

**Legality [C].** Correctness is the DAG's: a node is only ever issued when ready, so every true, anti, output,
memory, volatile and control edge holds; a pair the DAG orders the other way can never be forced and is reported
`not-ready` with the unissued predecessors it waits on (`schedwant.py --dagdiff` lists every edge of the region
that blocks the original's order, memory edges first: sched.md "The DAG diff"). x87 nodes (unit 2) are forced with
c2's two x87 rules re-checked ("x87" below, T35 M3c): refused `x87-order` (an x87 X with an unissued x87 node of
lower lex: c2 issues x87 instructions in IL order) and `fpsch` (SchmdBadForFPSch, c2's own call, says an integer X
must wait after an fxch). Refused also: `missing` (no node of that lex in the region), `passed` (X was ready but
another chain's forced pick or a refusal issued first). Every issue in a
region with directives is logged (`# c2force pick FUNC R lex`), and c2force reports per chain how many pairs hold
in the order that came out: applied, PARTLY (with each refused pair and why) or REFUSED.

## Deriving from the original (`--asm-vs`), in one run

With `--asm-vs ORIG.s` and no directives, c2force derives every kind (`--derive reg,slot,scratch,order`), each on a
compile that already has the earlier kinds forced: registers from regmap (as M1), slots from c2slots' alignment with
the original (`orig_map`: the original's offset per element, in our coordinates; split votes not used), scratch
picks from c2scratch (`orig_regs`: the original's register at each pick's aligned instruction), and issue orders from
schedwant (the original's order per region, placed through our listing; the chain is the wanted order without the
unchanged ends). It prints every derived directive (the file to keep beside the source) and scores the forced
listing against the original. Its output is line-buffered, so a run redirected to a file shows each phase as it
ends (an M&B derive takes 3 to 25 minutes). Where the time goes on a large unit: the swap derive (opsites' bundle,
first) traces every function of the unit, since the pass-2 operand sorts and the function's entry event are logged
before the DLL's function filter names the function; on M&B 0x4caa40 (poly_mesh_edge_face_ops.cpp) that compile
and its 100 MB log are 479 of 721 s, on 0x4daa10 514 of 631 s. A row without commutative-operand differences can
leave it out: `--derive reg,slot,colour,scratch,order,fpreg`. Repeated forced compiles of one directive set are
ccache hits (a second derive of a row takes seconds).

**Names the derive writes, and what its report says.**

- `reg VAR#k REG` when the regs report has more than one coloured web named VAR: one line per colouring k that has
  the register the original's code moves VAR from (the note says `2 webs named a coloured (edi ecx): the #2 with
  ecx`); `reg VAR REG` only for a name with one coloured web. Slot and colour lines use `@IDX` for an element whose
  listing name would also match another element (the DLL refuses an ambiguous name); scratch lines are `tN#k` for a
  temp picked more than once.
- A constant: regmap's IL name `k<N>` is the regs row (and DLL) name `imm<N>`, so the line is derived as `reg imm0
  REG` and the forced compile reports c2's own verdict (M&B 0x4daa10: `REFUSED ... byte`, the zero is a byte web,
  stored through NodeA(char)'s f188) instead of `skip k0 ... no regs row`. A value with no coloured web says why
  (`imm0 has 5 web(s), none coloured (spill/defer)`), as a not-reached line does.
- `#   skip cwidth VAR N: not derived, N is above the function's alignment cap C`: the DLL would refuse it `align`
  (M&B 0x52b5c0 `_this$ 8`, 0x4b5c30 `_total$ 8`; the cap is FUNC's, 4 when it is 0).
- An order chain with a pair refused `not-ready` is followed by schedwant's `--dagdiff` of that region (from the
  derive's own sched compile, no extra compile): `DAG diff: N edges of ours, ..., K block it (memory: M)`, one
  `BLOCKS cut:X>Y` line per edge (memory edges first) with both nodes' text, and whether cutting them gives the
  original's order. The `cut:X>Y` names are schedwant's levers (sched.md "The DAG diff").
- `# pad/alignment difference at +0xOFF: ours N byte(s) of padding, the original none` (or the other way round, or
  two lengths) for each alignment pad (npad, `lea r, [r]`, `nop`) one side has before an instruction the other side
  has without it, from an alignment of both listings with the pads taken out. When the pads are the only difference
  left, `# oracle: the forced code is the original's but for the padding above`: a loop or label alignment
  (layout.md), which no directive changes. M&B 0x40dc50: `npad 1` at +0x2cf, before the loop's tail label, is the 1
  byte of its aligned 8.

**Derived kinds that make it worse are left out.** Before the forced compile, the derived directives are checked
against leaving each kind out, downstream first (order, scratch, slot, reg: leaving out a later kind never
invalidates the names an earlier one was derived with), one forced compile per kind, scored by bdiff then rdiff
(aligned measures: an inserted or moved instruction counts where it is, not against every later byte). A kind with
which the forced code is further from the original than without it is dropped, with a `# WARNING: the derived
<kind> directive(s) made the forced code worse (bdiff A rdiff B with them, C D without): dropped:` line naming each
line; a kept order or slot kind of 2 to 4 lines is then tried line by line the same way. Only derived lines are
tried (given ones stay). M&B 0x51ee80 (cl 13.10.3052, `--directives` with 4 scratch lines and `--derive
scratch,order`): the order chain `1 22 < 25 < 23 < 26 < 24` was derived through a mislocated lex (the original's load
folds into a `cmp` after scheduling, so the lex numbers do not line up) and took the forced code from bdiff 0 to 4;
it is now dropped with the warning and the result is bdiff 0 (the row's landed scratch-only file).

**A mislocated chain is closed over our DAG before it is dropped.** When a derived chain puts a node before a
predecessor it waits on in our DAG (an edge that holds it back, breakable ones aside; an x87 node also waits on every
x87 node of lower lex, the DLL's `x87-order` rule), that pair can only be refused `not-ready`. The derive prints
`#     not-ready in our DAG: lex A waits on B, C (after it in the chain); closed over them: order ...` and the
closed chain: the wanted order with each node preceded by the predecessors it waits on, pulled up (recursively) from
later in the order in the order's own sequence, then cut to the part that differs from ours as before. drop_worse
scores the closed chains first (one more forced compile) and keeps them unless they are worse (on a tie too: every
pair of a closed chain can hold), `# order chain(s) closed over the DAG predecessors they wait on (...)`; only then is
a chain that still makes the code worse dropped. The `not-ready` refusals of a forced compile name the unissued
predecessors the same way (`lex 16 waits on unissued lex 15`).

**Placing the original's order through our listing (schedwant.want_from_listing), three misplacements fixed.**
- Instructions whose text differs only by allocation and push depth (another register, an esp offset moved by a pop
  ours issues earlier) were matched by mnemonic in place: M&B 0x43f560's result stores and their stack loads, where a
  store took a load's place. Before the mnemonic steps they are now matched by shape: first the frame shape
  (`fshape`: registers masked, each esp offset read as a frame offset, offset minus the push depth `esp_depths` walks
  on each side, so `[esp+0x28]` after two pops is `[esp+0x30]` before them), then the shape with esp offsets masked
  (`oshape`), each in place, then nearby.
- A node with no code of its own (an x87 `OPPAREN`, a pseudo-op) has the offset of the next instruction. When another
  node at that offset is the instruction (its mnemonic), only that one is matched; the pseudo node keeps its slot, as
  an unmatched node does. Matched as well, it took a second original instruction of the same text: M&B 0x4dc350's
  OPPAREN 4 at the `fsub [real]` 5's offset matched the previous corner's fsub, so the chain began `5 < 1 < 2`;
  0x49ebd0's OPPAREN 9 at the `lea`'s offset came after the `fld` 11 that waits on it.
- An instruction the original issues more than 8 instructions away (`near`) from where the alignment puts ours is
  matched by its text when exactly one unused instruction of the region's stretch of the original has it (from
  `near` before its first match to at least the region's node count after it; a node with no anchor near it too). Unmatched,
  it kept its traced slot, which is early when ours issues it early: 0x4dc350's epilogue `pop edi` (`_epop` 17), ours
  at cycle 3 and the original's after the third corner store (13), was put before the OPPAREN 4.

M&B (cl 13.10.3052, every kind derived; aligned bdiff of the forced code, and M&B's `c2force_chk.py` on the written
file):

| VA | before: derived chain | bdiff | after: derived (closed) chain | bdiff | c2force_chk before / after |
|---|---|---|---|---|---|
| 0x49ebd0 | `31 < 11 < 4 < 6 < 10 < 9 < 12` (11<.. refused not-ready), `swap 192` | 7 | `31 < 9 < 11 < 4 < 12 < 10 < 6 < 13`, `swap 192` | **0** | FAIL / ok |
| 0x4dc350 | r1 `78 < 81 < 79`, r2 `5 < 1 < 2 < 6 < 3 < 17 < 4 < 7 < 8 < 9 < 10` (both PARTLY) | 4 | r2 `2 < 6 < 3 < 4 < 5 < 7 < .. < 13 < 17 < 14` | **0** | FAIL / ok |
| 0x4e85d0 | r4 `20 < 10 < 16 < 15 < 17` (16<15 not-ready: 16's OPPAREN 15) | 0 | r4 `15 < 10 < 16 < 17` | 0 | FAIL / ok |
| 0x43f560 | r2 `76 < 80 < 81 < 79`, r3 `6 < 7 < 10 < 13` (both PARTLY) | 24 | r3 `1 < 2 < 3 < 4 < 6 < 7 < 11 < 10 < 13 < 5 < 8 < .. < 19 < 18 < 20` | **0** | FAIL / ok |

0x43f560 ran with `--derive reg,slot,colour,scratch,order,fpreg,spill` (its swap derive reads nothing to swap and
its unit's trace takes 30 minutes); its derived scratch line is dropped as worse once the order holds (bdiff 18 with
it, 0 without). The derived chains are the hand-written ones of mountandblade-decomp's match/c2force but for the
place of an OPPAREN (no code) and nodes already in our order.

**`--write-directives` with a match keeps no line applied in part.** M&B's c2force_chk fails a row whose replay
reports any directive PARTLY, and a derive whose forced code matched with a chain PARTLY wrote that chain (0x4e85d0,
`20 < 10 < 16 < 15 < 17`, pair 16<15 not ready: `MATCH (1 applied, 1 partly)` and landed). Now, when the forced code
is the original's (bdiff 0), each PARTLY directive (an order chain with refused pairs, an fpreg or spill that held for
some pieces only) is tried, one forced compile each, in this order: left out; for a chain, cut at its refused pairs
(the runs of applied pairs, one line each); the chain without the nodes that waited (the first node of each refused
pair); without each refused pair's second node. The first trial that gives the same instructions as the forced match,
with every pair of the trimmed lines holding, replaces the line (`# trimmed a directive applied in part (...): OLD ->
NEW`, and a `# trimmed` comment in the file). With none, the line stays and `# WARNING: kept a directive applied in
part` says so. 0x4e85d0's old chain is written as `20 < 10 < 16` and `15 < 17`, which replay all applied, bdiff 0.
Probe: sched.c `args` `4<6<2` (PARTLY) against its own forced code is written as `4 < 2` (the run `4 < 6` alone leaves
2 first, since what the chain forced is 4 before 2), replayed all applied, bdiff 0.

**Slots: the frame check.** The slot derive reads the original's offsets twice, by the original's own push depth
(c2slots `orig_map`, a fitted shift per region) and, in an ESP frame, by our push depth at each aligned instruction
(slotwant's `orig_keys_ourdepth`, the reading `slotwant --diag` uses), and keeps per element the better-voted one.
It prints `# slots against ORIG: frame N (ours M), K of our elements seen in its code, J at our offset`, and derives
nothing for an element already at the original's offset (our listing's or the model's) or for a parameter (its home
is fixed). Why M&B 0x507400 (`_n$96391 -260`), 0x4fc820 (`_v$...`, six `_n$` lines) and 0x50ec40 (`_dt$ 4`) got slot
lines for frames that were already the original's: the original's push-depth walk loses or misreads a push in a
stretch (a cdecl cleanup merged across calls, a by-value argument), which shifts the keys of every element used in
that stretch by 4..24 bytes, all with full votes (0x50ec40 `_dt$`: key above the return address, read as a parameter
area; 0x507400 `_n$96391` 24 bytes off); the derive used that reading alone and compared it with the model. Read
with our depth, every element of the three is at our offset (125 of 125, 34 of 34, 4 of 4), so nothing is derived:
0x507400's forced code is bdiff 5 (unforced 5) instead of 8 with the bogus applied move.

## Validation (M2, M4, scratch)

**Probes** (`tests/data/c2force/slots.c` + `slotdrv.c`, `sched.c` + `scheddrv.c`; `tests/probes/c2force.py`, 21
checks with M1's): identical on 15.00, 14.00, 13.10.3077 and 13.10.3052.

- slots: `apart` x (dead before `a` is live) into `a`'s slot applied, the parameter refused `param`, `zz`
  `missing`; `live` x (read after the call that fills it, so in every later call's points-at set) refused
  `overlap`, at a misaligned offset `align`, outside every slot `noslot`; `unsafe` x into a cdecl parameter's home
  (the parameter only a call argument: never shares) refused `overlap`; `gsbuf /GS` refused `gs`; `swap` two live
  locals swap slots (both applied as one layout), one alone refused `overlap`.
- schedule: `args` the `[p+4]` load before the `[p+8]` one applied; `mov eax,[eax]` before them refused not-ready
  (it overwrites the eax lex 2 reads); `stores` gx's store before gy's applied; the `*p` load before gx's store
  refused (memory edge: p may point at gx); region 3 not reached; a chain 4<6<2 PARTLY (x87 cases: "x87" below).
- scratch: `shl` the temp alive while ecx holds the shift count: `=ecx` refused `conflict`, `=ebx` applied; `args`
  the first load's temp into edx applied (cursor moved), the second into eax refused `busy`; a missing temp not
  reached.
- **Run-time equality**: every applied case above (`apart`, `swap`, `args`, `stores`, `shl` with ebx, `args` with
  edx) linked with its driver and run under wine prints what the unforced build prints, on all four builds.

**Real cases: which choices are the only difference?** Every Spore row of the lifter's static benchmark
(`work/lbench/spore/sb_nga_spore_o2_v2`, cl 15.00) that diffclass calls `schedule` (67), `frame` (4) or `regalloc`
(7), plus M1's 00700ff0: 79 rows, each with every kind derived from retail's code (`--asm-vs`, capstone of
SporeApp's bytes) and the forced object scored against retail's bytes by `lbench.score` (spore-decomp's CI rule: the
corpus mask, relocations masked). Batch: `work/scratch/c2force/spore2/batch.py` (all.jsonl, out/*.txt).

| class | rows | bytes MATCH when forced | the choices that were forced in the matches |
|---|---|---|---|
| schedule | 67 | **21** | order only 9; registers only 3; scratch only 2; order + registers 3; order + scratch 3; registers + scratch 1 |
| frame | 4 | **2** (00672b50 order, 00b51e80 scratch) | the other two differ in frame size and an extra store: not a slot choice |
| regalloc | 7 | **6** | registers 2 (00924bd0, 00fa5490, as M1); scratch 4 (006a2c50, 007c55d0, 007d1140, 0101b0f0: M1's "outside Color" rows) |
| 00700ff0 (M1) | 1 | 0 | the derived registers move other values (as M1 found); worse, 3 -> 55 |

So **29 of 79** reach a byte match with the forced choices (M1 alone: 3 of 10 regalloc rows). The matches:
0060c6d0 00672b50 006a2c50 007c55d0 007d1140 00924bd0 009577b0 009695d0 00a70df0 00b51e80 00bc54f0 00bfe450 00bff010
00c7cde0 00dd0180 00de6f20 00df9be0 00e00970 00e186d0 00e19590 00ec4980 00ec9250 00f962b0 00fa5490 00fe49e0 0101b0f0
01053240 0109b3e0 01204c60. No match needed a slot move: slot directives were derived for one row only (008389f0),
and of the frame rows the two left need a larger frame (a different object size or a store more), which a slot
move cannot give. Rows a register directive made worse (00957710 30 -> 103 bytes, 00700ff0, 00bc4630): a forced
register moves other values, and the derived registers do not iterate. `--write-directives FILE` writes the set it
used; `--directives FILE` reproduces the same forced object (00fe49e0: 3 scratch + 2 order lines, bdiff 0 both
ways): that file, the source and retail are all a CI check needs.

**Limits (M2, M4, scratch).** Slots: only moves into bytes the frame already has (no new colour, no frame-size
change: the colour form `slot VAR new` / `with OTHER` at colorElemental is not built; the order and width of whole
colours are `corder` / `cwidth`, "Colours" above); not in /GS-buffer functions.
Schedule: names are region / lex numbers of the current compile, derived afresh
from the original by `--asm-vs` (no address-in-the-original form in the file yet). Scratch: integer temps; the
funclet runs share the function's `#k` count. Derivation is one pass per kind (no second round on the forced
compile).

## x87 (ticket T35 M3): operand swaps, FPColor's stack choice, `order` on x87 nodes

Three knobs, each a choice c2 itself makes between correct alternatives, each checked by c2's own test where one
applies. As everywhere here, a forced build is an equivalent, never a match.

```sh
# (a) the K-th operand sort of prod the other way round (`symkeys.py events` numbers the sorts; --asm-vs derives it)
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/x87.c --func prod --force swap:5 --run tests/data/c2force/x87drv.c
# (b) 13.10: keep c on the x87 stack (it pops first; FPCheckColorability decides), or b in memory
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/x87.c --func nest3 --force fpreg:c=st --force fpreg:b=mem
# (c) an x87 faddp before an integer load in region 0
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/x87.c --func dot2 --force 'order:0:7<9'
```

### (a) Operand swaps: `swap FUNC K`

**What it chooses [C].** OptLeftWeightTree merge-sorts the operand list of every commutative node by weight,
descending (x87.md rule 2, symkeys.md): for x87 the first operand is the one `fld` loads and the second the memory
operand of `fmul` / `fadd` (`fld [p+4]; fmul [q+8]` against `fld [q+8]; fmul [p+4]`). Its opcode switch (13.10.3052
table 10770140 indexed by op - 0x278) sends exactly OPADD, OPMUL, OPAND, OPOR, OPXOR, OPEQ and OPNE to the sort; the
weight is a heuristic over keys and shapes, so either order of two operands is one c2 makes for another source.
`swap FUNC K` puts the first two operands of FUNC's K-th sort (0-based, all OptFuncExpr passes, the order of
symkeys.py's `sort` events) the other way round. Pass 1's order is re-sorted in pass 2, so the swap that counts is
the pass-2 sort's.

**Where, per build [C].** After the sorted list is stored back (node+0x28) and before OptHashNode hashes the node from
it, so the node's own weight, the later passes and lowering see the swapped list as if the sort had made it. On 14.00
and 15.00 the path that skips the sort joins there, so a second hook on the sort path (`pre`, its `push comparator`)
marks a sort. Table key `force.swap`:

| build | `at` | node | `pre` | x87 type class |
|---|---|---|---|---|
| 13.10.3052 | 107712e9 (`jmp` after `call MscMergeSort; mov [edi+0x28], eax`) | edi | - | 0x4000 |
| 13.10.3077 | 1075eead (the same) | edi | - | 0x4000 |
| 14.00 | 10bb6637 (`call OptHashNode`) | ebp | 10bb6628 | 0x5000 |
| 15.00 | 51103977 (`call OptHashNode`) | ebx | 51103968 | 0x5000 |

**Legality.** Exact for two operands (one commutative IEEE operation; integer and/or/xor/add/imul alike). Refused:
`assoc` (an x87 node of three or more operands: 13.10 flattens `p->x + p->y + p->z` into one OPADD and sorts it,
`fld z; fadd y; fadd x`; another order is another rounding, so it is not an equivalent; it is a source lever,
symkeys.md section 3), `single` (one operand). Log: `# c2force N applied FUNC swap K op OP n N w W1 W2 [x87]`,
`# c2force sort FUNC K op OP` for every sort of a function with swap lines.

**Derive (kind `swap`, first: everything else is derived on the swap-forced compile).** opsites.analyse (symkeys.md
section 13: a value graph over both listings pairs every commutative instruction by its operand values) gives the
pass-2 sorts whose order the original shows the other way round (`swap`); each becomes `swap FUNC K` by its ordinal.
Sorts opsites cannot read (`hidden`: an operand held on the x87 stack from before the block; `n-ary`; `memory`) are
not derived.

**Not built: fsub / fdiv / fcom reversed forms.** OPSUB, OPDIV and OPCMP are not sorted (the switch above sends
them to the no-sort case), for two memory leaves lowering always loads the first operand (`fld a; fsub b`), and the
order of two float subtrees is OptRebuildTuples', which reorders only non-float nodes (symkeys.md 11.7, 13.00.9044).
So `fld b; fsubr a` for `a - b` is another IL shape, not a pick among c2's own alternatives at a point found so far;
the decision point (the float exception in OptRebuildTuples, or the load choice in lowerflt) is not located on
13.10 / 14.00 / 15.00. Demand: none of the M&B batch's 138 forced diffs pairs fsub with fsubr, fdiv with fdivr or
reverses a compare (counted over `work/c2force/out` of mountandblade-decomp).

### (b) FPColor's stack-or-memory choice on 13.10: `fpreg FUNC VAR st|mem`

**What there is to choose [C].** On 13.10 FPColor decides which x87 webs stay on the stack (x87.md section 11): it
pops webs from a list ordered by prio (+0xc) then defOrd (+0x44), FPSpillWorthless first drops every web with
benefit (+0x40) <= 0 to memory, and a popped web is coloured only if FPCheckColorability says its lifetime nests
with the webs already there (and FPUpdateRegisterPressure's 8-deep count holds). A coloured web gets the marker
`&RegSym[0x1f]`, not a slot number: its stack position follows from the instruction order. So there is no `ST(i)`
to pick; the choices are the list order and the worthless drop, both heuristics, and the directive's third field is
`st` or `mem`.

**Where [C].** FPAddToPriorityList's insertion of one web (edi), before its prio is compared: 3052 1071195a, 3077
10711967 (table key `force.fpreg`). It runs for the first list and for every round's split pieces, so a directive
applies to every web named VAR (a `regs` row name), its pieces included.

- `st`: prio 0x7fffff00 (less the line's place among the fpreg lines: several pop in file order) and benefit >= 1, so
  VAR is the next web c2's own FPCheckColorability and FPUpdateRegisterPressure test. Reported `applied` when every
  piece ends on the stack, `PARTLY` when c2 still split it (FPInitialRegPressure at a call; a lifetime that does not
  nest with the webs coloured before it), `REFUSED` when no piece is coloured.
- `mem`: benefit 0, so FPSpillWorthless itself drops VAR to memory: always correct, every x87 value has a home.

Probes: `nest3` (tieorder.c tf_blk's shape: a, b, c; then a+b, b+c, c+a): c, split where b ends, popped first is
kept and the code is 2 instructions shorter; `b mem` leaves b in memory; `across`: x lives across an external call,
`x st` PARTLY (split at the call by FPInitialRegPressure whatever its priority; its pieces on the stack).

**Aggregate fields: `fpreg FUNC t+4 st`.** A struct local whose fields c2 keeps apart (`vector4 t; t.y = d.y *
len; ...`) has no regs row of its own: each field is a member SYM of t's equivalence class (il_sym.md 5.3: SSR 0, base
+0x08, offset in the base +0x24), so its x87 web's regs name is `local<key>` (M&B 0x439d60: `local22`, `local19`,
`local21` for t.x, t.y, t.z), which no source edit can name and which moves with any edit. VAR may now be the field
as `BASE+OFF` (the base's name, the member's byte offset in it): the DLL compares it with the web's field name as well
as its regs name (fgrfield), and `regs` reads the same name from FPColor's list insert (hooks.regs_fp event 5 logs the
base SYM's name and both offsets; c2regs.field_name, `fn["_fields"]`: 0x439d60 `{local19: t+4, local21: t+8, local22:
t+0}`). The fpreg derive emits that name for a field's web (`#   fpreg FUNC t+4 st`), and the report reads it back.
The field is named by offset, not member name: c2 has no member names.

**Derive (kind `fpreg`, last).** The original's stack code has no names, so this is a search: each x87 web c2 left
off the stack (temps and constants aside) is tried as `st` on top of everything derived before it, at most 12, one
forced compile each, kept when bdiff (then rdiff) improves. Not on 14.00 / 15.00, where x87 values are Color's
class 1 and the mapper places them (x87.md sections 2-5): no table key there.

### (c) `order` on x87 nodes

The DAG already holds every true, anti, output and memory dependence, and x87 instructions read and write ST(0),
so most pairs of x87 nodes are ordered by edges (`not-ready`). What it does not hold, and the scheduler does, are two
x87 rules, now checked at the pick instead of refusing every x87 node:

- **The FP stack order** (`x87-order`): an x87 X is forced only when no x87 node of lower lex is unissued. Two x87
  nodes that only read ST(0) have no edge on 13.10 (`fst a; fst b` in `store3`; 14.00 / 15.00 order them), but c2 issues x87 instructions in IL order
  (x87.md rule 15), and the order is the stack's.
- **SchmdBadForFPSch** (`fpsch`): under _Speed, right after an fxch, an integer node waits while an x87 node is ready.
  The DLL calls c2's own function for X with the arguments SchSelectInstrs gives it. On 14.00 and 15.00 only its
  `_preSched` branch is left (never set: it returns 0); on 13.10 the fxch test is live.

An applied pick whose unit differs from c2's pick's (an x87 X for an integer B or the reverse) gets X's unit and
that unit's busy figure in the registers SchSelectInstrs computed them in for B, so the cycle bookkeeping is X's.
Table key `force.sched` (`bad`, `badkind` 1 = 13.10's ecx / edx / eax / push convention, 0 = edi, `speed`, `last`,
`unitloc`, `busy`, `busyloc`, `busyloc2`):

| build | SchmdBadForFPSch | _Speed | unit | busy table | busy held in |
|---|---|---|---|---|---|
| 13.10.3052 | 10788641 (ecx = SchSelectInstrs' argument, edx = [108a8044], eax = ready head, push node) | 108a9204 | ebp | 108a7d8c | ebx |
| 13.10.3077 | 107b517f (the same; edx = [108a8048]) | 108a9208 | ebp | 108a7d90 | ebx |
| 14.00 | 10c60150 (edi = node) | 10d0d71c | esi | 10d0f810 | ebx |
| 15.00 | 51237940 (edi = node) | 51253d10 | esi | 5125585c | ebx, [ebp-0xc] |

`--hookchk` also checks the swap point (`call MscMergeSort; mov [node+0x28], eax` before it, `pre` a `push; call`),
the fpreg point (the prio compare within 3 instructions) and, before the pick, the `call` of SchmdBadForFPSch and a
read of the busy table.

### Validation (T35 M3)

**Probes** (`tests/data/c2force/x87.c`, `x87drv.c`; `tests/probes/c2force.py`, 9 checks, 6 on 14.00 / 15.00):
`prod` swap of the pass-2 OPMUL applied (`fld [q+8]; fmul [p+4]`), a missing sort not reached, run equal; `sum3`
refused assoc on 13.10 (14.00 and 15.00 keep the chain as pairs, through the float-to-double conversions: the outer
add swapped, run equal); the derive path (the forced prod as the original: `swap _prod 5`, bdiff 0); sched.c `fp` 4<2 applied
(it was refused `x87`); `dot2` the faddp before an integer load applied, run equal, an integer load before an fmul
not-ready; `store3` refused x87-order on 13.10 (14.00 and 15.00: not-ready, their DAG orders the two fst); 13.10 only: `nest3` c st applied, b mem applied, zz not reached, runs equal;
the fpreg search finds `c st` against the forced nest3 (bdiff 0); `across` x st PARTLY. x87drv.c prints every
result with `%.17g`. The probe file: 36 / 36 on 13.10.3052 and 13.10.3077, 33 / 33 on 15.00 and 14.00 (the fpreg group skipped there).

**Real cases (Mount & Blade, cl 13.10.3052).** The near-miss rows of the M&B c2force batch (`work/c2force` of
mountandblade-decomp) with an x87 refusal, plus 0x43bdb0 and 0x49ebd0, on today's M&B sources; every kind derived from
the original's bytes (`--asm-vs`), scored by c2force's aligned bdiff; "before" is this branch's base commit (x87
nodes refused), "order" the first commit of M3 (x87 nodes forced), "all" with `swap` and `fpreg` derived too:

| VA | unforced | before | order | all | what moved |
|---|---|---|---|---|---|
| 0x433e40 | 4 | 4 | **0** | **0** | the `fmul [ebx+0x10]` past an integer load (one x87 pick); run_all MATCH as an equivalent |
| 0x4e85d0 | 12 | 8 | **0** | **0** | x87 order; run_all MATCH as an equivalent |
| 0x43bdb0 | 17 | 9 | 2 | 2 | region 5's chain 30<16<..<18 applied. Control case: the 2 left are the original's dead `fst [esp+0x3c]` that our cl drops (771 against 770 instructions); its cycle is why the original's fstp is ready before `push 0x3f333333`, so the forced order reproduces a consequence of that instruction, not a scheduling choice of the original's source |
| 0x49ebd0 | 17 | 17 | 17 | **7** | one swap (line 9, an x87 OPADD of a member load and an inlined rotation's temporary) |
| 0x4b71e0 | 25 | 12 | 8 | 8 | x87 order |
| 0x4dc350 | 14 | 10 | 4 | 4 | x87 order |
| 0x463a80 | 58 | 75 | 74 | 56 | `fpreg a st` (PARTLY: split at a call) |
| 0x439d60, 0x47c6b0 | 16, 13 | 16, 13 | 12, 9 | 12, 9 | x87 order |
| 0x43cb30, 0x463610, 0x438360, 0x43df60, 0x4832b0 | 42, 33, 42, 42, 60 | 40, 33, 42, 42, 60 | 35, 31, 38, 40, 57 | 35, 31, 38, 40, 57 | x87 order, the rest not-ready (memory edges) or other causes (0x43cb30's "all": swap derives nothing, fpreg not run; its batch compile was killed, see below) |
| 0x43f560 | 24 | 24 | 24 | 24 | nothing x87 left to force |

No `x87-order` or `fpsch` refusal came up in these rows; swaps: 1 derived (0x49ebd0), the other rows' commutative x87
sorts read `same`, `fixed`, `hidden` or `gone` by opsites; fpreg: 1 kept (0x463a80) of 44 candidates (at most 12 tried per row). The
swap derive traces every function of the unit (opsites' bundle): on M&B's agent_logic.cpp a 256 MB log, and in
the three-way batch that compile was killed (rc -15); such a killed compile was cached and replayed as an empty
trace, which c2trace no longer does (a compile with rc < 0 is not cached).

## Slot pairs, spill, pad (Mount & Blade requests, 2026-11-29)

Three directives asked for by the M&B session (cl 13.10.3052). The rule is the same as everywhere here: a directive
picks among alternatives c2 itself treats as correct, checked by c2's own test, and is refused otherwise; a forced
build is an equivalent, never a match. `pad` is the exception that proves it: it is not a choice of c2's, so it is
built as a test only and can never count as an equivalent.

```sh
# a and b (live at the same time) trade slots: the two slot lines, checked as one layout
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/slots.c --func swap --force sswap:a,b --run tests/data/c2force/slotdrv.c
# keep p in memory (every use reads its home) instead of a callee-saved register
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/spill.c --func walk --force spill:p --run tests/data/c2force/spilldrv.c
# TEST ONLY: 4 more bytes below offset -8 (exit status 3, never an equivalent)
uv run tools/c2force.py --c2 13.10.3052 tests/data/c2force/colours.c --func three --force pad:-8=4
```

### Slot pairs: `sswap FUNC A B`, and the pair derive

The slot directives of one function were already a target layout checked as a whole (section "Slots": every move is
checked against every other element at its final offset, so two live elements can trade slots; probe `swap`).
`sswap FUNC A B` (`--force sswap:A,B`) is the pair written as one line: it expands to `slot FUNC A <B's offset>` and
`slot FUNC B <A's offset>`, read off the layout the colour lines give (the unforced one without them), and the DLL
checks the two as one layout; the report shows the two slot lines. Element names as for `slot`.

**Derive.** When the derived slot lines are compiled alone and a line is refused `overlap` by an element X that has
no line of its own and sits exactly at the wanted offset, the partner line `slot FUNC X <VAR's offset>` (X into the
slot VAR leaves) is added and the pair compiled again; it is kept when the partner applies (printed as `(pair: ...)`),
and drop_worse then judges the lines like any derived slot line. A partner that is refused too is printed as `no pair`.

**Real cases (M&B, cl 13.10.3052; aligned bdiff / rdiff of c2force_derive's round 1, the base commit against
this one).** 0x4b3ce0 Party::plan_order on its source before the slotwant levers (M&B ea802261^): slot derives
`h -40` and `p -32`; h is refused overlap (p), p overlap (`to` at -32: p and to are live at the same time in our
compile). The pair derive adds `slot to -40` (to into the slot p leaves; to and h already shared a colour) and the
three apply as one layout: **22 / 18 -> 14 / 9**. On today's source (levers applied) every slot is the original's:
21 / 11 both. 0x4caa40: the refused lines are `noslot` or blocked by elements that have lines of their own: no pair,
18 / 8 both. (A first version matched partners by full listing name and paired `_po$104354` although `_po$` had a
line: legal moves, 18 -> 13, but not the derived layout; partners are matched by name stem.)

### Spill: `spill FUNC VAR`

**What there is to choose [C].** Color gives a web no register when its benefit (GLOBREG +0x40, Spillcosts' weighted
savings) is not positive (regalloc.md 3.5, 3.6): SpillObvious spills a web of fewer than 2 references at once (`nrefs
< 2` and benefit <= 0), and the pop sends any other one to SpillOrDefer, which defers it once (InsertByBenefit), then
spills it (`Spill`: every reference reads the home) when it lives in one block or has no enterload (`nEnter` +0x34 ==
0), or cuts it into one-block pieces (ForceSingleBlockLives / ForceNoAirlocks), which come back through Spillcosts
and SpillObvious as new webs. Whether a value is worth a register is a heuristic; keeping it in memory is always
correct (every spilled web has its home), and the outcome is one c2 reaches by itself for any web with a
non-positive benefit. So `spill FUNC VAR` sets the benefit of every web named VAR (a `regs` row name; its pieces too)
as SpillObvious looks at it, right after Spillcosts computed it, to -0x1000000: below any load cost, so RestrictToReg's
pin test (load cost + benefit > 0) fails as well, and every later step is c2's own. Nothing is refused (there is no
illegal spill); the report reads every piece's fate from the forced compile's `regs` rows: `applied` when none
kept a register, `PARTLY` (with the piece's register) otherwise, `not reached` when no web of that name went through
SpillObvious (x87 values on 13.10 go through FPColor: `fpreg VAR mem`). A `reg` line for the same value is never
reached. Log: `# c2force N spill FUNC VAR gr G web W nrefs R benefit B -> -16777216`.

**Where, per build [C].** SpillObvious' look at one web, `mov edx, [gr+0x24]; cmp edx, 2` (nrefs) with gr in eax,
after Spillcosts and before the nrefs test (regs' `so` event sits there too; the DLL then forces first and logs
second). Table key `force.spill`; `--hookchk` checks the two instructions.

| build | `at` |
|---|---|
| 13.10.3052 | 10784210 |
| 13.10.3077 | 10782b10 |
| 14.00 | 10b115b2 |
| 15.00 | 51063b42 |

**Is there one clean point? [C].** Yes, and it is the benefit, not a register pick: ChoosePhysReg never sees a
spilled web, and every path to memory (SpillObvious, SpillOrDefer's spill or cut) is keyed on the benefit Spillcosts
leaves. It is FPColor's worthless drop (`fpreg mem`) for integer and XMM webs. What it does not give is a *partial*
spill: a value the original keeps in a register in one stretch and in memory in another is a split (InsertSplitPoints,
register pressure, regalloc.md 3.6.5), which this directive does not choose.

**Derive (kind `spill`, last, a search).** Votes over regmap's alignment: where we have VAR's register as a whole
operand and the original a stack slot in the same position (`mov ecx, edi` against `mov ecx, [esp+0x10]`), or as an
address base where the original's base register was just reloaded from a stack slot (followed through register
copies, 6 instructions back), the original keeps VAR in memory there. Each coloured value with more memory than
register votes is tried, most votes first, at most 6, on top of every other derived kind, one forced compile each,
and kept when bdiff (then rdiff) improves.

**Real case (M&B 0x4b4800 GameData::party_value).** The original has `this` in edi in the entry block and stores it
(`mov [esp+0x10], edi`), reloading it later: a split with a spilled tail, not a whole spill, so the vote search finds
no candidate (the entry stretch votes for the register). By hand: `spill this` applies (our compile already has two
webs for it, in ecx); on top of the 16 derived lines it adds the store to its home but the score stays (53 / 21 ->
53 / 24); as the first line of a second round (`--directives` with it, `--derive reg,slot,scratch,order`) the rest is
derived on the spilled compile: **53 / 21 -> 43 / 20** (run_all DIFF 207 -> 127 bytes). Not a match; the split
itself is the next question.

### `pad FUNC OFF N`: TEST ONLY, never an equivalent

`pad FUNC OFF N` (`--force pad:OFF=N`) puts a hole of N bytes no element uses right below frame offset OFF (listing
coordinates) and moves everything below it N bytes further down, to test a reading such as "the original has two
bytes nothing names below sel" in one compile. **A hole is not one of c2's choices**, so:

- an applied pad counts as `test-only pad`, never as `applied` (a check that wants every directive applied, M&B's
  c2force_chk, fails on it), and prints `TEST ONLY ... (a hole: never an equivalent)`;
- the oracle line is replaced by `PAD (TEST ONLY): ... NOT an equivalent and NOT a match, whatever its bytes`, also
  when the forced bdiff is 0; `--minimize` does not run;
- c2force exits with status 3.

**How.** At the colour point (section "Colours"), after corder / cwidth: the colour that holds the hole is made N
bytes larger (+8), so allotemp gives it N more bytes. In an ESP frame a colour's members sit at its base, so the
grown colour is the one wholly below OFF with the highest top (the hole at its top); in an EBP frame members sit at
the top, so it is the colour at or above OFF with the lowest base (the hole at its bottom). The OFF is resolved on
the layout the other colour lines give; none there: refused `noboundary`. Refused in the DLL: param, gs, bad (N
outside 1..256), x64. Probe `three`: `pad -8 4` moves b -12 -> -16 (ESP), a -12 -> -16 (EBP), runs equal.

### Validation

Probes (`tests/probes/c2force.py`, 6 new checks): `sswap a,b` on slots.c `swap` (both lines applied, run equal);
spill.c `walk` (`spill p`: p from a callee-saved register to its home, `zz` not reached, run equal), `span` (`lo`,
`hi` in one loop, run equal), the derive (the forced walk as the original: the search finds `spill p`, bdiff 0);
colours.c `three` `pad -8 4` in an ESP and an EBP frame (exit 3, counted `test-only pad`, the PAD note, run equal)
and `pad -200 4` refused noboundary. The probe file: 59 checks ok on 13.10.3052 and 13.10.3077, 56 on 15.00 and
14.00 (fpreg's 3 skipped), none failing; with the chain closure and PARTLY trimming probes (sched.c `args`, "Deriving
from the original"), 61 and 58. `--hookchk`: all five builds ok (the spill point on the four x86 ones).

### The colour sort below T = 128 (13.10) [C]

13.10.3052 ColorStackElements, 1079d43c: `cmp T, 0x80; jg sort`, else the /GS cookie test (module +0x1ea & 1 and
FUNC+0x50), else the colours keep creation order (slots.md rule 7, frame.md 4.7; 3077 the same). So "no sort when
T <= 128" is real and it is a decision point, but not a new one: it chooses between two orders of whole colours, and
`corder` already puts colours in any order at the point right after it. T is c2's running total (rounded growth
counts: frame.md 4.6), so a frame of the same size can sort in one compile and not in another.

**M&B 0x4caa40 PolyMesh::combine.** Its colours in creation order (the slot trace's colouring, before the sort):
po, pk, twice, ek, eo, sel, count, i (tv2932), p, ... : exactly the corder chain derived from the original's offsets.
So the original's frame is the unsorted one (its T <= 128; ours 132), and "creation order, no sort" is the
explanation of the colour order, which the derived corder already reproduces. It does not explain the 2 bytes: with
the corder the five flags sit 2 bytes above the original's. `pad FUNC -112 2` (below sel) on top of the derived corder
and order lines: **aligned 18 / 8 -> 4 / 1** (run_all DIFF 17 -> 3 bytes; exit 3, test only), so the reading "two
bytes nothing of ours names, below sel" fits. What they are is a source question: an element the original has and
ours does not (a 2-byte or two 1-byte locals), with the original's T still <= 128, so ours counts at least 4 bytes
of T the original does not.

## x64: cl 17.00 NColor (milestone 3)

`c2force.py --c2 17.00` forces the register **NColor** (ncolor.md; ncolsim is the model) gives a candidate's region.
Same directive file and report as on x86; the differences are the decision point, the names, the legality tests and
the callee-saved bookkeeping, all below.

```sh
# force s into rbx (callee-saved, so the prologue and the unwind data change) and check the program
uv run tools/c2force.py --c2 17.00 tests/data/c2force/force64.cpp --func sum64 --force reg:s=rbx \
    --run tests/data/c2force/driver64.cpp -- /EHsc
# the oracle on a near-miss: directives derived from the original's bytes, written to a file to check in
uv run tools/c2force.py --c2 17.00 lifted.cpp --func FUN_<va> --image GAME.exe --va 0x<va> --size N \
    --write-directives FUN_<va>.c2force -- /Gy /W0 /GS-
uv run tools/c2force.py --c2 17.00 lifted.cpp --func FUN_<va> --directives FUN_<va>.c2force --image GAME.exe ...
uv run tools/c2force.py --hookchk 17.00
```

Options as on x86, plus `--image EXE --va VA [--size N]` (the original's bytes: x64check's compare, relocations
resolved, and x64metrics' edits / shape / mapcost), `--asm-vs FILE` (an original listing, rows `+0x0000  mnem ops`),
`--max-compiles N` (the derive search, 30), `--write-directives FILE`. `--run` links with stock cl 17.00 x64 and an
x64 `kernel32.lib` made once from wine's x86_64 kernel32.dll exports (`work/c2force64/lib`; the staged SDK has none)
and runs under wine.

### The decision point and why it is the one **[C]**

Every NColor region gets its register from one call: NColProcessCandidateRegion's `call NColDeterminePhysregAvail`
(0x1006874c; the only call site; the recalc path joins it at 0x1006872d). DPA returns the physreg SYM (preferences,
then the order walk with its fallbacks A / B / C, then NColBestCoverage) and writes fullCover. Everything that makes
the choice *count* comes after it in PCR and later passes: the recalc / fold cost checks, the region's window
(R+0x2c / +0x30), its loads, `R+0x1c = P` (0x1006887b), NColUpdateRegisterUsage cutting P and every alias out of
the availability lists (so later candidates see the register taken; the callee-saved benefit goes to f6d0 for
Postspill), NColRewriteCandidate marking P used (P+9 |= 0x10), and after NColor the prologue, the saves and the unwind
codes. So the hook is **right after DPA returns, before PCR reads the result**: 17.00 `1006875b`, displacing
`mov [esp+0x18], ecx; mov [esi+0x34], 0x7fffffff` (11 bytes; 0x10068751 is c2ncol's FIRST probe, which displaces
0x10068751..0x10068756). There: ecx = P (0 = none), eax = fullCover, edi = L, esi = R, ebx = the region's useable
BV, [esp+0x38] / [esp+0x3c] = the region's first / last tuple, [esp+0x4c] = fullCover. A forced directive sets ecx to
the forced physreg SYM and eax and [esp+0x4c] to 1: PCR then takes the full-cover path exactly as if DPA had found
that register first. (The final store 0x10068877 would be too late: the loads and the fold decision were made for
c2's pick, and a partial pick has already been cut by NColSeparateProcessedRegion.)

Table: `force.reg` of `tools/c2builds/17.00.61030-x64.json` (kind `ncol`: at, the locations above, DPA, PCR's
range, NColFindFirstOverlappingAvailRegion 100c9120, NColDetermineCovered 1018f620, RegAttrib 10001a40, the TLS
offsets of the physreg table 0x113f4 and of the qword int initial set 0x11970). The cfg line is `fpoint64`.
`--hookchk 17.00`: a `call DPA` just before `at`, >= 5 bytes of whole instructions, no rel8 / rel32 branch into the
displaced bytes (inside PCR only instruction starts of the linear decode count: the byte scan alone flags the
`74 24` of `push [esp+0x38]`), and both called functions begin `push ebp; mov ebp, esp`. ok.

### Directives

`reg FUNC VAR[#k] REG`. FUNC is c2's name (`sum64` for extern "C", `?f@@YAHH@Z`). VAR is the c2ncol row name:
`i$1` (a variable's lifetime), `t327` (a temporary), `s9` (a symbol without a name); `i` matches every `i$N`.
`#k`: the candidate's k-th region in processing order (the k-th DPA call for it; a region folded afterwards still
counts). REG is rax..r15 or xmm0..xmm15 and stands for its whole family: the DLL takes the register of the pick's
width or view (rbx for a dword candidate is ebx, xmm3 for a double is fxmm3l). The first matching directive applies
to a region. Logged as on x86 plus the region: `# c2force <n> applied|same|refused <func> <var> web <lifetime>
gr <L> #<k> <had> -> <reg> avail <useable> tup <first> <last>[: why]`.

### Legality: what is refused **[C]**

In this order; a refusal keeps DPA's result.

| reason | check | why it is the right test |
|---|---|---|
| `noreg` | DPA returned 0 | no register covers any appearance (the region is folded / replaced by memory next); nothing to replace |
| `class` | REG's class differs from the pick's family (int 1..64, xmm-family 112..351) | the pick is in the candidate's class |
| `reserved` | rsp, RegAttrib bit 1, or REG not in the function's qword int set (TLS+0x11970) | NColMdPerFuncInit takes rbp out of the initial sets when it is the frame pointer (_alloca, a large frame) |
| `trimmed` | REG not in the region's useable BV (ebx at the hook) | NColDeterminePhysregUseable's set: the initial set minus NColMdTrimUseableRegisters (r13 in funclets / with a dynamically aligned frame) |
| `interferes` | `NColFindFirstOverlappingAvailRegion(P, first, last)` and `NColDetermineCovered(R.ranges, r, L, P)`, called from the hook | c2's own full-cover test (the one DPA's preference pass makes): every range of the region inside one available range of P, with the boundary tests at a range's ends (a tuple naming P as source / destination there). Unavailable = a call's clobber, a fixed register (argument, return, shift count, division), a REGSET, or a candidate allocated before |

`layout` guards the build offsets, as M1's check does: before anything else c2's pick must be the physreg table entry of its own number and a member of the useable set as read, and the forced physreg's number must read back; else nothing is forced. For `interferes` c2force names the
earlier candidate whose region holds the register over the range, else "a call's clobber, an argument / return
register or a fixed operand" (volatile registers) or "a fixed use".

Not refused because they are only preferences: anti-preferences (r12 / rbp / r13 as a base need a SIB byte or a
disp8), the preference windows of other lifetimes (fallback B), a scratch register freed too recently (fallback C),
callee-saved before scratch (the order). A register that covers only part of the region is refused (`interferes`):
forcing a partial cover (a split chosen by NColBestCoverage) is not supported.

**Byte registers.** All 16 GPRs have a byte form with REX (spl bpl sil dil r8b..r15b are 53..64 in the byte family);
NColor never allocates ah..dh (no order list or initial set has 65..68), so the only conflict would be a fixed ah
(lahf / sahf, an 8-bit div) in the same instruction as a forced REX byte register. c2force scans c2's own listing
for an instruction naming ah/bh/ch/dh together with spl..dil / r8..r15 (`HIGH-BYTE CONFLICT`); none seen.

**Callee-saved registers, prologue and unwind [C, measured].** c2 decides the saves after register allocation from
the registers the rewritten code uses (NColRewriteCandidate's P+9 |= 0x10), and the emitter writes the prologue and
the UNWIND_INFO from them; it also shrink-wraps saves into chained .pdata fragments (tests/data/ncol/sum.c forced:
5 fragments). So a forced callee-saved register is saved, restored and described with no help, and c2force checks
it on every forced compile instead of trusting it: every callee-saved register the forced code names (any width)
must be saved by a UWOP_PUSH_NONVOL / SAVE_NONVOL(_FAR) / SAVE_XMM128(_FAR) of one of the function's fragments (or be
its frame register), else `NOT SAVED` (the forced object is then wrong and must not be used). Measured: sum64 saves
nothing, forced s=rbx saves rbx (`mov [rsp+8], rbx` + its unwind code); keep64 rbx,rdi -> r12,rbx; frame64
rbp,rbx,rdi,rsi -> r13,rbp,rbx,rdi; every real case below: nothing missing. One callee-saved effect is c2's own and
is reported, not refused: **NColPostspill** gives a callee-saved register back when the regions that use it earned
less than 3 (only recalculable regions have a finite benefit); the directive then reads `applied ... UNDONE later:
final <regs> (given back by NColPostspill)`.

### Validation (x64)

**Probes** (`tests/data/c2force/force64.cpp`, `driver64.cpp`; `tests/probes/c2force64.py`, 9 checks, run by
`run_tests` under C2_BUILD=17.00 through `c2force_x64_tests`):

- `sum64` (a leaf: every value in a scratch register): `s=rbx` **applied** (r9d -> ebx); `realize --c2 17.00
  --from-ncol --want-regs s=rbx` says **NOT FOUND** (no single or paired appearance / order edit of ncolsim gives it),
  so this forced state is out of reach of source edits. `t=rcx` applied, `n=rsp` **reserved**, `k=xmm0` **class**,
  `zz` **not reached** (no such candidate). The others move as later candidates do when a register is taken
  (a$1 rcx -> r9, t240 r11 -> r10). Unforced saves nothing; forced saves rbx (prologue and unwind).
- The derive path, without game data: the forced object's listing as "the original" (`--asm-vs`); the search
  from the unforced source finds `s$1=rbx t$1=rcx` again (its first, all-at-once trial also names a$1 and t240,
  which then get those registers anyway: `same`) and reaches edits 0.
- `across64`: `x=r10` **interferes**, no candidate holds it (the calls' clobber); `y=rbx` **interferes**, `r$1 holds
  ebx over a..e` (processed first).
- `frame64` (_alloca): `p=rbp` **reserved** (the frame pointer; useable lists no rbp).
- `keep64`: v lives across a call that may throw: rbx -> r12 **applied**, the prologue and unwind data save r12
  instead of rdi.
- **Run-time equality**: unforced and forced objects linked with driver64.cpp and run under wine print the same 35
  lines (sum64 over 14 lengths with the global it writes, across64, frame64, keep64 with a callback that throws on
  odd values, caught by keep64's caller: the exception unwinds through the forced keep64 and its forced saves).
- Determinism: two uncached forced compiles of the same directive file give the same code bytes (only .debug$S's
  timestamp differs); the compile cache keys on the directive file's text.

**`trimmed` has no probe**: an `__declspec(align(32))` local makes an rbp frame but not FUNC+0x84 != +0x80, so r13
stays useable (align64 in force64.cpp: `a=r13` applied).

**Real cases.** The x64 lifter's bench rows (lbench64) whose code is already right and whose registers or slots
are not (x64metrics shape 0, mapcost > 0): **224** rows of a retail x64 game built with cl 17.00 (the rows, their
addresses and the per-row results stay in work/, not here). Each row's function is lifted again (lift2il64's first
four variants), compiled with the traced 17.00 under the row's flags, the closest variant kept, and the directives
derived from the original's bytes by the search (`--image`), at most 30 forced compiles per function; the score is
x64check's byte compare with relocations resolved.

| outcome | rows |
|---|---|
| a register pair differs (regpairs not the identity) | 123 |
| ... **forced to 0 differences: bytes equal** | **59** (1..6 directives, most 2..3; 55 of them change the callee-saved saves) |
| ... closer, not equal (median 22 -> 6 edits; 53 with fewer differing bytes, 10 with a shape difference left) | 60 |
| ... no move brings it closer | 4 |
| only stack slots differ (the register map is the identity): "x64 slots" below (21 forced to bytes equal) | 101 |

So for 59 of the 123 register-differing functions NColor's register choice is the **only** difference: the
inverse search (realize --from-ncol, ncolsim want) has a precise target. The residuals keep a second cause: most
often the slots (the remaining mapcost with an identity register map), sometimes a refusal that shows the original's
lifetimes differ from ours (one: the original keeps a value in rdx over the range where our a0 still holds it,
`interferes`, so no choice in our lifetime structure gives it). Unwind check: no forced object of the 224 names a
callee-saved register its unwind data does not save. Files: in work/ (batch.py, results.json; not published).

### Limits (x64)

- One choice per region: the register of a region DPA returned. Partial covers (NColBestCoverage's split), the
  window stealing of NColTryToImproveAllocation, NColMakePhysregAvail's forced spills and the regions that get no
  register are not forced; nor are values NColor never sees (fixed / pre-assigned registers of the IL, the
  emitter's scratch registers).
- The derive search is greedy (one move at a time on top of the kept ones, all moves together first); two moves that
  only help together and that refuse alone are found only by the all-at-once trial.
- Stack slots: the next section (M2 on x64).

## x64 slots: cl 17.00 StackPack (milestone 2 on x64)

`slot FUNC VAR OFF` under `--c2 17.00`, with the x86 contract: VAR moves into bytes the frame already has (one
colour's slot), the frame size never changes, every move is checked as a whole layout by c2's own rules and refused
with the reason otherwise, and the later readers see the move.

```sh
# swap two locals' slots, and a local colour's q with home p1's f (the two spaces), then check the program
uv run tools/c2force.py --c2 17.00 tests/data/c2force/slots64.cpp --func many64 --force 'slot:e$=4' \
    --force 'slot:a$=0' --force 'slot:q$=p1' --force 'slot:f$=8' --run tests/data/c2force/slotdrv64.cpp -- /GS-
# derived from the original: registers first, then slots on the register-forced compile
uv run tools/c2force.py --c2 17.00 lifted.cpp --func FUN_<va> --image GAME.exe --va 0x<va> --size N \
    --write-directives FUN_<va>.c2force -- /Gy /W0 /GS-
```

**Two spaces, so OFF says which [C].** The packer gives a parameter colour's members the parameter's home, offset
8 + 8i from the entry rsp's return-address slot, and a local colour's members a packed offset ascending from 0
(slots.md 6; work/port1700/slots_map.md 2.4 f). The numbers overlap (packed 8 and home p0 are both 8), so OFF is
`pI` for home slot I (p0..p3 the register homes, p4.. stack arguments) and an integer for a packed local offset: the
`offset` column of `c2trace.py slots`; the listing's `name$ = N` is packed + A for a local (A the outgoing-argument
area) and 8 + 8i + F + pushes for a home. VAR is the listing's name (`x$`, `tv12`, `$T3`), its stem (`x`), or
`@IDX`; the x64 listing numbers a block's locals itself (`ch$1`), so the DLL names every auto by its stem `ch$` and
two of the same stem are `ambiguous` (give `@IDX`). Log lines as on x86, positions written `p1` / `16`:
`# c2force N applied FUNC v_lh1$ elem 0 size 8 p0 -> p1 slot p1 8`.

**The decision point and why [C].** ColorStackElements' own exit (100e1e5b) has 4 bytes before its `ret 8`, too few
to displace, so the hook is its caller: `StackPack::StackPacking` right after `call ColorStackElements` returns,
**10091af9** (`mov ecx, edi; mov [ebp-4], ecx`, 5 bytes; esi = this). There every element has its packed offset, the
overlay list (TLS+0x11500, one node per colour, newest first) is built, and the colour sets and LiveOnDef are not yet
freed (the loop at 10091afe frees them). Nothing has read an offset yet: StkStackAlloc then allotemps the cookie, EH
catch objects and over-aligned locals above Alloc_local (bytes no overlay holds), MdmCalculateFrameInfo sizes the frame
from Alloc_local and asks MdmUsesOneParamHomeLocation which homes are free for callee-saved saves (a home is used when
its overlay lists another SYM), and MdmInsertEntryExit gives every SYM listed with a parameter (StkGetOverlayedSyms) the
home delta F + pushes and every other local + A (slots_map.md 1.3, 3.2, 3.4). So an applied move also takes VAR out of
its node's list and appends it to the target node's (at the tail: StkUpdateOverlayOffsets reads the head); a local
node none of whose members stays gets size 0. The colour of each element is read from the colours' member sets; the
node of colour c is the (ncolours - 1 - c)-th of the list, and the count must equal the colour count (else `layout`).
Table: `force.slot` of the 17.00 build table (kind `stackpack`: `at`, `this`, the TLS offsets of FUNC, the overlay
list, the no-home switch and MOD, the FUNC / StackPack / SYM offsets; cfg line `fslot64`). `--hookchk 17.00` checks
that `at` follows `call ColorStackElements` (100e1b40), >= 5 bytes of whole instructions with no branch or return in
them, and no rel8 / rel32 branch anywhere into them.

**Legality, in this order [C]** (the rules ColorStackElements (c) 0x100e1e89..0x100e1f13 and colorElemental
0x10052ec0 apply when they place an element):

| reason | check |
|---|---|
| `missing` / `ambiguous` / `duplicate` | as on x86 (the refusal lists every element with its position) |
| `param` | VAR is a parameter (kind 5; the dummy parameters `tvN` that fill unused homes too) |
| `gs` | a colour has a GS level (/GS buffers; not checked, so refused) |
| `layout` | the overlay node count is not the colour count, or VAR is not listed in its colour's node, or its offset is outside that node's range: nothing is forced |
| `param-home` | OFF is a home and c2 offers no homes to locals here: FUNC+0x9c clear (dynamic alignment, ...) or TLS+0x116b8 set, a /GS cookie (MOD+0x396 & 1 and FUNC+0x68), GS copies (FUNC+0xe4 & 1) |
| `noslot` | no such home (`pI` past the parameter colours), VAR larger than the home's colour (align4 of the parameter's size), or no local colour's range holds [OFF, OFF + size): the frame would grow |
| `align` | a home: (8i) % (1 << (SYM+0x30 - 1)), the packer's own home test; a local: OFF % min(that, FUNC+0x4c or 16) |
| `shared` | another auto with the same storage record overlaps |
| `overlap` | an element of the same space whose final range (moved ones at their target) meets VAR's, with X in LiveOnDef[VAR] or VAR in LiveOnDef[X] or either never shares (SYM+0xa & 4: a parameter only passed on as a call argument refuses every local) |

The directives of one function are a target layout, checked as a whole as on x86 (swaps apply; a move across the two
spaces is one, `many64`'s q$ <-> f$).

**The frame check (x64 only).** Moving a local into or out of a home changes which homes are free, and c2 decides
the callee-saved saves after packing: it saves a register in a free home instead of pushing it when that is not
dearer (MdmCalculateFrameInfo's smallest-k rule, slots_map.md 3.4), and puts a shrink-wrapped save in the lowest
free home (slots.md 6.3 rule 5). So every forced compile with slot directives is compared with the same compile
without them (the register directives only): its UNWIND_INFO per .pdata fragment (allocation, pushes, frame
register, the set of saved registers, each save's offset) and `sub rsp`. If the allocation, the pushes, the frame
register or the saved set differ, the moves that touch a home are refused `frame` (all of them when none does) and the
function is compiled again without them: the frame size stays. If only a save's offset differs ("re-homed": rbx in p2
instead of p3), the move stands and the report says so: that is c2's own follow-up, and it is the original's layout
when the original's locals left the same homes free. Probe `frame64b`: t (indexed, so exact liveness) is dead before
x, y, z, which take the three homes a call-argument-only parameter does not refuse; c2 pushes rbx, rsi, rdi. x moved
into t's bytes frees a second home, and c2 would then save rbx and rsi there (`alloc 48 push rdi,rsi,rbx saves - ->
alloc 48 push rdi saves rbx,rsi`): refused `frame`. The existing callee-saved check (every callee-saved register
the code names is saved) runs on every forced object as before.

**Derive.** With `--image` / `--asm-vs` and no directives: the register search first (M3); when the result is not the
original's, c2slots traces the register-forced compile and `orig_map` reads the original's frame (orig_slots64:
homes 8 + 8i, locals packed = key + body depth - A; its info now carries each element's region, so a home and a packed
8 are told apart); every element the original has elsewhere with a majority of the votes becomes a candidate (`pI`
for a home, the packed offset for a local; a split vote, an original home that is none of ours, or a negative packed
offset is printed and not derived). A candidate is named as the DLL matches it (dllname64: the stem `x$` for the
listing's block local `x$1`, `@IDX` for a shared stem; before 2026-11-29 the listing's `x$1` was passed and refused
`missing`, so a block local's move was never kept: a probe with one, `x$1` from p2 to p3, edits 5 -> 0;
slots64.cpp has no block local). The candidates are tried as the register search tries its moves: all at once,
then each alone on top of the ones kept, the closest kept while it gets closer; a trial whose frame differs in size
(above) does not count. The budget is what `--max-compiles` leaves after the registers. `--write-directives` writes
the reg and slot lines; the dropped ones stay as comments.

**Validation.** Probes `tests/data/c2force/slots64.cpp` + `slotdrv64.cpp` (`tests/probes/c2force64.py`, 12 slot
checks with M3's 9):

- `apart64`: b$ into the empty dummy home p3 **applied** (rbx's home save follows: re-homed); x$ into a$'s home
  `overlap` (every escaped local is in every later call's may-use set, so all three conflict); zz `missing`.
- `many64` (four homes and three local colours, all live): e$ / a$ swap local slots and q$ (8 bytes, a local colour)
  / f$ (home p1) swap spaces, all four applied as one layout; e$ alone into a$'s slot `overlap`; at 2 `align`; b$ at
  16 `noslot` (no local colour there); c$ into d$'s home `overlap`.
- `keepn64`: n is only a call argument: x$ into its home `overlap` (never shares); n$ itself `param`.
- `dyn64` (a 32-byte aligned local: dynamic alignment): x$ into a home `param-home`. `gsbuf64 /GS`: `gs`.
- `frame64b`: `frame` (above). `saves64`: x$, y$ into the dummy homes applied, rbx's home save follows into p0.
- Derive: many64's forced object as "the original" (`--asm-vs`): the four moves derived from the unforced source,
  edits 0; the written file through `--directives` gives the same.
- **Run-time equality**: the applied cases (apart64, many64, saves64), forced and unforced, linked with slotdrv64.cpp
  (use64 also reports two live locals at one address) and run under wine, print the same.

**Real cases.** The 161 x64 lifter rows M3 left (above): the 101 "only stack slots differ" rows (shape 0, the
register map the identity, mapcost > 0) and the 60 "closer, not equal" ones, each derived from the original's bytes
(`--image`, registers then slots, at most 40 forced compiles) and scored by x64check's byte compare (batch and per-row
results in work/, not here).

| rows | **bytes equal** with the forced choices | the rest |
|---|---|---|
| 101 "slots only" | **21** (slot directives only, 1 to 4 lines: mostly a local into another home, the original's homes free in another order, slots.md 6.3) | 5 closer with slots applied; 75 nothing to derive: 35 have no packed element (parameters only), 40 have every element at the original's offset already |
| 60 "closer, not equal" | **22** (the M3 registers and 1 to 4 slot lines) | 38 left, 30 of them closer than with the registers alone |

So 43 more functions reach 0 byte differences (M3: 59). What blocks the other 118, from the aligned listings: 82
differ only in **a register that the majority map hides** (one value in rcx where the original has rdx while rcx and
rdx map to themselves everywhere else, so x64metrics' regpairs are the identity and the register derive names no
move): the "slots only" label was the metric's, not the cause; 16 differ in **where a callee-saved register is
saved** (a home the original left free that ours uses for a parameter or the other way round: no element moves,
slots.md 6.3; 15 of them with a hidden register too); 9 keep an element slot difference next to saves or registers;
10 have a shape difference; 2 have equal listings and 1 or 2 differing bytes (an encoding, not a choice). Refusals on
the way: 2 `overlap` (an original home where our compile keeps another live local), dropped by the trial search; no
`frame` refusal and no `NOT SAVED` in any forced object.

### Limits (x64 slots)

- Only moves into bytes the frame has (no new colour, no frame growth); not in /GS-buffer functions; parameters stay.
- The frame check refuses whole groups: every home-touching move of the function when the frame size changes (it
  does not search for the one move to drop).
- Functions whose only frame elements are parameters (StackPacking returns before ColorStackElements; most leaf and
  register-only x64 functions) have nothing to move. Their `[rsp+N]` differences are the callee-saved saves, whose
  homes c2 picks from MdmUsesOneParamHomeLocation's answer (a parameter's home referenced or not, slots.md 6.3):
  not forced (a `home` directive at MdmCalculateFrameInfo would be the next step).
- Spill slots: NColor spills to a temporary (an ordinary element, movable) or into the parameter's own home
  (NColAttemptToReuseParamHome: the parameter's element, refused `param`).
- The funclets' own frames (EhFuncletStackAlloc), the fresh-stack path (/RTC) and FrameChain builds are not read.

## x64 colours: `corder` / `cwidth` on cl 17.00 StackPack

The x86 directives, same syntax and log lines (`(rsp frame)`), under `--c2 17.00`. On x64 a slot move cannot give a
different layout of whole local colours either: a 16-byte array colour cannot move into a 4-byte colour's slot, and a
1-byte colour sits unaligned wherever allotemp puts it (align_base: no rounding for size 1).

```sh
# the 32-byte colour below the 16-byte one, a char's colour aligned to 4; check the program
uv run tools/c2force.py --c2 17.00 tests/data/c2force/colours64.cpp --func mixed64 --force 'corder:y$<x$' \
    --run tests/data/c2force/colourdrv64.cpp -- /GS-
uv run tools/c2force.py --c2 17.00 tests/data/c2force/colours64.cpp --func onechar64 --force 'cwidth:c1$=4' -- /GS-
```

**The decision point [C].** ColorStackElements 0x100e1b40: (e) the order (QSortColors when T > 0x80, a cookie or
GS copies; PartitionSortedColors in FrameChain builds, whose cold path returns to 0x100e1d93), then (f) the offset
loop at 0x100e1d93: `xor esi, esi; mov [ebx+0x11500], esi` (the overlay list reset; ebx the TLS block),
`cmp [edi+0x28], esi; jle exit`, then **0x100e1da4** `mov eax, esi; mov [ebp-0x18], esi` (5 bytes, reached once,
only with at least one colour; the loop's back edge is 0x100e1da9). That is the hook: the sort is final, no colour has
a base, and the loop then reads each 0x1c-byte record (+8 size, +0x10 the home offset, +0x14 alignment) in index
order, pushes the overlay nodes in that order and gives the members their base, so a permutation of whole records
and a wider +0x14 are what every later reader sees (StkStackAlloc, MdmCalculateFrameInfo, MdmInsertEntryExit, the
overlay queries, force_slot64's node order). 0x100e1d93 itself is taken by c2slots' "sorted" probe, whose displaced
bytes run to 0x100e1d9a, so the point sits after it. The loop runs c = 0 .. n-1 ascending: a parameter colour gets
its home (8 + 8i), a local colour `allotemp(size, align)` upward from 0, so address order is index order and colour
nparams is the lowest local slot. Table: `force.slot.colour` 100e1da4 and `cthis` edi (StackPack) in the 17.00 build
table; cfg line `fcolour64`; the StackPack / SYM offsets are fslot64's, so the point is set up with the slot point.
`--hookchk 17.00` checks it follows the overlay reset `mov [ebx+0x11500], esi`, >= 5 bytes of whole instructions
with no branch in them, and no rel8 / rel32 branch into them.

**Legality [C].** The x86 table (missing, ambiguous, nocolour, same, gs, bad, narrower, align), with x64's spaces:

| reason | x64 check |
|---|---|
| `param` | an element of a parameter colour (index < nparams: a parameter, a dummy parameter, or a local that joined a home): homes and local colours are separate spaces, and a home is never reordered or widened |
| `align` | cwidth N above the cap FUNC+0x4c (16, or the dynamic alignment's requirement), which allotemp would cut it to |
| `gs` | any colour with a GS level (/GS buffers next to the cookie, which StkAllocateSecurityCookie allotemps above them) |
| `frame` | the forced compile's frame (per .pdata fragment: allocation, pushes, frame register, the set of saved registers; `sub rsp`) is not the register-only compile's: every colour line of the function refused, compiled again without them (slot lines then get their own frame check) |

A new order or width changes allotemp's padding and so the top of the locals; when that moves F (or the saves that
fit), the frame check refuses it. Probe `onechar64`: `cwidth c1$ 16` grows the allocation 56 -> 88, refused `frame`.

**Derive (after reg and slot).** With `--image` / `--asm-vs` and no directives, when the registers and slots leave a
difference: c2slots' map of the original on the register-forced compile, the local colours only (an element the
original has in a home, region 1, takes no part), derive_colours as on x86 (cwidth N up to 16 where our base is the
original's plus 1..N-1; corder of the colours whose address order differs). The candidates are tried as the slot
moves are (all at once, then one at a time on the kept ones), once with the slot lines found before and once without
them (a colour move changes what a packed offset names); a trial whose frame is not the register-only compile's does
not count; then the slots are derived again on the best colour-forced compile. Names: the DLL's stem (`x$` for the
listing's `x$1`), `@IDX` when two elements share a stem. `--write-directives` writes the colour lines after the slot
lines (their order in the DLL's numbering).

**Validation.** `tests/data/c2force/colours64.cpp` + `colourdrv64.cpp`, 10 checks in tests/probes/c2force64.py:
`three64` (three 16-byte arrays) `x$ < z$ < y$` applied, `n < x$` param, `zz` missing; `mixed64` `y$ < x$` applied
(a 32-byte colour below a 16-byte one: x$ 48 -> 80, y$ 64 -> 48); `twoin64` x and y one colour: same; `onechar64`
(four escaping parameters, so no home is offered) `cwidth c1$ 4` applied (33 -> 36, i$ 36 -> 40), i$ 2 narrower, 3
bad, 32 align, 16 frame; `inhome64` h$ in n's home: both param; `gsbufc64 /GS` gs; derive: the forced mixed64 and
onechar64 as "the original" give `corder y$ < x$` / `cwidth c1$ 4` and edits 0, and the written file through
`--directives` the same; run-time equality under wine for three64, mixed64 and onechar64.

**Real cases.** The 118 x64 lifter rows that registers and slots left unmatched ("x64 slots: real cases" above),
derived again with colours after the registers and the slots (`--image`, at most 60 forced compiles; batch and per-row
results in work/, not here): **no colour line derived in any row, so none reaches 0 byte differences through
colours** (before and after: 0 of 118; no row's forced result changed). The packing itself is why: 56 rows have no
packed local (parameters only), 61 have at most one local colour (a single frame element at packed offset 0, where
the original has it too), and the one row with three local colours differs in two elements the original keeps in
parameter homes, which is a home / slot difference, not a colour order. Those functions have their locals in the
homes; what keeps the 118 apart is what the slot work found (a register the majority map hides, where a
callee-saved register is saved, shape), not the colour order or width.

### Limits (x64 colours)

- Only local colours, only orders and widths of the colours c2 made (no colour split or joined, no element moved
  between colours: that is `slot`); homes, /GS buffers, the cookie, EH objects and over-aligned locals (allotemped
  after the packer) stay where c2 puts them.
- A frame change refuses every colour line of the function together.

