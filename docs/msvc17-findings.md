# MSVC 17.00 (`cl 17.00.61030` x64) Operand-Order Findings

Notes on the compiler back end (`c2.dll` 17.00.61030, `x86_amd64` cross-compiler) observed while building this companion predictor on top of [NoahBPeterson/c2scope](https://github.com/NoahBPeterson/c2scope).

These notes describe the behaviour of Microsoft's compiler as observed through `c2scope`'s tools; names of `c2` functions come from Microsoft's public symbols, via `c2scope`. Observed with `c2scope` at commit `b13f1b2`.

## Scope & Attribution

- **From `c2scope` (upstream, MIT):** `c2.dll` hooking (`c2trace.py`), `tools/c2builds/17.00.61030-x64.json` struct/opcode offset tables, the 32-key symbol allocator replay model, and base `h16` / `op_weight` formulas.
- **Documented & built here (DovaSin):** SSE `OPINTRINSIC` (`+0x5d`) and `OPARG` (`+0x17`) recursive tree weights, SSE select (`pand`/`pandn`/`por`) copy-cost scoring, full pass-2 integer subtree linearization (`[base+0]`, single-def `OPASSIGN`, `x + (-const)` as `OPSUB`), and the register-independent x64 symbolic operand-order reader (`Vals`).

---

## 1. `OptHashNode` Weight Formula

During pass 2 (`OptFuncExpr` / `OptLeftWeightTree`), `c2` canonicalizes commutative integer and intrinsic expressions by sorting operands with a stable descending `MscMergeSort` on a 32-bit packed weight:

```text
weight = (SU << 24) | (count << 16) | hash16
```

- **`SU`** (bits 31..24): Sethi-Ullman / tree-depth byte. Because `SU` occupies the top byte and `count` the next byte, any symbol-key edit (which only moves `hash16`) can only reorder operands whose `(SU, count)` pair ties. If a target binary orders an operand with a lower `(SU, count)` ahead of a higher one, the expression shape itself differs and no key-only shaping edit can swap them.
- **`count`** (bits 23..16): leaf/subtree node count.
- **`hash16`** (bits 15..0): 16-bit hash derived from leaf symbol keys, folded constants, and opcode deltas. Equal 32-bit weights preserve traced entry order (stable sort).

### 1.1 Base Leaf Weights

| Operand kind | `hash16` | `count` | `SU` | Notes |
|---|---:|---:|---:|---|
| Constant (`OPICONST`, `0x4f7`) | `fold16(raw64)` | `0` | `0` | `v32 = (v64 ^ (v64 >> 32)) & 0xffffffff`; `(v32 ^ (v32 >> 16)) & 0xffff` |
| Named / frame / glob symbol | `h16(key)` | `1` | `0` | `e = (key >> 16) ^ (key & 0xffff)`; `(((e << 5) >> 16) ^ ((e & 0x7ff) << 5)) & 0xffff` |
| Temp without single def | `(key << 6) & 0xffff` | `1` | `0` | `skind == 3` (`tmp` / `hash` class) |
| Global address (`OPGLOBAL`, `0x4fd`, type `0x1008`) | `key & 0xffff` | `1` | `0` | Read as a value uses `h16(key)` |
| Alias marker (`OPSYMSET` / `pasN`, `0x50c`) | `0` | `1` | `0` | |

### 1.2 SSE `OPINTRINSIC` Weights & Select Model

In `cl 17.00.61030` (`IL_OPBASE = 0x4f6`):

- **`OPINTRINSIC` (`0x553`)** contributes an opcode delta of `0x553 - 0x4f6 = +0x5d`.
- **`OPARG` (`0x50d`)** contributes an opcode delta of `0x50d - 0x4f6 = +0x17`.
- **Leaf wrapped in `OPARG`**:
  ```text
  w_arg(leaf) = (1 << 16) | ((hash(leaf) + 0x17) & 0xffff)
  ```
  For a `[base + 0]` memory load feeding an `OPARG`, the hash component is `8 + (hash(base) << 8)` (so `base` carries multiplier `256`).
- **Binary `OPINTRINSIC` node**:
  - `hash(node) = (w(arg0) + 2 * w(arg1) + 0x5d) & 0xffff`
  - When wrapped as an `OPARG` feeding a parent intrinsic, the `OPARG` adds `+0x17`, giving the combined recursive step:
    ```text
    w_arg(node) = ((1 + cnt0 + cnt1) << 16) | ((w0 + 2 * w1 + 0x74) & 0xffff)
    ```
  - `SU` for an `OPINTRINSIC` tuple receives `+5` on top of `max(su_0, su_i + 1)`.
- **Commutativity gating (`Intrin_attrs` `0x800000`)**:
  - Only intrinsics whose attribute flags include `0x800000` are passed to `MscMergeSort` for operand reordering (and logged as `OPINTRINSIC` pass-2 `sort` events by `c2scope`).
  - For commutative SSE select trios (`por(pand(mask, val), pandn(mask, false_val))`), comparing `w_arg(val)` vs `w_arg(mask)` predicts `pand` operand order (`V` vs `M`), and comparing the sorted `pand` weight against the `pandn` weight predicts `por` operand order (`A` vs `N`).
  - Select register-copy cost weights `VA`/`VN`/`MA`/`MN` depending on whether the value temp has later uses (`LIVE = {1, 2, 1, 1}`, `LAST = {0, 1, 1, 1}`).

### 1.3 Integer Subtree Rules

For integer expressions at pass 2 entry, `conv.cpp` / `conv.py` compute exact linear hash forms `C0 + sum(mult * G(key))` across arbitrarily nested subtrees:

1. **Memory operands (`OPBASED`, `0x4fe`)**:
   - `[leaf_base + disp]` -> `hash = (fold16(disp) + 8 + (h(base) << 8)) & 0xffff`, inheriting `count` and `SU` from `base` (multiplier on `base`'s key terms becomes `256`, or `512` for a second memory operand).
   - `[tree_base + 0]` -> inherits the `base` tuple's full `(hash, count, SU)` unchanged (only zero displacement was observed weighted as a tree base).
2. **Single-definition `OPASSIGN` (`0x510`)**:
   - A temporary (`skind == 3`) with a single defining tuple weighs as that defining tuple.
   - If the defining tuple is `OPASSIGN` with a single source, it is a plain copy and weighs identically to its copied source.
3. **`x + (-const)` weighed as `OPSUB`**:
   - In `OPADD`, when the second real operand is a negative `OPICONST` (`0x4f7`), `c2` weighs it as `OPSUB` (`0x52d`) with the negated positive constant `fold16(-c)`.
4. **General tuple & n-ary chains**:
   - Same-op commutative chains (`OPADD`, `OPMUL`, `OPAND`, `OPOR`, `OPXOR`) are flattened into one n-ary node sorted descending by `(SU << 24) | (count << 16) | hash16`.
   - Tuple hash: `(opc - 0x4f6) + sum((h(src_i) << (i & 7)))`, `count = 1 + sum(cnt_i)`, `SU = max(su_0, su_i + 1)`.

---

## 2. Register-Independent x64 Integer Operand-Order Reader

Comparing operand order between a target disassembly and a candidate disassembly cannot rely on register names (`rax` vs `r8d`) because register allocation differs between drafts. `conv.cpp` / `conv.py` solve this with a shared symbolic value graph (`Vals`) across both columns of a side-by-side listing:

1. **Relocation normalization**: Before tracking values, rows differing only by `[rip -> NAME]` vs `[rip]` or large image displacements (`+ 0x...`) are unified so both columns produce identical symbolic memory addresses.
2. **Hash-consed symbolic execution (`asm_values`)**:
   - Each column is scanned top-to-bottom tracking per-register symbolic values, register version IDs, and use counts.
   - Affine integer operations (`add`, `sub`, `lea`, `inc`, `dec`, `neg`, `shl`/`sal`, `imul r, r, imm`) normalize into flattened sorted linear forms `lin(c + sum(k * v))`.
   - Commutative/associative ops (`and`, `or`, `xor`, `imul`, `test`) normalize into sorted canonical sets (`comm`), including packed SSE bitwise/commutative ops (`X64_VBIT`, `X64_VCOMM`) so an upstream SSE swap does not cascade into mismatched downstream integer values.
   - Zero idioms (`xor r, r`, `sub r, r`) resolve to constant `0`; volatile registers (`rax`, `rcx`, `rdx`, `r8`–`r11`, `xmm0`–`xmm5`) are clobbered at `call`.
   - Every commutative binary instruction (`bin`) and SIB `[base + index*1 + disp]` (`sib`) records a `Site` with its operand values and `(kind, fam, size/disp)` key.
3. **Chain unrolling**:
   - Single-definition, single-use same-family chains (e.g. `a + b + c`) are unrolled in evaluation order to a single root `Site` with its full operand value list.
4. **Cross-column pairing & permutation extraction**:
   - Target and candidate roots are grouped by `(kind, family, extra, tuple(sorted(operand_values)))` and matched by ordinal when counts agree on both sides.
   - Because `Vals` is shared across both columns, matching the target's ordered value list against the candidate's ordered value list yields the exact target permutation (`same` / `swap` / n-ary index vector) completely independent of register names.
5. **Linking back to pass-2 sorts**:
   - Pass-2 `sort` events match to codegen IL (`dop2_Codegen`) sites via leaf keys and single-def/single-use tree source keys (`dkey`, `dkey2`), preferring same-line matches first (with line-relaxed fallback for `sib` address sites).
   - Codegen IL sites link to candidate listing roots through the final IL (`EncEmitFunc`): each site to the one root of its `(kind, size/disp, arity)` made from its tuple (section 4.3). A trace without the final IL reads a kind group only when all its listing verdicts agree.
   - Forced two-address sites (`x = x op y` in IL or `test` with memory) are skipped because codegen dictates their operand order regardless of sort weight, and so are `[a + b]` address sorts with a memory operand (section 4.2).
   - Permutations that violate `(SU, count)` ordering are flagged as `shape` mismatches rather than key-solvable targets.

---

## 3. Build-Specific vs. Universal Constants

In `c2scope`, compiler internals are parameterized per `c2.dll` build in `tools/c2builds/*.json` (for example `17.00.61030-x64.json` vs `15.00.30729.1.json` or `13.10.3077.json`).

| Component | Scope | Notes / `c2builds/*.json` Source |
|---|---|---|
| `OptHashNode` packing `(SU << 24) \| (count << 16) \| hash16` | Universal (checked on 17.00) | Core `OptLeftWeightTree` / `MscMergeSort` descending stable comparator |
| `h16(key)` & `(key << 6) & 0xffff` | Universal across traced builds | `symkeys.py` (`h16`, `op_weight`) |
| 32-key allocator blocks & free-list reuse | Universal (free-map differs) | `symkeys.py`; `nofree` / `symkeys_free_map` per build |
| `Intrin_attrs & 0x800000` commutativity flag | Build-checked (`17.00`) | Gates pass-2 `OPINTRINSIC` sort hook logging |
| `IL_OPBASE = 0x4f6` (`opcount`) & opcode IDs (`0x4f7`–`0x553`) | **Build-specific** | `dll.opcount`, `opnames` in `17.00.61030-x64.json` (e.g., `+0x5d` for `0x553`, `+0x17` for `0x50d`) |
| `OPICONST` / `OPBASED` / `OPREG` / `OPASSIGN` IDs | **Build-specific** | `opnames` table in `c2builds/*.json` |
| Tuple & `SYM` field offsets (`extin +0x48`, `snum +0x20`, `licon +0x28`, `lmd +0x38`, `skind +8`) | **Build-specific** | `dll` section in `17.00.61030-x64.json` (`ILK_INTRIN_WORD = 18`, `ILK_KEY_WORD = 8`, `sdef +0x18`) |
| TLS `_CurFunc` (`+0xdccc`) & hook RVAs (`dop2_Codegen`, `opt`, `sort`) | **Build-specific** | `tls`, `functions`, `hooks.symkeys` in `17.00.61030-x64.json` |
| `symkeys_free_map` & `symkeys_kind_shift` | **Build-specific** | `17.00.61030-x64.json` (`kinds`, `symkeys_free_map`) |

---

## 4. Operand Orders the Listing Cannot Show (Probe-Verified)

Both rules were measured with small probe functions built by `cl 17.00.61030` x64 at `/O2`, with the IL traced at
`dop2_Codegen`, `dop2_PostLowerPreRegAllocGlobalOpts`, `NColor` and `EncEmitFunc`. The predictor does not read these
sites: their code is the same for either sort order.

### 4.1 SSE Write-Back: `addps` / `mulps` / `addpd` / `mulpd`

- The pass-2 sort order reaches `dop2_Codegen` unchanged, and `Lower` keeps it: `t = a OP b` becomes
  `movap? tN, a` + `op tN, b` (the first sorted operand is copied into the destination).
- At the start of `dop2_PostLowerPreRegAllocGlobalOpts` (before `Globregs` / `NColor`, so not the register
  allocator), when the result is copied back into the variable that was sorted **second** (`x = y OP x`), the copy
  and the operation are rewritten so that `x` is the destination: `movap? tN, x` + `op tN, y`.
- Only `addps`, `mulps`, `addpd` and `mulpd` (intrinsics 439, 443, 603, 611) do this. `andps` / `andpd` / `pand`,
  `orps` / `orpd` / `por`, `xorps` / `xorpd` / `pxor`, `minps` / `maxps` / `minpd` / `maxpd`, `cmpeqps` and the
  packed-integer ops (`paddb/w/d/q`, `pmullw`, `pmuludq`, `pcmpeqd`, `pminub`, `pmaxsw`, `pavgb`) keep the sorted
  order even when written back.
- Probe: every commutative SSE intrinsic in loop and straight-line variants, both operand spellings, both
  declaration orders. Every write-back into the second operand was swapped for the four ops above and none for the
  others; the other operand's liveness made no difference (swapped when it stays live and when it dies). Real code:
  20 of 20 such sites swapped, no other site.
- So a write-back site (into either operand) always shows `op x, y`: its sort order cannot be read.
- Detection from the `dop2_Codegen` IL: the `OPINTRINSIC`'s result reaches, through `OPASSIGN` copies, a variable
  that one of its operands was read from (through `OPARG` / `OPASSIGN` copies).

### 4.2 Addresses `[pointer + value loaded from memory]`

- An address sum whose sorted operands include a memory read (`p + *q`: a kind-6 operand in the sort event) is
  built with the loaded value as the **index**, whatever the sort says, when the address is a store target or an
  `lea` result.
- Probe `p + *q`, the sort moved both ways by dead initialised locals in front of `p`:

| use of the address | sort: load first | sort: load second |
|---|---|---|
| store `*(T*)(p + *q) = v` | index | index |
| `lea` `(intptr_t)(p + *q)` | index | index |
| read `v = *(T*)(p + *q)` | base | index |

- Loop strength reduction rebuilds such an address too (`a[i]` with a loaded array pointer becomes
  `[offset + loaded pointer]`), and it then ignores the sort for reads as well. So every `[a + b]` sort with a memory
  operand is left unread, not only stores and `lea`.
- Plain two-operand integer ops with a memory operand are not affected (read right in tests; 1 real swap among them).

### 4.3 Linking IL Sites to Listing Instructions

- The scheduler moves look-alike instructions, so pairing the k-th codegen site of a kind with the k-th listing
  root (the earlier ordinal pairing) links some sites to the wrong instruction.
- The `--ilk` trace now also dumps the IL at `EncEmitFunc` (a 4th block; EH funclets follow it). An integer tuple
  keeps its identity from `dop2_Codegen` to the encoder, so each site links to the instruction the compiler made
  from it: the final IL is aligned with our listing by mnemonic (difflib matching blocks; pseudo-ops `_x`, EH state
  markers and `npad` left out), and a site is read only when exactly one listing root of its kind comes from its
  tuple.
- An older trace without that block falls back to reading a kind group only when all its listing verdicts agree, so
  no site needs linking.
- Test set (301 functions): 0 wrong answers either way; with the final IL the integer reader reads 537 sorts
  (53 real swaps), without it 313 (27).
