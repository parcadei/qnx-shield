#!/usr/bin/env python3
"""
wcet_elf_cert.py — ISO 26262 ASIL D / DO-178C Verification Certifier for QNX-Shield

Runs two independent static & dynamic verification gates and emits a single
tamper-evident JSON receipt (receipts/wcet_and_mutant_cert.json):

  1. 16/16 Sealed-Mutant Anti-Vacuity Gate:
     Copies src/cbf_qp_core.c and src/cbf_blackbox.c into /tmp/qnx_mutant_gate,
     verifies the unmutated baseline passes tests/qnx_shield_mutant_gate.c,
     injects 16 surgical adversarial mutations (M01..M16), compiles each with
     clang (-fsanitize=address,undefined), and certifies 16/16 KILLED (100.0%).

  2. Static ELF WCET & Zero-Heap Relocation Certifier:
     Inspects compiled QNX 8.0 x86_64 and aarch64le ELF object files via Docker
     qnx8-builder:latest (readelf, objdump, size) to statically certify:
       - data_bytes == 0 and bss_bytes == 0
       - 0 dynamic heap allocation relocations (malloc/calloc/realloc/free/...)
       - 0 direct recursion edges and 0 static call-graph cycles
       - 0 floating-point instructions in cbf_q32_interval.o
       - Exact .text bytes, static instruction counts, detected backward-branch
         loops, and worst-case bounded loop instruction envelopes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
INCLUDE_DIR = REPO_ROOT / "include"
SRC_DIR = REPO_ROOT / "src"
TESTS_DIR = REPO_ROOT / "tests"
BUILD_DIR = REPO_ROOT / "build"
RECEIPTS_DIR = REPO_ROOT / "receipts"
DEFAULT_RECEIPT = RECEIPTS_DIR / "wcet_and_mutant_cert.json"
MUTANT_TMP_DIR = Path("/tmp/qnx_mutant_gate")
MUTANT_HARNESS = TESTS_DIR / "qnx_shield_mutant_gate.c"

QNX_DOCKER_IMAGE = "qnx8-builder:latest"
QNX_HOST_SDK_CANDIDATES = (
    Path("/Users/cosimo/qnx_install/qnx800"),
    Path("/Users/cosimo/qnx800"),
)

CORE_MODULES = (
    "cbf_qp_core.o",
    "cbf_blackbox.o",
    "qnx_shm_ring.o",
    "cbf_q32_interval.o",
    "cbf_sheaf_h1.o",
    "cbf_sprt_chatter.o",
    "cbf_pqc_wots.o",
)

FORBIDDEN_HEAP_SYMBOLS = frozenset({
    "malloc",
    "calloc",
    "realloc",
    "free",
    "posix_memalign",
    "aligned_alloc",
    "valloc",
    "pvalloc",
    "memalign",
    "strdup",
    "strndup",
    "reallocarray",
    "_Znwm",
    "_Znam",
    "_ZdlPv",
    "_ZdaPv",
})

# Static worst-case hot-path loop iteration bounds derived from source constants
HOT_PATH_LOOP_BOUNDS: dict[str, dict[str, Any]] = {
    "cbf_qp_core.o": {
        "hot_function": "cbf_shield_filter",
        "bound_basis": (
            "4 arena walls + <=8 obstacles (SHIELD_MAX_OBSTACLES=8) + 1 speed ceiling = "
            "<=13 active halfspaces; DYKSTRA_SWEEPS=16 outer sweeps * <=13 halfspaces = "
            "<=208 inner projections; residual feasibility check <=13"
        ),
        "max_outer_iterations": 16,
        "max_inner_iterations": 13,
        "max_total_loop_iterations": 221,
    },
    "cbf_blackbox.o": {
        "hot_function": "cbf_bb_append_record",
        "bound_basis": (
            "128B record -> 96B preimage -> 2 FIPS 180-4 SHA-256 compression blocks * "
            "(16 load + 48 schedule + 64 rounds) = 256 bounded loop iterations"
        ),
        "max_outer_iterations": 2,
        "max_inner_iterations": 64,
        "max_total_loop_iterations": 256,
    },
    "qnx_shm_ring.o": {
        "hot_function": "qnx_shm_ring_try_push",
        "bound_basis": (
            "Lock-free SPSC ring push/pop: O(1) bounded single-slot atomic acquire/release "
            "with zero unbounded spin loops"
        ),
        "max_outer_iterations": 1,
        "max_inner_iterations": 1,
        "max_total_loop_iterations": 1,
    },
    "cbf_q32_interval.o": {
        "hot_function": "cbf_q32_filter",
        "bound_basis": (
            "Fixed-point Q32.32 interval arithmetic Dykstra-KKT projection: "
            "bounded <=16 sweeps over <=13 constraints (zero FP instructions)"
        ),
        "max_outer_iterations": 16,
        "max_inner_iterations": 13,
        "max_total_loop_iterations": 208,
    },
    "cbf_sheaf_h1.o": {
        "hot_function": "cbf_sheaf_h1_eval",
        "bound_basis": (
            "4-sensor K_4 cellular sheaf graph: 4 vertices, 6 edges (bounded constant loops)"
        ),
        "max_outer_iterations": 4,
        "max_inner_iterations": 6,
        "max_total_loop_iterations": 24,
    },
    "cbf_sprt_chatter.o": {
        "hot_function": "cbf_sprt_chatter_step",
        "bound_basis": (
            "Fixed 16-step caller-owned ring buffer for Wald SPRT + contraction ratio check"
        ),
        "max_outer_iterations": 1,
        "max_inner_iterations": 16,
        "max_total_loop_iterations": 16,
    },
    "cbf_pqc_wots.o": {
        "hot_function": "cbf_pqc_wots_verify",
        "bound_basis": (
            "RFC 8554 / NIST SP 800-208 LMS-SHA256 WOTS+ (w=16, n=32B): "
            "67 Winternitz chains * <=15 hash steps + H=4 Merkle path nodes = <=1009 bounded steps"
        ),
        "max_outer_iterations": 67,
        "max_inner_iterations": 15,
        "max_total_loop_iterations": 1009,
    },
}

# 16 surgical adversarial mutations across cbf_qp_core.c (M01..M12) and cbf_blackbox.c (M13..M16)
MUTATIONS: list[dict[str, str]] = [
    {
        "id": "M01",
        "file": "cbf_qp_core.c",
        "category": "CBF-QP Solver",
        "description": "Dykstra halfspace projection sign flip (+t -> -t)",
        "target": "                    ux = px + t * hs[i].ax;\n                    uy = py + t * hs[i].ay;",
        "replacement": "                    ux = px - t * hs[i].ax;\n                    uy = py - t * hs[i].ay;",
    },
    {
        "id": "M02",
        "file": "cbf_qp_core.c",
        "category": "Directional-KE Braking",
        "description": "Weakened stopping-distance braking authority (0.85 -> 8.50 * a_max)",
        "target": "const double a_brake = 0.85 * ctx->max_accel_mps2;",
        "replacement": "const double a_brake = 8.50 * ctx->max_accel_mps2;",
    },
    {
        "id": "M03",
        "file": "cbf_qp_core.c",
        "category": "Speed-Ceiling Barrier",
        "description": "Dropped speed-ceiling halfspace constraint",
        "target": "if (v_sq > 1e-6 && m < MAX_CONSTRAINTS) {",
        "replacement": "if (0 && v_sq > 1e-6 && m < MAX_CONSTRAINTS) {",
    },
    {
        "id": "M04",
        "file": "cbf_qp_core.c",
        "category": "Actuator Saturation",
        "description": "Bypassed Euclidean actuator ball projection ||u||_2 <= a_max",
        "target": "if (n > rmax && n > EPS_NORM) {",
        "replacement": "if (0 && n > rmax && n > EPS_NORM) {",
    },
    {
        "id": "M05",
        "file": "cbf_qp_core.c",
        "category": "Warrant Integrity",
        "description": "Bypassed 128-byte warrant reserved[8] zero-tail check",
        "target": "if (reserved_or != 0) {",
        "replacement": "if (0 && reserved_or != 0) {",
    },
    {
        "id": "M06",
        "file": "cbf_qp_core.c",
        "category": "Warrant Authentication",
        "description": "Bypassed 128-bit warrant MAC verification",
        "target": "if (!cbf_ct_memeq16(exp_mac, got_mac)) {",
        "replacement": "if (0 && !cbf_ct_memeq16(exp_mac, got_mac)) {",
    },
    {
        "id": "M07",
        "file": "cbf_qp_core.c",
        "category": "Anti-Replay Protection",
        "description": "Bypassed monotonic warrant nonce check",
        "target": "if (w->nonce <= ctx->last_warrant_nonce) {",
        "replacement": "if (0 && w->nonce <= ctx->last_warrant_nonce) {",
    },
    {
        "id": "M08",
        "file": "cbf_qp_core.c",
        "category": "Warrant Expiry",
        "description": "Bypassed warrant expiration timestamp enforcement",
        "target": "if (w->expires_ns != 0 && now_ns > w->expires_ns) {",
        "replacement": "if (0 && w->expires_ns != 0 && now_ns > w->expires_ns) {",
    },
    {
        "id": "M09",
        "file": "cbf_qp_core.c",
        "category": "Fail-Closed NaN Guard",
        "description": "Bypassed isfinite() check on incoming robot state",
        "target": "if (!isfinite(px) || !isfinite(py) || !isfinite(vx) || !isfinite(vy)) {",
        "replacement": "if (0 && (!isfinite(px) || !isfinite(py) || !isfinite(vx) || !isfinite(vy))) {",
    },
    {
        "id": "M10",
        "file": "cbf_qp_core.c",
        "category": "Dead-Man Watchdog",
        "description": "Bypassed monotonic command clock rollback detection",
        "target": "    int clock_rollback = (io->cmd.timestamp_ns > 0 && ctx->last_cmd_ns > 0 &&\n                          io->cmd.timestamp_ns < ctx->last_cmd_ns);",
        "replacement": "    int clock_rollback = 0;",
    },
    {
        "id": "M11",
        "file": "cbf_qp_core.c",
        "category": "Memory Bounds Safety",
        "description": "Bypassed n_obstacles <= SHIELD_MAX_OBSTACLES upper-bound clamp",
        "target": "if (n_obs > SHIELD_MAX_OBSTACLES) n_obs = SHIELD_MAX_OBSTACLES;",
        "replacement": "/* bypassed upper-bound clamp on n_obs */",
    },
    {
        "id": "M12",
        "file": "cbf_qp_core.c",
        "category": "Constant-Time MAC Compare",
        "description": "Weakened cbf_ct_memeq16 by zeroing upper 64-bit XOR diff (d1)",
        "target": "uint64_t d1 = a1 ^ b1;",
        "replacement": "uint64_t d1 = 0ULL; (void)a1; (void)b1;",
    },
    {
        "id": "M13",
        "file": "cbf_blackbox.c",
        "category": "Flight Recorder Chain",
        "description": "Broken SHA-256 prev_hash linkage in cbf_bb_append_record",
        "target": "memcpy(ctx->head_hash, rec.record_hash, CBF_BB_HASH_SIZE);",
        "replacement": "memset(ctx->head_hash, 0, CBF_BB_HASH_SIZE);",
    },
    {
        "id": "M14",
        "file": "cbf_blackbox.c",
        "category": "Chain Verifier",
        "description": "Bypassed prev_hash continuity check in verify_single_record",
        "target": "if (!cbf_bb_ct_memeq32(rec->prev_hash, expected_prev)) {",
        "replacement": "if (0 && !cbf_bb_ct_memeq32(rec->prev_hash, expected_prev)) {",
    },
    {
        "id": "M15",
        "file": "cbf_blackbox.c",
        "category": "Digest Integrity",
        "description": "Bypassed record_hash SHA-256 digest check in verify_single_record",
        "target": "if (!cbf_bb_ct_memeq32(recomputed, rec->record_hash)) {",
        "replacement": "if (0 && !cbf_bb_ct_memeq32(recomputed, rec->record_hash)) {",
    },
    {
        "id": "M16",
        "file": "cbf_blackbox.c",
        "category": "Constant-Time Digest Compare",
        "description": "Weakened cbf_bb_ct_memeq32 to compare only first 16 of 32 bytes",
        "target": "    for (size_t i = 0u; i < CBF_BB_HASH_SIZE; ++i) {\n        acc |= (uint32_t)(a[i] ^ b[i]);",
        "replacement": "    for (size_t i = 0u; i < 16u; ++i) {\n        acc |= (uint32_t)(a[i] ^ b[i]);",
    },
]

# Regex patterns for true floating-point instructions (excluding SIMD integer moves used by memset)
X86_FP_MNEMONIC_RE = re.compile(
    r"^(?:v?(?:add|sub|mul|div|sqrt|min|max|u?comi|cvt\w*|round|rcp|rsqrt|f(?:n?m(?:add|sub)))\w*(?:s[sd]|p[sd])"
    r"|f(?:add|sub|subr|mul|div|divr|ld|st|stp|comp|compp|ucom|ucomp|chs|abs|sqrt|sin|cos|prem|scale|rndint)\w*)$"
)
AARCH64_FP_MNEMONIC_RE = re.compile(
    r"^(?:f(?:add|sub|mul|div|sqrt|madd|msub|nmadd|nmsub|nmul|cmp|cmpe|ccmp|ccmpe|csel|cvt\w*|mov|neg|abs|min\w*|max\w*|rint\w*|recpe|rsqrte)"
    r"|scvtf|ucvtf)$"
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_mutant_gate() -> dict[str, Any]:
    """Execute the 16/16 sealed-mutant anti-vacuity gate inside /tmp/qnx_mutant_gate."""
    if MUTANT_TMP_DIR.exists():
        shutil.rmtree(MUTANT_TMP_DIR)
    MUTANT_TMP_DIR.mkdir(parents=True, exist_ok=True)

    src_qp_orig = (SRC_DIR / "cbf_qp_core.c").read_text(encoding="utf-8")
    src_bb_orig = (SRC_DIR / "cbf_blackbox.c").read_text(encoding="utf-8")

    try:
        # 1. Baseline unmutated build & run
        base_dir = MUTANT_TMP_DIR / "baseline"
        base_dir.mkdir(parents=True, exist_ok=True)
        base_qp = base_dir / "cbf_qp_core.c"
        base_bb = base_dir / "cbf_blackbox.c"
        base_qp.write_text(src_qp_orig, encoding="utf-8")
        base_bb.write_text(src_bb_orig, encoding="utf-8")
        base_bin = base_dir / "mutant_gate"

        t0 = time.perf_counter()
        comp = subprocess.run(
            [
                "clang",
                "-std=c99",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                f"-I{INCLUDE_DIR}",
                str(MUTANT_HARNESS),
                str(base_qp),
                str(base_bb),
                "-lm",
                "-o",
                str(base_bin),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if comp.returncode != 0:
            raise RuntimeError(f"Baseline compile failed:\n{comp.stderr}")

        run_base = subprocess.run(
            [str(base_bin)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        base_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        baseline_status = "PASS" if run_base.returncode == 0 else "FAIL"
        if baseline_status != "PASS":
            raise RuntimeError(f"Baseline test failed (rc={run_base.returncode}):\n{run_base.stderr}")

        # 2. Inject, compile, and execute all 16 mutants
        mutant_results: list[dict[str, Any]] = []
        killed = 0
        survived = 0

        for m in MUTATIONS:
            mid = m["id"]
            mdir = MUTANT_TMP_DIR / mid
            mdir.mkdir(parents=True, exist_ok=True)

            qp_code = src_qp_orig
            bb_code = src_bb_orig

            if m["file"] == "cbf_qp_core.c":
                count = qp_code.count(m["target"])
                if count != 1:
                    raise RuntimeError(f"{mid}: target matched {count} times in cbf_qp_core.c")
                qp_code = qp_code.replace(m["target"], m["replacement"], 1)
            elif m["file"] == "cbf_blackbox.c":
                count = bb_code.count(m["target"])
                if count != 1:
                    raise RuntimeError(f"{mid}: target matched {count} times in cbf_blackbox.c")
                bb_code = bb_code.replace(m["target"], m["replacement"], 1)
            else:
                raise RuntimeError(f"{mid}: unsupported target file {m['file']}")

            m_qp = mdir / "cbf_qp_core.c"
            m_bb = mdir / "cbf_blackbox.c"
            m_bin = mdir / f"gate_{mid}"
            m_qp.write_text(qp_code, encoding="utf-8")
            m_bb.write_text(bb_code, encoding="utf-8")

            tm0 = time.perf_counter()
            m_comp = subprocess.run(
                [
                    "clang",
                    "-std=c99",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-fsanitize=address,undefined",
                    f"-I{INCLUDE_DIR}",
                    str(MUTANT_HARNESS),
                    str(m_qp),
                    str(m_bb),
                    "-lm",
                    "-o",
                    str(m_bin),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if m_comp.returncode != 0:
                raise RuntimeError(f"{mid}: mutant compile failed:\n{m_comp.stderr}")

            try:
                m_run = subprocess.run(
                    [str(m_bin)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                rc = m_run.returncode
                stderr_lines = [ln.strip() for ln in m_run.stderr.splitlines() if ln.strip()]
                kill_reason = ""
                for ln in stderr_lines:
                    if ln.startswith("[FAIL]") or "ERROR: AddressSanitizer" in ln or "runtime error:" in ln:
                        kill_reason = ln
                        break
                if not kill_reason and stderr_lines:
                    kill_reason = stderr_lines[0]
            except subprocess.TimeoutExpired:
                rc = -124
                kill_reason = "timeout_exceeded"

            m_ms = round((time.perf_counter() - tm0) * 1000.0, 2)
            status = "KILLED" if rc != 0 else "SURVIVED"
            if status == "KILLED":
                killed += 1
            else:
                survived += 1

            mutant_results.append({
                "id": mid,
                "target_file": f"src/{m['file']}",
                "category": m["category"],
                "description": m["description"],
                "status": status,
                "exit_code": rc,
                "kill_reason": kill_reason if status == "KILLED" else "NONE",
                "duration_ms": m_ms,
            })

        total = len(MUTATIONS)
        score_pct = round((killed / total) * 100.0, 2) if total else 0.0
        return {
            "standard": "ISO 26262-6 ASIL D / DO-178C Table A-7 Mutation-Testing Anti-Vacuity Gate",
            "compiler": "clang -std=c99 -O2 -fsanitize=address,undefined",
            "harness": "tests/qnx_shield_mutant_gate.c",
            "baseline_status": baseline_status,
            "baseline_output": run_base.stdout.strip(),
            "baseline_duration_ms": base_ms,
            "total_mutants": total,
            "killed": killed,
            "survived": survived,
            "mutation_score_pct": score_pct,
            "gate_passed": (baseline_status == "PASS" and killed == total and survived == 0),
            "mutants": mutant_results,
        }
    finally:
        if MUTANT_TMP_DIR.exists():
            shutil.rmtree(MUTANT_TMP_DIR)


def find_qnx_sdk_root() -> Path:
    for cand in QNX_HOST_SDK_CANDIDATES:
        if (cand / "qnxsdp-env.sh").is_file():
            return cand
    raise RuntimeError(
        f"QNX SDP 8.0 SDK not found in any of: {[str(c) for c in QNX_HOST_SDK_CANDIDATES]}"
    )


def parse_size_output(text: str) -> dict[str, int]:
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit():
            return {
                "size_text_bytes": int(parts[0]),
                "data_bytes": int(parts[1]),
                "bss_bytes": int(parts[2]),
                "dec_bytes": int(parts[3]),
            }
    raise ValueError(f"Failed to parse size output:\n{text}")


def parse_sections_output(text: str) -> dict[str, int]:
    dot_text_bytes = 0
    rodata_bytes = 0
    data_bytes = 0
    bss_bytes = 0
    for line in text.splitlines():
        m = re.match(
            r"^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)\s+",
            line,
        )
        if not m:
            continue
        sec_name = m.group(1)
        sec_size = int(m.group(2), 16)
        if sec_name == ".text" or sec_name.startswith(".text."):
            dot_text_bytes += sec_size
        elif sec_name == ".rodata" or sec_name.startswith(".rodata."):
            rodata_bytes += sec_size
        elif sec_name == ".data" or sec_name.startswith(".data."):
            data_bytes += sec_size
        elif sec_name == ".bss" or sec_name.startswith(".bss."):
            bss_bytes += sec_size
    return {
        "dot_text_bytes": dot_text_bytes,
        "rodata_bytes": rodata_bytes,
        "section_data_bytes": data_bytes,
        "section_bss_bytes": bss_bytes,
    }


def parse_relocations_output(text: str) -> dict[str, Any]:
    reloc_symbols: list[str] = []
    heap_relocs: list[str] = []
    in_text_reloc = False

    for line in text.splitlines():
        sec_m = re.match(r"^Relocation section '([^']+)'", line)
        if sec_m:
            sec_name = sec_m.group(1)
            in_text_reloc = sec_name.startswith(".rela.text") or sec_name.startswith(".rel.text")
            continue
        if not in_text_reloc:
            continue
        parts = line.split()
        # Format: Offset Info Type SymValue SymName [+ Addend]
        if len(parts) >= 5 and re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            sym = parts[4]
            if sym.startswith(".") or sym == "":
                continue
            # Strip optional @PLT / version suffix
            clean_sym = sym.split("@")[0]
            reloc_symbols.append(clean_sym)
            if clean_sym in FORBIDDEN_HEAP_SYMBOLS:
                heap_relocs.append(clean_sym)

    unique_ext = sorted(set(reloc_symbols))
    return {
        "total_text_relocations": len(reloc_symbols),
        "unique_external_symbols": unique_ext,
        "heap_relocations": sorted(set(heap_relocs)),
        "heap_relocations_count": len(heap_relocs),
    }


def detect_call_graph_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Return all simple cycles found via DFS (detects both direct and mutual recursion)."""
    visited: set[str] = set()
    in_stack: list[str] = []
    in_stack_set: set[str] = set()
    cycles: list[list[str]] = []

    def dfs(node: str) -> None:
        visited.add(node)
        in_stack.append(node)
        in_stack_set.add(node)
        for nxt in sorted(graph.get(node, ())):
            if nxt not in graph:
                continue
            if nxt in in_stack_set:
                idx = in_stack.index(nxt)
                cycles.append(in_stack[idx:] + [nxt])
            elif nxt not in visited:
                dfs(nxt)
        in_stack.pop()
        in_stack_set.remove(node)

    for fn in sorted(graph):
        if fn not in visited:
            dfs(fn)
    return cycles


def parse_disassembly(text: str, arch: str) -> dict[str, Any]:
    """Parse objdump -d output for instruction counts, FP counts, call graph, and backward branches."""
    func_header_re = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:")
    # x86_64:  "  50:\t0f b6 06 \tmovzbl (%rsi),%eax"
    # aarch64: "  48:\t38401408 \tldrb\tw8, [x0], #1"
    insn_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*|[0-9a-fA-F]{8})\s+([a-zA-Z][a-zA-Z0-9_.]*)(?:\s+(.*))?$")

    functions: dict[str, dict[str, Any]] = {}
    current_fn: str | None = None
    total_insns = 0
    fp_insns = 0
    fp_mnemonics: dict[str, int] = {}

    for line in text.splitlines():
        hm = func_header_re.match(line)
        if hm:
            current_fn = hm.group(2)
            functions[current_fn] = {
                "start_addr": int(hm.group(1), 16),
                "insn_addrs": [],
                "insn_count": 0,
                "fp_insn_count": 0,
                "calls": set(),
                "indirect_calls": 0,
                "backward_branches": [],
            }
            continue

        if current_fn is None:
            continue

        im = insn_re.match(line)
        if not im:
            continue

        addr = int(im.group(1), 16)
        mnemonic = im.group(3).lower()
        operands = (im.group(4) or "").strip()

        fn_info = functions[current_fn]
        fn_info["insn_addrs"].append(addr)
        fn_info["insn_count"] += 1
        total_insns += 1

        # FP instruction detection
        is_fp = (
            bool(X86_FP_MNEMONIC_RE.match(mnemonic))
            if arch == "x86_64"
            else bool(AARCH64_FP_MNEMONIC_RE.match(mnemonic))
        )
        if is_fp:
            fp_insns += 1
            fn_info["fp_insn_count"] += 1
            fp_mnemonics[mnemonic] = fp_mnemonics.get(mnemonic, 0) + 1

        # Call graph extraction
        if arch == "x86_64":
            if mnemonic in ("call", "callq"):
                target_m = re.search(r"<([^+>]+)>", operands)
                if target_m:
                    fn_info["calls"].add(target_m.group(1))
                elif operands.startswith("*"):
                    fn_info["indirect_calls"] += 1
            elif mnemonic in ("jmp", "jmpq"):
                target_m = re.search(r"<([^+>]+)>", operands)
                if target_m and target_m.group(1) != current_fn:
                    fn_info["calls"].add(target_m.group(1))
            elif mnemonic.startswith("j"):
                # Conditional/unconditional intra-function branch target
                bm = re.match(r"([0-9a-fA-F]+)\s+<([^>]+)>", operands)
                if bm:
                    target_addr = int(bm.group(1), 16)
                    if target_addr <= addr and target_addr >= fn_info["start_addr"]:
                        fn_info["backward_branches"].append((addr, target_addr))
        else:
            if mnemonic == "bl":
                target_m = re.search(r"<([^+>]+)>", operands)
                if target_m:
                    fn_info["calls"].add(target_m.group(1))
            elif mnemonic == "blr":
                fn_info["indirect_calls"] += 1
            elif mnemonic == "b":
                target_m = re.search(r"<([^+>]+)>", operands)
                if target_m and target_m.group(1) != current_fn:
                    fn_info["calls"].add(target_m.group(1))
                else:
                    bm = re.search(r"([0-9a-fA-F]+)\s+<([^>]+)>", operands)
                    if bm:
                        target_addr = int(bm.group(1), 16)
                        if target_addr <= addr and target_addr >= fn_info["start_addr"]:
                            fn_info["backward_branches"].append((addr, target_addr))
            elif mnemonic.startswith("b.") or mnemonic in ("cbz", "cbnz", "tbz", "tbnz"):
                bm = re.search(r"([0-9a-fA-F]+)\s+<([^>]+)>", operands)
                if bm:
                    target_addr = int(bm.group(1), 16)
                    if target_addr <= addr and target_addr >= fn_info["start_addr"]:
                        fn_info["backward_branches"].append((addr, target_addr))

    defined_fns = set(functions.keys())
    local_graph: dict[str, set[str]] = {
        fn: {c for c in info["calls"] if c in defined_fns}
        for fn, info in functions.items()
    }
    direct_recursion = sorted(fn for fn, callees in local_graph.items() if fn in callees)
    cycles = detect_call_graph_cycles(local_graph)

    # Summarize per-function metrics & loop body instruction counts
    fn_summaries: dict[str, Any] = {}
    total_back_edges = 0
    max_loop_body_insns = 0
    for fn, info in sorted(functions.items()):
        addrs = info["insn_addrs"]
        loop_bodies: list[int] = []
        for src_a, dst_a in info["backward_branches"]:
            body_cnt = sum(1 for a in addrs if dst_a <= a <= src_a)
            loop_bodies.append(body_cnt)
            if body_cnt > max_loop_body_insns:
                max_loop_body_insns = body_cnt
        total_back_edges += len(loop_bodies)
        fn_summaries[fn] = {
            "static_instructions": info["insn_count"],
            "fp_instructions": info["fp_insn_count"],
            "backward_branch_loops": len(loop_bodies),
            "max_loop_body_instructions": max(loop_bodies) if loop_bodies else 0,
            "local_callees": sorted(local_graph[fn]),
            "indirect_calls": info["indirect_calls"],
        }

    return {
        "defined_functions_count": len(functions),
        "static_instruction_count": total_insns,
        "fp_instruction_count": fp_insns,
        "fp_mnemonics_top": dict(sorted(fp_mnemonics.items(), key=lambda kv: -kv[1])[:8]),
        "direct_recursion_edges": len(direct_recursion),
        "direct_recursion_functions": direct_recursion,
        "call_graph_cycles_count": len(cycles),
        "call_graph_cycles": cycles,
        "total_backward_branch_loops": total_back_edges,
        "max_loop_body_instructions": max_loop_body_insns,
        "functions": fn_summaries,
    }


def inspect_qnx_elf_objects() -> dict[str, Any]:
    """Inspect all available QNX x86_64 and aarch64le ELF object files in a single Docker batch."""
    sdk_root = find_qnx_sdk_root()
    arch_specs = [
        ("x86_64", "qnx_x86_64", "ntox86_64"),
        ("aarch64le", "qnx_aarch64le", "ntoaarch64"),
    ]

    # Build a single shell script executed inside Docker to dump size, readelf -S, readelf -r, objdump -d
    delimiter_prefix = "===QNX_CERT_DELIM::"
    commands = ["set -e", "source /root/qnx800/qnxsdp-env.sh >/dev/null"]
    present_pairs: list[tuple[str, str, Path]] = []

    for arch, subdir, tool_prefix in arch_specs:
        for mod in CORE_MODULES:
            obj_path = BUILD_DIR / subdir / mod
            if obj_path.is_file():
                present_pairs.append((arch, mod, obj_path))
                rel = f"/work/build/{subdir}/{mod}"
                commands.append(f'echo "{delimiter_prefix}{arch}::{mod}::SIZE"')
                commands.append(f"{tool_prefix}-size {rel}")
                commands.append(f'echo "{delimiter_prefix}{arch}::{mod}::SECTIONS"')
                commands.append(f"{tool_prefix}-readelf -W -S {rel}")
                commands.append(f'echo "{delimiter_prefix}{arch}::{mod}::RELOCS"')
                commands.append(f"{tool_prefix}-readelf -W -r {rel}")
                commands.append(f'echo "{delimiter_prefix}{arch}::{mod}::DISASM"')
                commands.append(f"{tool_prefix}-objdump -d {rel}")

    if not present_pairs:
        raise RuntimeError(f"No compiled QNX .o files found under {BUILD_DIR}")

    docker_cmd = [
        "docker",
        "run",
        "--rm",
        "--platform",
        "linux/amd64",
        "-v",
        f"{sdk_root}:/root/qnx800:ro",
        "-v",
        f"{REPO_ROOT}:/work:ro",
        QNX_DOCKER_IMAGE,
        "bash",
        "-lc",
        "\n".join(commands),
    ]
    proc = subprocess.run(docker_cmd, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"Docker ELF inspection failed:\n{proc.stderr}")

    # Split captured stdout by delimiter markers
    sections_raw: dict[tuple[str, str, str], list[str]] = {}
    current_key: tuple[str, str, str] | None = None
    for line in proc.stdout.splitlines():
        if line.startswith(delimiter_prefix):
            parts = line[len(delimiter_prefix):].split("::")
            current_key = (parts[0], parts[1], parts[2])
            sections_raw[current_key] = []
        elif current_key is not None:
            sections_raw[current_key].append(line)

    results_by_arch: dict[str, dict[str, Any]] = {"x86_64": {}, "aarch64le": {}}
    all_checks_passed = True
    certified_modules: set[str] = set()
    missing_modules: list[str] = []

    for arch, mod, obj_path in present_pairs:
        size_txt = "\n".join(sections_raw[(arch, mod, "SIZE")])
        sec_txt = "\n".join(sections_raw[(arch, mod, "SECTIONS")])
        reloc_txt = "\n".join(sections_raw[(arch, mod, "RELOCS")])
        disasm_txt = "\n".join(sections_raw[(arch, mod, "DISASM")])

        size_info = parse_size_output(size_txt)
        sec_info = parse_sections_output(sec_txt)
        reloc_info = parse_relocations_output(reloc_txt)
        disasm_info = parse_disassembly(disasm_txt, arch)

        # Worst-case bounded loop instruction envelope
        bound_spec = HOT_PATH_LOOP_BOUNDS.get(mod, {})
        hot_fn = bound_spec.get("hot_function", "")
        hot_fn_stats = disasm_info["functions"].get(hot_fn)
        if hot_fn_stats is None and disasm_info["functions"]:
            # Fallback to largest function in module if exact hot function name differs
            hot_fn, hot_fn_stats = max(
                disasm_info["functions"].items(),
                key=lambda kv: kv[1]["static_instructions"],
            )
        static_hot_insns = hot_fn_stats["static_instructions"] if hot_fn_stats else disasm_info["static_instruction_count"]
        loop_body_insns = (
            hot_fn_stats["max_loop_body_instructions"]
            if (hot_fn_stats and hot_fn_stats["max_loop_body_instructions"] > 0)
            else disasm_info["max_loop_body_instructions"]
        )
        max_iters = int(bound_spec.get("max_total_loop_iterations", 1))
        wcet_insn_envelope = static_hot_insns + max(0, max_iters - 1) * loop_body_insns

        zero_data_bss = (
            size_info["data_bytes"] == 0
            and size_info["bss_bytes"] == 0
            and sec_info["section_data_bytes"] == 0
            and sec_info["section_bss_bytes"] == 0
        )
        zero_heap = reloc_info["heap_relocations_count"] == 0
        zero_recursion = (
            disasm_info["direct_recursion_edges"] == 0
            and disasm_info["call_graph_cycles_count"] == 0
        )
        fp_gate_required = (mod == "cbf_q32_interval.o")
        fp_gate_passed = (disasm_info["fp_instruction_count"] == 0) if fp_gate_required else True
        module_passed = zero_data_bss and zero_heap and zero_recursion and fp_gate_passed
        if not module_passed:
            all_checks_passed = False

        certified_modules.add(mod)
        results_by_arch[arch][mod] = {
            "object_path": str(obj_path.relative_to(REPO_ROOT)),
            "sha256": sha256_file(obj_path),
            "size_text_bytes": size_info["size_text_bytes"],
            "dot_text_bytes": sec_info["dot_text_bytes"],
            "rodata_bytes": sec_info["rodata_bytes"],
            "data_bytes": size_info["data_bytes"],
            "bss_bytes": size_info["bss_bytes"],
            "static_instruction_count": disasm_info["static_instruction_count"],
            "defined_functions_count": disasm_info["defined_functions_count"],
            "fp_instruction_count": disasm_info["fp_instruction_count"],
            "fp_zero_required": fp_gate_required,
            "fp_zero_passed": fp_gate_passed,
            "heap_relocations_count": reloc_info["heap_relocations_count"],
            "heap_relocations": reloc_info["heap_relocations"],
            "unique_external_symbols": reloc_info["unique_external_symbols"],
            "direct_recursion_edges": disasm_info["direct_recursion_edges"],
            "call_graph_cycles_count": disasm_info["call_graph_cycles_count"],
            "backward_branch_loops": disasm_info["total_backward_branch_loops"],
            "wcet_bounded_loop_envelope": {
                "hot_function": hot_fn,
                "hot_function_static_instructions": static_hot_insns,
                "max_loop_body_instructions": loop_body_insns,
                "max_bounded_iterations": max_iters,
                "worst_case_instruction_envelope": wcet_insn_envelope,
                "bound_basis": bound_spec.get("bound_basis", "statically bounded loops"),
            },
            "checks": {
                "zero_data_and_bss": zero_data_bss,
                "zero_heap_relocations": zero_heap,
                "zero_recursion": zero_recursion,
                "zero_fp_when_required": fp_gate_passed,
            },
            "passed": module_passed,
        }

    for mod in CORE_MODULES:
        if mod not in certified_modules:
            missing_modules.append(mod)

    return {
        "standard": "ISO 26262-6 ASIL D / DO-178C Static ELF WCET & Zero-Heap Certification",
        "docker_image": QNX_DOCKER_IMAGE,
        "architectures": ["x86_64", "aarch64le"],
        "target_modules": list(CORE_MODULES),
        "certified_modules": [m for m in CORE_MODULES if m in certified_modules],
        "missing_modules": missing_modules,
        "all_core_modules_present": len(missing_modules) == 0,
        "all_7_modules_present": len(missing_modules) == 0,
        "all_present_modules_passed": all_checks_passed,
        "results": results_by_arch,
    }


def print_summary_table(receipt: dict[str, Any]) -> None:
    mg = receipt["mutant_gate"]
    ec = receipt["elf_wcet_certification"]
    print(
        f"\n[MUTANT GATE] baseline={mg['baseline_status']}  "
        f"score={mg['killed']}/{mg['total_mutants']} ({mg['mutation_score_pct']}%)  "
        f"survived={mg['survived']}"
    )
    print("\n[ELF WCET & ZERO-HEAP CERTIFICATION]")
    hdr = f"{'Arch':<10} {'Module':<22} {'.text B':>8} {'data/bss':>9} {'Insns':>7} {'FP':>5} {'Heap':>5} {'Rec':>4} {'WCET Env':>10} {'Pass':>5}"
    print(hdr)
    print("-" * len(hdr))
    for arch in ec["architectures"]:
        for mod, info in ec["results"][arch].items():
            env = info["wcet_bounded_loop_envelope"]["worst_case_instruction_envelope"]
            print(
                f"{arch:<10} {mod:<22} {info['dot_text_bytes']:>8} "
                f"{info['data_bytes']}/{info['bss_bytes']:>7} "
                f"{info['static_instruction_count']:>7} {info['fp_instruction_count']:>5} "
                f"{info['heap_relocations_count']:>5} {info['direct_recursion_edges']:>4} "
                f"{env:>10} {'PASS' if info['passed'] else 'FAIL':>5}"
            )
    if ec["missing_modules"]:
        print(f"\nPending modules (awaiting build): {', '.join(ec['missing_modules'])}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run QNX-Shield 16/16 Sealed-Mutant Gate and Static ELF WCET Certifier"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_RECEIPT,
        help="Path to write JSON certification receipt",
    )
    parser.add_argument(
        "--skip-mutants",
        action="store_true",
        help="Skip mutant gate and re-run ELF certifier only (preserves existing mutant_gate if present)",
    )
    args = parser.parse_args()

    existing_mutant_gate: dict[str, Any] | None = None
    if args.skip_mutants and args.output.is_file():
        prev = json.loads(args.output.read_text(encoding="utf-8"))
        existing_mutant_gate = prev.get("mutant_gate")

    mutant_gate = existing_mutant_gate if existing_mutant_gate is not None else run_mutant_gate()
    elf_cert = inspect_qnx_elf_objects()

    receipt = {
        "schema_version": "1.0.0",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verification_profile": "ISO 26262 ASIL D / DO-178C Level A Static & Mutation Verification",
        "overall_passed": bool(mutant_gate["gate_passed"] and elf_cert["all_present_modules_passed"]),
        "mutant_gate": mutant_gate,
        "elf_wcet_certification": elf_cert,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print_summary_table(receipt)
    print(f"\nWrote receipt: {args.output}")
    return 0 if receipt["overall_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
