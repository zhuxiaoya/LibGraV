#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil

os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from datetime import datetime
from functools import lru_cache
from typing import Any, Dict, List, Optional, Set, Tuple

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

# ========================= 配置 =========================

# 设置环境变量
# 运行验证（使用 DeepSeek API）
# export DEEPSEEK_API_KEY="<YOUR_API_KEY>"
# python semantic_verify.py --backend api

import libgrav_config as cfg

MODULES_ROOT = str(cfg.DETECTION_RESULT_DIR)
OUTPUT_DIR = str(cfg.MODULE_VERIFICATION_DIR)

SUMMARY_CACHE_DIR = str(cfg.RESULT_ROOT / "module_summary_cache")

TARGET_SOURCE_ROOT = str(cfg.TARGET_SOURCE_ROOT)
LIB_SOURCE_ROOT = str(cfg.LIB_SOURCE_ROOT)
TARGET_CALL_GRAPH_DIR = str(cfg.CALLGRAPH_TARGET_DIR)
LIB_CALL_GRAPH_DIR = str(cfg.CALLGRAPH_LIB_DIR)

CTAGS_PATH = cfg.CTAGS_PATH

LOCAL_MODEL_DIR = cfg.LOCAL_MODEL_DIR
LOCAL_MODEL_NAME = cfg.LOCAL_MODEL_NAME

# ── DeepSeek API ──
API_BASE_URL = os.environ.get("DEEPSEEK_API_BASE", "https://api.deepseek.com")
API_MODEL = os.environ.get("DEEPSEEK_API_MODEL", "deepseek-v4-pro")
# DEFAULT_DEEPSEEK_API_KEY = ""
API_PRICE_PROMPT_PER_1M = 3
API_PRICE_COMPLETION_PER_1M = 6

# ── OpenAI 兼容 API（阿里云 MaaS，可通过 --api-model 指定模型）──
# 支持模型: deepseek-v4.1-flash-1017 / glm-5.3 / qwen4-max
OPENAI_COMPAT_BASE_URL = os.environ.get(
    "OPENAI_COMPAT_API_BASE",
    "https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1",
)
OPENAI_COMPAT_MODEL = os.environ.get("OPENAI_COMPAT_API_MODEL", "deepseek-v4.1-flash-1017")
OPENAI_COMPAT_MODEL_CHOICES = ("deepseek-v4.1-flash-1017", "glm-5.3", "qwen4-max")
# 各模型价格未公布时按 0 计（如需计费可自行填充 {model: (prompt, completion) per 1M}）
OPENAI_COMPAT_PRICES: Dict[str, Tuple[float, float]] = {}

# ── Qwen API（讯飞 MaaS）──
QWEN_API_KEY = os.environ.get("QWEN_API_KEY", "")
QWEN_API_BASE = os.environ.get("QWEN_API_BASE", "https://maas-api.cn-huabei-1.xf-yun.com/v2")
QWEN_API_MODEL = os.environ.get("QWEN_API_MODEL", "xopqwen36v35b")

# 本地模型最大输入 token (Qwen2.5-7B-Instruct 上下文上限为 32768, 等效于不截断)
LOCAL_MAX_INPUT_TOKENS = 32768

SUMMARIZE_ROLES_DEFAULT = ("A", "U", "B", "D")

# 摘要阶段最多提取/传入的函数体行数（不再按 80 行硬截断；
# 极长函数由输入 token 预算分批兜底）
FUNCTION_BODY_MAX_LINES = 400
SUMMARY_CODE_MAX_LINES = 400

# 喂入验证模型的单条摘要长度上限（字符）。
# 依据: 缓存摘要 P99=446 字符(≈110 token), 500 只截掉约 1% 最长条目;
# 提示词要求 ≤90 词 ≈ 400~500 字符, 该值与其一致。
SUMMARY_MAX_CHARS = 500

# ── 各后端模型上下文 / 最大输出 token 上限 ──
# local:  Qwen2.5-7B-Instruct 32K
# api:    DeepSeek 官方 API 128K
# openai: 阿里云 MaaS 兼容端点(deepseek-v4.1-flash/glm-5.3/qwen4-max) 128K
# qwen:   讯飞 MaaS 8K
MODEL_CONTEXT_LIMITS = {"local": 32768, "api": 131072, "openai": 131072, "qwen": 8192}
MODEL_MAX_OUTPUT_TOKENS = {"local": 8192, "api": 16384, "openai": 16384, "qwen": 8192}
# 摘要输出预算: 每函数预留 token（openai 后端为推理模型, 思考 token 占用大, 预留更多）
SUMMARY_TOKENS_PER_FUNC = {"openai": 600}
SUMMARY_TOKENS_PER_FUNC_DEFAULT = 300


def _input_budget(backend: str) -> int:
    """该后端可安全使用的输入 token 上限 = 上下文窗口 - 输出预留"""
    ctx = MODEL_CONTEXT_LIMITS.get(backend, 32768)
    return max(4096, ctx - 8192)


def _summarize_max_tokens(backend: str, n_funcs: int) -> int:
    """摘要阶段输出预算 = 每函数预留 × 函数数, 不超过模型最大输出"""
    per = SUMMARY_TOKENS_PER_FUNC.get(backend, SUMMARY_TOKENS_PER_FUNC_DEFAULT)
    return min(MODEL_MAX_OUTPUT_TOKENS.get(backend, 8192), max(1024, n_funcs * per))

# 最近一次摘要调用的原始输出（解析不完整时用于诊断）
LAST_SUMMARY_RAW: str = ""
# 本地后端验证输入超预算被截断时, 追加写入该 JSONL 文件(run 目录下)
TRUNCATION_LOG_PATH: Optional[str] = None
LAST_SUMMARY_INCOMPLETE: bool = False

# 全局 token 累计
_last_usage: Dict[str, int] = {}
_last_reasoning: str = ""


def get_last_usage() -> Dict[str, int]:
    return dict(_last_usage)


def get_last_reasoning() -> str:
    return _last_reasoning


# ========================= Prompt =========================


# ==================================================
# Function-Level Behavioral Summarization Prompts
# ==================================================

SUMMARIZE_SYSTEM_PROMPT = """You summarize C/C++ function behavior for code-reuse verification.

Write ONE factual, information-dense sentence (prefer <= 90 words) describing the observable behavior of the supplied function.

Prioritize concrete operations, input construction and transformations, important function calls and their observable ordering, and how their results are used; include control-flow conditions, state updates, or distinctive constants only when they are relevant and visible.

Do not invent arguments, data flow, control flow, state, or constants absent from the code.

Do not compare the function to others and do not infer code reuse, candidate-library ownership, shared upstream origin, or historical provenance.

If the function body is insufficient, reply with exactly: Insufficient code to determine behavior.

OUTPUT CONTRACT (strict):
- Output ONLY the summary sentence itself.
- Do NOT output the function name, numbering, labels, quotes, markdown, headings, explanations, or any reasoning.
- One paragraph, one sentence, nothing else."""

SUMMARIZE_USER_INSTRUCTION = "Summarize the observable behavior of the following C/C++ function using only its supplied source code."

_VERIFY_SYSTEM_MODULE_SEMANTIC = """You are a C/C++ third-party library reuse verifier.

INPUT:
Two localized modules recovered around fingerprint-matched anchors:
A = matched anchors; U = direct callers; B = bridges on directed
shortest call paths between anchors; D = direct callees of A or B.
Evidence includes anchor correspondences, function names, behavior
summaries, observed call edges, and localized boundary statistics.

Anchor correspondences have already been established by upstream
fingerprint matching. Function names are weak semantic cues.

TASK:
Assess whether the observed anchor correspondences, semantic
behaviors, and call relationships jointly provide sufficient
evidence of candidate-library reuse.

Consider alternative explanations such as generic implementations
or shared upstream components when supported by the evidence.
This is local evidence assessment, not proof of historical provenance.

EVALUATION:
1. Anchors: Consider the discriminative value and concrete roles of
matched functions. Generic utilities or standard algorithms alone
are insufficient for library attribution. A small number of anchors
(1-2) without any library-specific naming or path evidence should be
treated as insufficient evidence of reuse; a small number of anchors
with strong library-specific signals may still support Reuse.
2. Semantics: Compare observable behaviors, input/output usage, data
transformations, and distinctive operations. Use constants, algorithms,
or control-flow details only when explicitly supplied. Do not
reconstruct missing source-code details from generic summaries.
3. Structure: Compare the observed caller/anchor/bridge/callee roles
and directed call relationships. Missing functions or edges indicate
unknown information, not proven contradictions. Exact graph
equivalence is unnecessary; substantial observed core contradictions
are negative evidence.
4. Context: Compare how callers construct core inputs and consume
outputs. Unrelated uses weaken an isolated generic match; differing
external business purposes do not invalidate a sufficiently supported
internal reused core.
5. Attribution: Do not mistake shared generic code or an independently
reused upstream component for sufficient evidence of reuse of the
candidate library. Localized evidence alone cannot prove unique
historical ownership.

DECISION:
Reuse: Matched anchors and compatible local semantics and structure
jointly provide sufficient evidence for candidate-library reuse.
Partial reuse, renaming, wrappers, and limited refactoring are allowed.
NonReuse: The supplied localized evidence is insufficient
to confirm candidate-library reuse, including cases of
generic-only correspondence or substantial observed
semantic-structural contradictions.

Use only supplied information. Do not invent functions, call edges,
function implementations, or provenance. Counts and missing context
are not standalone proof of reuse or nonreuse.
The decision applies only to this localized module pair.

Output EXACTLY one word: Reuse or NonReuse."""

# Default: module-level semantic coherence verification
VERIFY_SYSTEM_MODULE = _VERIFY_SYSTEM_MODULE_SEMANTIC
PROMPT_VERSION = "libgrav_semstruct_neutral_v2c_cond_anchors"


# ========================= Provenance Attribution 配置 =========================

USE_PROVENANCE_DEFAULT = False

# ========================= LibGraV 证据自适应阈值 =========================
# 论文 Section 3.3.3 默认 τ_a=10；这里的目录区域仍是论文 C_h 的近似，非完全复现。
TAU_REGION_ANCHORS = 10       # 区域直接接受阈值；默认不启用直接接受
USE_LIBGRAV_DIRECT_ACCEPT = False   # 是否启用 LibGraV 风格的"充分局部证据直接接受"

# 结构区域代理：使用目标侧源文件的目录作为区域近似
REGION_USE_DIRNAME = True

TAU_NATIVE_SCORE = 2.0
GAMMA_NATIVE_RATIO = 0.50

TAU_UPSTREAM_SCORE = 2.0
GAMMA_UPSTREAM_RATIO = 0.65
GAMMA_LOW_NATIVE_RATIO = 0.25

OWNER_MIN_SCORE = 2.0
OWNER_MARGIN = 0.8

ROLE_WEIGHTS = {
    "A": 2.0,
    "B": 1.2,
    "U": 1.0,
    "D": 1.0,
    "?": 0.8,
}

VENDOR_DIR_RE = re.compile(
    r"(^|/)(third[_-]?party|thirdparty|3rdparty|external|extern|vendor|vendors|deps|dependencies|contrib|bundled)(/|$)",
    re.IGNORECASE,
)

UPSTREAM_FAMILIES = {
    "dlmalloc": {
        "aliases": ["dlmalloc", "douglea", "doug_lea", "mspace", "malloc.c"],
        "symbols": [
            r"^dlmalloc$",
            r"^dlfree$",
            r"^dlcalloc$",
            r"^dlrealloc",
            r"^mspace_",
            r"^create_mspace",
            r"^destroy_mspace",
            r"^dispose_chunk$",
            r"^try_realloc_chunk$",
            r"^internal_malloc$",
            r"^internal_free$",
        ],
        "headers": ["Doug Lea", "dlmalloc", "Doug Lea's malloc", "malloc-2."],
    },
    "zlib-family": {
        "aliases": [
            "zlib",
            "zlib-ng",
            "miniz",
            "deflate",
            "inflate",
            "adler32",
            "crc32",
            "trees",
            "zutil",
        ],
        "symbols": [
            r"^deflate",
            r"^inflate",
            r"^adler32",
            r"^crc32",
            r"^compress",
            r"^uncompress",
            r"^zlib",
            r"^zcalloc$",
            r"^zcfree$",
            r"^gz",
            r"^tr_",
            r"^trees_",
            r"^updatewindow$",
        ],
        "headers": [
            "Jean-loup Gailly",
            "Mark Adler",
            "zlib",
            "zlib License",
            "deflate",
            "inflate",
        ],
    },
    "openjpeg-native": {
        "aliases": ["openjpeg", "openjp2", "jp2", "j2k", "tcd", "t1"],
        "symbols": [r"^opj_", r"^j2k_", r"^jp2_", r"^tcd_", r"^t1_"],
        "headers": ["OpenJPEG", "openjpeg", "OPENJPEG", "OpenJPEG Project"],
    },
}

PRIMARY_UPSTREAM_LIBS = {
    "zlib-family": {"zlib"},
    "dlmalloc": {"dlmalloc"},
    "openjpeg-native": {"openjpeg", "openjp2"},
}


# ========================= 基础工具 =========================

def node_func_name(node_id: str) -> str:
    return node_id.split("|", 1)[1] if "|" in node_id else node_id


def node_summary_key(side: str, node_id: str) -> str:
    h = hashlib.sha256(f"{side}\0{node_id}".encode("utf-8")).hexdigest()[:16]
    return f"{side}_{h}"


def tag_to_hidx_basename(tag: Optional[str]) -> str:
    if tag is None:
        return "unknown"
    raw = str(tag).strip()
    if not raw:
        return "unknown"
    s = raw.replace("/", "__SLASH__").replace("\x00", "__NULL__")
    if len(s) > 200:
        h = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        s = s[:170] + "__sha__" + h
    return s


def parse_llm_decision(text: str) -> str:
    label = (text or "").strip()
    if label == "Reuse":
        return "Reuse"
    if label == "NonReuse":
        return "NonReuse"
    print(f"    [警告] LLM 输出不是严格二分类标签: {repr(label[:80])} → NonReuse")
    return "NonReuse"


def parse_audit_decision(text: str):
    """从语义审计输出中解析判决：优先 JSON 的 suggested_decision 字段，
    回退到文本中首次出现的 NonReuse/Reuse。找不到有效判决词时返回 None
    （调用方回退到约束解码判决）。"""
    t = (text or "").strip()
    if not t:
        return None
    m = re.search(r'"suggested_decision"\s*:\s*"([^"]+)"', t)
    scope = m.group(1) if m else t
    s = re.sub(r"[^A-Za-z]", "", scope).lower()
    if "nonreuse" in s:
        return "NonReuse"
    if "reuse" in s:
        return "Reuse"
    return None


def lib_call_graph_path(lib: str, version: str) -> str:
    encoded = tag_to_hidx_basename(version)
    return os.path.join(LIB_CALL_GRAPH_DIR, lib, encoded, "call_relations.txt")


def norm_id(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


def is_vendor_like_path(path: str) -> bool:
    p = (path or "").replace("\\", "/").lower()
    return bool(VENDOR_DIR_RE.search(p))


def candidate_aliases(lib: str) -> Set[str]:
    raw = (lib or "").lower()
    parts = re.split(r"[^a-z0-9]+", raw)
    aliases = {raw, raw.replace("_", "-"), raw.replace("-", "_"), norm_id(raw)}
    aliases.update(p for p in parts if len(p) >= 3)
    return {a for a in aliases if a}


# ========================= 源码路径与函数体 =========================

def extract_function_body(
    file_path: str,
    func_name: str,
    max_lines: int = FUNCTION_BODY_MAX_LINES,
) -> Optional[str]:
    return _extract_function_body_uncached(file_path, func_name, max_lines)


@lru_cache(maxsize=200000)
def _extract_function_body_uncached(
    file_path: str,
    func_name: str,
    max_lines: int = FUNCTION_BODY_MAX_LINES,
) -> Optional[str]:
    if not os.path.isfile(file_path):
        return None

    try:
        out = subprocess.check_output(
            f'{CTAGS_PATH} -f - --kinds-C=* --fields=neKSt "{file_path}"',
            stderr=subprocess.STDOUT,
            shell=True,
            timeout=30,
        ).decode(errors="ignore")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return None

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    number = re.compile(r"(\d+)")
    func_re = re.compile(r"(function)")

    for entry in out.split("\n"):
        parts = re.sub(r"[\t\s ]{2,}", "", entry).split("\t")
        if len(parts) < 8:
            continue
        if parts[0] != func_name:
            continue
        if not func_re.fullmatch(parts[3]):
            continue

        try:
            start = int(number.search(parts[4]).group(0))
            end = int(number.search(parts[7]).group(0))
        except (AttributeError, IndexError):
            continue

        body = "".join(lines[start - 1:end])
        body_lines = body.split("\n")
        if len(body_lines) > max_lines:
            body = "\n".join(body_lines[:max_lines]) + "\n// ...(truncated)"
        return body.strip()

    return None


@lru_cache(maxsize=500000)
def get_node_file_path(node_id: str, call_graph_path: str) -> Optional[str]:
    if not node_id or not os.path.isfile(call_graph_path):
        return None

    prefix = node_id + "："
    with open(call_graph_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if line.startswith(prefix):
                parts = line.strip().split("，")
                if parts:
                    return parts[-1]
    return None


# ---- 叶子函数体回退 ----
# call_relations.txt 只在"调用者行"记录源文件, 纯被调函数(如 hllTau)解析不到
# 文件 → 函数体提取失败 → 摘要缓存无法命中。两级回退:
#   1) 同 pair 兄弟文件(其他节点解析到的源文件)中按函数名提取;
#   2) repo 级 ctags 索引(该 repo 调用图覆盖文件集)跨文件定位;
# 多处同名定义且无法消歧时跳过(宁缺勿错)。
_REPO_CTAGS_INDEX: Dict[Tuple[str, str], Dict[str, List[Tuple[str, int, int]]]] = {}


def _repo_ctags_index(
    call_graph_path: str, source_root: str
) -> Dict[str, List[Tuple[str, int, int]]]:
    key = (call_graph_path, source_root)
    cached = _REPO_CTAGS_INDEX.get(key)
    if cached is not None:
        return cached

    rel_files = set()
    if os.path.isfile(call_graph_path):
        with open(call_graph_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split("，")
                if len(parts) >= 2 and parts[-1].strip():
                    rel_files.add(parts[-1].strip().lstrip("/"))

    index: Dict[str, List[Tuple[str, int, int]]] = defaultdict(list)
    abs_files = [os.path.join(source_root, rel) for rel in sorted(rel_files)]
    abs_files = [p for p in abs_files if os.path.isfile(p)]
    if abs_files:
        try:
            listfile = os.path.join(
                tempfile.gettempdir(),
                f"ctags_fl_{abs(hash(call_graph_path)) & 0xFFFFFFFF}.txt",
            )
            with open(listfile, "w") as f:
                f.write("\n".join(abs_files))
            out = subprocess.check_output(
                f'{CTAGS_PATH} -f - --kinds-C=f --fields=neKSt -L "{listfile}"',
                stderr=subprocess.DEVNULL,
                shell=True,
                timeout=1800,
            ).decode(errors="ignore")
            number = re.compile(r"(\d+)")
            for entry in out.split("\n"):
                parts = re.sub(r"[\t\s ]{2,}", "", entry).split("\t")
                if len(parts) < 8 or not re.fullmatch(r"function", parts[3]):
                    continue
                try:
                    start = int(number.search(parts[4]).group(0))
                    end = int(number.search(parts[7]).group(0))
                except (AttributeError, IndexError):
                    continue
                index[parts[0]].append((parts[1], start, end))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            pass

    _REPO_CTAGS_INDEX[key] = index
    return index


def _body_from_index_entry(abs_file: str, start: int, end: int) -> Optional[str]:
    try:
        with open(abs_file, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        body = "".join(lines[start - 1:end])
        body_lines = body.split("\n")
        if len(body_lines) > FUNCTION_BODY_MAX_LINES:
            body = "\n".join(body_lines[:FUNCTION_BODY_MAX_LINES]) + "\n// ...(truncated)"
        return body.strip() or None
    except OSError:
        return None


def recover_unresolved_bodies(
    bodies: Dict[str, str],
    body_paths: Dict[str, str],
    id_to_name: Dict[str, str],
    node_to_summary_id: Dict[str, str],
    target_cg: str,
    target_root: str,
    lib_cg: str,
    lib_root: str,
) -> int:
    """对无函数体的节点做两级回退; 返回恢复的节点数。缓存键(含函数体哈希)
    与摘要缓存一致, 恢复后即可命中已冻结的摘要缓存。"""
    sibling: Dict[str, Set[str]] = {"T": set(), "L": set()}
    for key, sid in node_to_summary_id.items():
        if body_paths.get(sid):
            side = key.split("::", 1)[0]
            if side in sibling:
                sibling[side].add(body_paths[sid])

    recovered = 0
    for key, sid in sorted(node_to_summary_id.items()):
        if sid in bodies:
            continue
        side, nid = key.split("::", 1)
        fn = node_func_name(nid)
        if not fn:
            continue
        if side == "T":
            cg, root = target_cg, target_root
        elif side == "L":
            cg, root = lib_cg, lib_root
        else:
            continue

        cands: List[Tuple[str, Optional[int], Optional[int]]] = []
        for fp in sorted(sibling[side]):
            if extract_function_body(fp, fn):
                cands.append((fp, None, None))
        if not cands:
            for abs_file, s, e in _repo_ctags_index(cg, root).get(fn, []):
                cands.append((abs_file, s, e))

        bodies_by_file: Dict[str, str] = {}
        for abs_file, s, e in cands:
            b = extract_function_body(abs_file, fn) if s is None else _body_from_index_entry(abs_file, s, e)
            if b:
                bodies_by_file[abs_file] = b
        if not bodies_by_file:
            continue
        if len(set(bodies_by_file.values())) > 1:
            sib_bases = {os.path.basename(p) for p in sibling[side]}
            narrowed = {f: b for f, b in bodies_by_file.items()
                        if os.path.basename(f) in sib_bases}
            if len(set(narrowed.values())) == 1:
                bodies_by_file = narrowed
            else:
                continue  # 无法消歧, 宁缺勿错

        abs_file = sorted(bodies_by_file.keys())[0]
        bodies[sid] = bodies_by_file[abs_file]
        body_paths[sid] = abs_file
        id_to_name[sid] = fn
        recovered += 1
    return recovered


def resolve_source_path(file_path: str, source_root: str) -> Optional[str]:
    if not file_path:
        return None
    fp = file_path.lstrip("/")
    abs_path = os.path.join(source_root, fp)
    return abs_path if os.path.isfile(abs_path) else None


def get_node_source_paths(
    node_id: Optional[str],
    call_graph_path: str,
    source_root: str,
) -> Tuple[str, str]:
    if not node_id:
        return "", ""

    rel_fp = get_node_file_path(node_id, call_graph_path)
    if not rel_fp:
        return "", ""

    abs_fp = resolve_source_path(rel_fp, source_root)
    if not abs_fp:
        return rel_fp, ""

    return rel_fp, abs_fp


@lru_cache(maxsize=20000)
def read_file_head(abs_path: str, max_lines: int = 80) -> str:
    if not abs_path or not os.path.isfile(abs_path):
        return ""
    try:
        out = []
        with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
            for i, line in enumerate(f):
                if i >= max_lines:
                    break
                out.append(line)
        return "".join(out)
    except OSError:
        return ""


# ========================= 模块角色 =========================

def role_map_from_module(mod: Dict[str, Any], anchors: List[str]) -> Dict[str, str]:
    roles_block = mod.get("roles") or {}
    if roles_block:
        out: Dict[str, str] = {}
        for role_name, nodes in roles_block.items():
            for nid in nodes or []:
                out[str(nid)] = str(role_name)
        return out

    anchor_set = set(anchors)
    entries = set(mod.get("entry_points") or [])
    exits = set(mod.get("exit_points") or [])

    out = {}
    for nid in mod.get("functions") or []:
        if nid in anchor_set:
            out[nid] = "A"
        elif nid in entries:
            out[nid] = "U"
        elif nid in exits:
            out[nid] = "D"
        else:
            out[nid] = "B"
    return out


def nodes_for_summary(role_map: Dict[str, str], summarize_roles: Tuple[str, ...]) -> Set[str]:
    want = set(summarize_roles)
    return {nid for nid, r in role_map.items() if r in want}


# ========================= LibGraV 模块语义信号 =========================

def _anchor_region_key(rel_path: str) -> str:
    """用目录作为结构区域的代理（对应论文 C_h 的近似）。"""
    if not rel_path:
        return "<unknown>"
    if not REGION_USE_DIRNAME:
        return rel_path
    p = os.path.dirname(rel_path.strip("/")) or "<root>"
    return p


def compute_module_semantic_signals(
    pair: Dict[str, Any],
    target: str,
) -> Dict[str, Any]:
    """计算 LibGraV 风格的区域级锚点多样性/耦合信号。

    对应论文：
      - 式 (4) a_h(L)：区域内的不同锚点数
      - Section 3.3.3：a_h(L) >= τ_a 时"直接接受"
      - 否则进入上下文语义-结构验证
    该函数只产生**结构证据**，不做最终复用判定。
    """
    t_mod = pair.get("target_module") or {}
    t_anchors = list(pair.get("target_anchors") or [])
    anchor_pairs = pair.get("anchor_pairs") or []

    target_cg = os.path.join(TARGET_CALL_GRAPH_DIR, target, "call_relations.txt")
    target_root = os.path.join(TARGET_SOURCE_ROOT, target)

    # ---- 1) 把锚点归属到结构区域 ----
    anchor_to_region: Dict[str, str] = {}
    for t_nid in t_anchors:
        rel, _abs = get_node_source_paths(t_nid, target_cg, target_root)
        anchor_to_region[t_nid] = (
            _anchor_region_key(rel) if rel else
            "<unresolved:" + hashlib.sha256(str(t_nid).encode("utf-8")).hexdigest()[:12] + ">"
        )

    region_to_anchors: Dict[str, Set[str]] = defaultdict(set)
    for t_nid, region in anchor_to_region.items():
        region_to_anchors[region].add(t_nid)

    if region_to_anchors:
        max_region_name, max_region_set = max(
            region_to_anchors.items(), key=lambda kv: len(kv[1])
        )
    else:
        max_region_name, max_region_set = "<empty>", set()
    max_region_size = len(max_region_set)

    # ---- 2) 不同锚点指纹数（按库侧锚点去重）----
    distinct_anchor_fps: Set[str] = set()
    for ap in anchor_pairs:
        if not isinstance(ap, dict):
            continue
        l_id = str(ap.get("library", "") or "")
        if l_id:
            distinct_anchor_fps.add(l_id)
    if not distinct_anchor_fps:                    # 退化：使用目标侧节点
        distinct_anchor_fps = set(t_anchors)

    # ---- 3) 调用图上的锚点-调用者耦合 ----
    calls = [
        (e[0], e[1])
        for e in (t_mod.get("internal_calls") or [])
        if isinstance(e, (tuple, list)) and len(e) >= 2
    ]
    anchor_set = set(t_anchors)
    callers_per_anchor: Dict[str, Set[str]] = defaultdict(set)
    callees_per_anchor: Dict[str, Set[str]] = defaultdict(set)
    for src, dst in calls:
        if dst in anchor_set and src not in anchor_set:
            callers_per_anchor[dst].add(src)
        if src in anchor_set and dst not in anchor_set:
            callees_per_anchor[src].add(dst)

    all_callers: Set[str] = set().union(*callers_per_anchor.values()) \
        if callers_per_anchor else set()
    anchors_with_callers = sum(1 for v in callers_per_anchor.values() if v)
    anchors_with_callees = sum(1 for v in callees_per_anchor.values() if v)
    avg_callers_per_active_anchor = (
        sum(len(v) for v in callers_per_anchor.values()) / anchors_with_callers
        if anchors_with_callers else 0.0
    )

    # 共享调用者：反映"多个锚点被同一批函数协同使用"的结构一致性
    caller_sets = [v for v in callers_per_anchor.values() if v]
    shared_caller_pairs = 0
    for i in range(len(caller_sets)):
        for j in range(i + 1, len(caller_sets)):
            if caller_sets[i] & caller_sets[j]:
                shared_caller_pairs += 1

    signals: Dict[str, Any] = {
        "total_anchors": len(t_anchors),
        "distinct_anchor_fingerprints": len(distinct_anchor_fps),
        "regions": len(region_to_anchors),
        "max_region": max_region_name,
        "max_region_anchors": max_region_size,
        "max_region_ratio": round(max_region_size / max(len(t_anchors), 1), 3),
        "anchors_with_callers": anchors_with_callers,
        "anchors_with_callees": anchors_with_callees,
        "distinct_callers": len(all_callers),
        "avg_callers_per_active_anchor": round(avg_callers_per_active_anchor, 3),
        "shared_caller_pairs": shared_caller_pairs,
    }

    # ---- 4) 证据自适应分级（对应 Section 3.3.3）----
    if max_region_size >= TAU_REGION_ANCHORS:
        signals["evidence_stage"] = "direct_region_accept"
        signals["direct_accept"] = True
        signals["direct_reason"] = (
            f"region '{max_region_name}' contains {max_region_size} "
            f"distinct anchor functions >= τ_a={TAU_REGION_ANCHORS}"
        )
    else:
        signals["evidence_stage"] = "contextual_verification"
        signals["direct_accept"] = False
        signals["direct_reason"] = (
            "localized anchor evidence below direct-accept thresholds; "
            "rely on contextual semantic verification"
        )

    return signals


# ========================= 摘要缓存 =========================

SUMMARY_CACHE_SCHEMA_VERSION = "role_anchor_semantics_v3"


class SummaryCache:
    def __init__(self, cache_dir: str):
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)

    def _key_path(self, summary_id: str, abs_path: str,
                  body: str = "", context: str = "") -> str:
        digest = hashlib.sha256(
            "\\0".join((SUMMARY_CACHE_SCHEMA_VERSION, summary_id, abs_path,
                        body, context)).encode("utf-8")
        ).hexdigest()[:24]
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", summary_id)
        return os.path.join(self.cache_dir, f"{safe}_{digest}.json")

    def get(self, summary_id: str, abs_path: str,
            body: str = "", context: str = "") -> Optional[str]:
        path = self._key_path(summary_id, abs_path, body, context)
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f).get("summary")
        except (OSError, json.JSONDecodeError):
            return None

    def put(self, summary_id: str, abs_path: str, summary: str,
            body: str = "", context: str = "") -> None:
        path = self._key_path(summary_id, abs_path, body, context)
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"id": summary_id, "path": abs_path, "summary": summary,
                       "context": context}, f, ensure_ascii=False)


# ========================= LLM 后端 =========================

_local_model = None
_local_tokenizer = None
_MODEL_LOAD_SECONDS = 0.0  # 本地模型加载耗时 (从统计的运行时间中扣除)

# 稳定性实验: prompt 顺序扰动的种子 (None=不扰动, 保持确定性排序)
_PERTURB_SEED: Optional[int] = None

# 当前 API 模型（--api-model 指定；api/openai 后端使用）
_API_MODEL_OVERRIDE: Optional[str] = None


def _active_api_model(backend: str) -> str:
    if backend == "openai":
        return _API_MODEL_OVERRIDE or OPENAI_COMPAT_MODEL
    return _API_MODEL_OVERRIDE or API_MODEL


def _get_api_key() -> str:
    for env in ("DEEPSEEK_API_KEY", "OPENAI_API_KEY"):
        key = os.environ.get(env, "")
        if key:
            return key

    secret_file = os.path.join(_SCRIPT_DIR, "llm_api_secrets.local.py")
    if os.path.isfile(secret_file):
        import importlib.util

        spec = importlib.util.spec_from_file_location("_secrets", secret_file)
        if spec and spec.loader:
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            for attr in ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "API_KEY"):
                if hasattr(mod, attr):
                    return getattr(mod, attr)

    return ""


# ========================= 约束解码：仅允许 Reuse / NonReuse =========================

def _build_reuse_nonreuse_trie(tokenizer) -> dict:
    reuse_ids = tokenizer.encode("Reuse", add_special_tokens=False)
    nonreuse_ids = tokenizer.encode("NonReuse", add_special_tokens=False)
    trie: dict = {}
    for seq in (reuse_ids, nonreuse_ids):
        node = trie
        for tid in seq:
            node = node.setdefault(tid, {})
        node["__END__"] = True
    return trie


def _make_reuse_nonreuse_prefix_fn(tokenizer, prompt_len: int):
    trie = _build_reuse_nonreuse_trie(tokenizer)
    eos = tokenizer.eos_token_id

    def _fn(batch_id, input_ids):
        if input_ids.dim() > 1:
            input_ids = input_ids.squeeze(0)
        gen_ids = input_ids[max(0, prompt_len):].tolist()

        node = trie
        for tid in gen_ids:
            if tid in node:
                node = node[tid]
            else:
                return [eos]

        allowed = [k for k in node if k != "__END__"]
        if not allowed:
            return [eos]
        return allowed

    return _fn


def _load_local_model(force_cpu: bool = False) -> None:
    global _local_model, _local_tokenizer, _MODEL_LOAD_SECONDS

    if _local_model is not None:
        if not force_cpu:
            return
        del _local_model
        _local_model = None
        import torch

        torch.cuda.empty_cache()

    t_load_start = time.perf_counter()
    model_path = LOCAL_MODEL_DIR if os.path.isdir(LOCAL_MODEL_DIR) else LOCAL_MODEL_NAME
    print(f"[模型加载] {model_path} ...")

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    _local_tokenizer = AutoTokenizer.from_pretrained(model_path, trust_remote_code=True)

    if force_cpu or not torch.cuda.is_available():
        torch_dtype = torch.float32
        device_map = None
        print("[模型加载] 使用 CPU 推理")
    else:
        torch_dtype = torch.float16
        device_map = "auto"

    _local_model = AutoModelForCausalLM.from_pretrained(
        model_path,
        torch_dtype=torch_dtype,
        device_map=device_map,
        trust_remote_code=True,
    )

    _MODEL_LOAD_SECONDS += time.perf_counter() - t_load_start
    print(f"[模型加载] 完成 ({next(_local_model.parameters()).device}, 耗时 {_MODEL_LOAD_SECONDS:.1f}s, 已从运行时间中扣除)")


def call_llm_raw(
    prompt: str,
    backend: str,
    *,
    system: str = "",
    max_tokens: int = 256,
    max_input_tokens: int = 4096,
    constrain_decision: bool = False,
    disable_thinking: bool = False,
) -> str:
    """
    constrain_decision=True 时，仅 local 后端启用 Reuse/NonReuse 约束解码。
    摘要阶段必须传 False，否则本地模型会被错误限制为只能输出 Reuse 或 NonReuse。
    """
    global _last_usage, _last_reasoning

    _last_usage = {}
    _last_reasoning = ""

    # ── DeepSeek API ──
    if backend == "api":
        try:
            from openai import OpenAI
        except ImportError:
            return ""

        api_key = _get_api_key()
        if not api_key:
            raise RuntimeError("缺少 API key，请设置 DEEPSEEK_API_KEY 环境变量或使用 --api-key。")

        import httpx

        client = OpenAI(
            api_key=api_key,
            base_url=API_BASE_URL,
            http_client=httpx.Client(
                trust_env=False,
                timeout=120.0,
            ),
        )

        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        # 尊重调用方的 max_tokens: 验证阶段传 16, 输出仅 Reuse/NonReuse;
        # 注意推理模型的 reasoning_content 不受此限制, 仍会产生思考 token
        resp = client.chat.completions.create(
            model=_active_api_model(backend),
            temperature=0.0,
            max_tokens=max_tokens,
            messages=messages,
        )

        msg = resp.choices[0].message
        reasoning = getattr(msg, "reasoning_content", None) or ""
        content = (msg.content or "").strip()

        if resp.usage:
            _last_usage = {
                "prompt_tokens": resp.usage.prompt_tokens,
                "completion_tokens": resp.usage.completion_tokens,
                "total_tokens": resp.usage.total_tokens,
            }

        _last_reasoning = reasoning
        return content or reasoning

    # ── OpenAI 兼容 API（阿里云 MaaS: deepseek-v4.1-flash-1017 / glm-5.3 / qwen4-max）──
    if backend == "openai":
        try:
            from openai import OpenAI
        except ImportError:
            return ""

        api_key = _get_api_key()
        if not api_key:
            raise RuntimeError("缺少 API key，请设置 DEEPSEEK_API_KEY / OPENAI_API_KEY 环境变量或使用 --api-key。")

        import httpx

        client = OpenAI(
            api_key=api_key,
            base_url=OPENAI_COMPAT_BASE_URL,
            http_client=httpx.Client(
                trust_env=False,
                timeout=180.0,
            ),
        )

        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        model = _active_api_model(backend)

        import time as _time

        max_retries = 5
        resp = None
        for attempt in range(max_retries):
            try:
                # 推理型模型(deepseek-v4.1-flash/glm-5.3/qwen4-max): 关闭思考,
                # 避免思维链占用输出预算/污染摘要正文; 端点不认该参数时去掉重试
                kwargs = dict(
                    model=model,
                    temperature=0.0,
                    max_tokens=max_tokens,
                    messages=messages,
                )
                if disable_thinking:
                    kwargs["extra_body"] = {"enable_thinking": False}
                resp = client.chat.completions.create(**kwargs)
                break
            except Exception as e:
                if disable_thinking and "enable_thinking" in str(e):
                    disable_thinking = False
                    print(f"    [openai-compat] 端点不支持 enable_thinking, 已去除该参数重试")
                    continue
                if attempt < max_retries - 1:
                    wait = 2 ** attempt
                    print(f"    [openai-compat 重试 {model}] {attempt + 1}/{max_retries}，等待 {wait}s: {e}")
                    time.sleep(wait)
                else:
                    raise

        if resp is None:
            return ""

        msg = resp.choices[0].message
        reasoning = getattr(msg, "reasoning_content", None) or ""
        content = (msg.content or "").strip()

        if resp.usage:
            _last_usage = {
                "prompt_tokens": resp.usage.prompt_tokens,
                "completion_tokens": resp.usage.completion_tokens,
                "total_tokens": resp.usage.total_tokens,
            }

        _last_reasoning = reasoning
        return content or reasoning

    # ── Qwen API（讯飞 MaaS）──
    if backend == "qwen":
        try:
            from openai import OpenAI
        except ImportError:
            return ""

        if not QWEN_API_KEY:
            raise RuntimeError("缺少 QWEN_API_KEY，请设置环境变量 QWEN_API_KEY。")

        client = OpenAI(api_key=QWEN_API_KEY, base_url=QWEN_API_BASE)

        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        import time as _time

        max_retries = 5
        resp = None
        for attempt in range(max_retries):
            try:
                resp = client.chat.completions.create(
                    model=QWEN_API_MODEL,
                    temperature=0.0,
                    max_tokens=min(max(max_tokens, 256), 4096),
                    messages=messages,
                    extra_headers={"lora_id": "0"},
                )
                break
            except Exception as e:
                if attempt < max_retries - 1:
                    wait = 2 ** attempt
                    print(f"    [讯飞重试] {attempt + 1}/{max_retries}，等待 {wait}s: {e}")
                    _time.sleep(wait)
                else:
                    raise

        if resp is None:
            return ""

        msg = resp.choices[0].message
        content = (msg.content or "").strip()

        if resp.usage:
            _last_usage = {
                "prompt_tokens": resp.usage.prompt_tokens,
                "completion_tokens": resp.usage.completion_tokens,
                "total_tokens": resp.usage.total_tokens,
            }

        _last_reasoning = ""
        return content

    # ── local backend ──
    _load_local_model()

    import torch

    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})

    text = _local_tokenizer.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
    )

    tids = _local_tokenizer.encode(text, add_special_tokens=False)
    if len(tids) > max_input_tokens:
        # 记录截断事件(不中断验证): 便于事后审计哪些 pair 丢失了尾部证据
        if TRUNCATION_LOG_PATH:
            try:
                with open(TRUNCATION_LOG_PATH, "a", encoding="utf-8") as _f:
                    _f.write(json.dumps({
                        "time": datetime.now().isoformat(timespec="seconds"),
                        "tokens": len(tids),
                        "budget": max_input_tokens,
                        "dropped_tokens": len(tids) - max_input_tokens,
                        "prompt_chars": len(prompt),
                        "prompt_head": prompt[:200],
                    }, ensure_ascii=False) + "\n")
            except OSError:
                pass
        text = _local_tokenizer.decode(tids[:max_input_tokens], skip_special_tokens=True)

    inputs = _local_tokenizer(text, return_tensors="pt").to(_local_model.device)

    torch.cuda.empty_cache()
    try:
        with torch.no_grad():
            gen_kwargs = {
                **inputs,
                "max_new_tokens": max(max_tokens, 16),
                "temperature": 0.0,
                "do_sample": False,
                "pad_token_id": _local_tokenizer.eos_token_id,
            }

            if constrain_decision:
                gen_kwargs["prefix_allowed_tokens_fn"] = _make_reuse_nonreuse_prefix_fn(
                    _local_tokenizer,
                    inputs.input_ids.shape[1],
                )

            outputs = _local_model.generate(**gen_kwargs)

        # 统计本地模型 token 消耗 (输入张量与输出张量的长度差即真实 token 数)
        _p_len = int(inputs["input_ids"].shape[1])
        _c_len = int(outputs.shape[1]) - _p_len
        _last_usage = {
            "prompt_tokens": _p_len,
            "completion_tokens": _c_len,
            "total_tokens": _p_len + _c_len,
        }

        return _local_tokenizer.decode(
            outputs[0][inputs.input_ids.shape[1]:],
            skip_special_tokens=True,
        ).strip()

    except torch.cuda.OutOfMemoryError:
        torch.cuda.empty_cache()
        raise RuntimeError("GPU 显存不足，无法继续推理。请释放 GPU 显存后重试。")

    finally:
        del inputs
        torch.cuda.empty_cache()


SEMANTIC_AUDIT_SYSTEM = """Audit the same localized C/C++ library-reuse evidence used by the
binary verifier. Distinguish established anchor correspondences,
compatible observed call structure, semantic context, generic shared
code, and limitations caused by missing data. External business
purposes may differ even when a reused implementation core exists.
Do not claim unique library ownership from anonymized local evidence.

Return compact valid JSON with keys:
module_semantics_target, module_semantics_candidate,
module_semantic_relation (match | mismatch | unknown),
anchor_core, internal_implementation, caller_interactions,
candidate_specific_evidence, evidence_limitations, suggested_decision.

Each field except module_semantic_relation and suggested_decision is
a concise string grounded in the input. suggested_decision must be
Reuse or NonReuse. Module-level semantic mismatch alone does not
force NonReuse if internal reuse evidence is sufficient.
"""


# ========================= 摘要生成：按 side + node_id 区分 =========================

def collect_pair_bodies_and_paths(
    pair: Dict[str, Any],
    target: str,
    summarize_roles: Tuple[str, ...],
) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str], Dict[str, str]]:
    """
    返回:
      bodies: summary_id -> body
      body_paths: summary_id -> abs_path
      id_to_name: summary_id -> func_name
      node_to_summary_id: "T::<node_id>" or "L::<node_id>" -> summary_id
    """
    t_mod = pair.get("target_module") or {}
    l_mod = pair.get("library_module") or {}
    t_anchors = pair.get("target_anchors") or []
    l_anchors = pair.get("library_anchors") or []

    t_roles = role_map_from_module(t_mod, t_anchors)
    l_roles = role_map_from_module(l_mod, l_anchors)

    t_nodes = nodes_for_summary(t_roles, summarize_roles)
    l_nodes = nodes_for_summary(l_roles, summarize_roles)

    bodies: Dict[str, str] = {}
    body_paths: Dict[str, str] = {}
    id_to_name: Dict[str, str] = {}
    node_to_summary_id: Dict[str, str] = {}

    target_cg = os.path.join(TARGET_CALL_GRAPH_DIR, target, "call_relations.txt")
    target_root = os.path.join(TARGET_SOURCE_ROOT, target)

    for nid in sorted(t_nodes):
        fn = node_func_name(nid)
        sid = node_summary_key("T", nid)
        node_to_summary_id[f"T::{nid}"] = sid

        rel, abs_p = get_node_source_paths(nid, target_cg, target_root)
        if not abs_p:
            continue

        body = extract_function_body(abs_p, fn)
        if body:
            bodies[sid] = body
            body_paths[sid] = abs_p
            id_to_name[sid] = fn

    lib = pair.get("lib", "")
    version = pair.get("version", "")

    lib_cg = lib_call_graph_path(lib, version)
    lib_root = os.path.join(LIB_SOURCE_ROOT, lib)

    for nid in sorted(l_nodes):
        fn = node_func_name(nid)
        sid = node_summary_key("L", nid)
        node_to_summary_id[f"L::{nid}"] = sid

        rel, abs_p = get_node_source_paths(nid, lib_cg, lib_root)
        if not abs_p:
            continue

        body = extract_function_body(abs_p, fn)
        if body:
            bodies[sid] = body
            body_paths[sid] = abs_p
            id_to_name[sid] = fn

    # 回退: 叶子函数(纯被调)解析不到源文件, 两级回退恢复函数体,
    # 使冻结的摘要缓存能被命中 (缓存键含函数体哈希, 恢复结果与常规提取一致)
    recover_unresolved_bodies(
        bodies, body_paths, id_to_name, node_to_summary_id,
        target_cg, target_root, lib_cg, lib_root,
    )

    return bodies, body_paths, id_to_name, node_to_summary_id


def generate_summaries(
    bodies: Dict[str, str],
    backend: str,
    cache: SummaryCache,
    body_paths: Dict[str, str],
    id_to_name: Dict[str, str],
) -> Tuple[Dict[str, str], Dict[str, int]]:
    summaries: Dict[str, str] = {}
    pending: Dict[str, str] = {}
    global LAST_SUMMARY_INCOMPLETE, LAST_SUMMARY_RAW
    LAST_SUMMARY_INCOMPLETE = False

    for sid, body in bodies.items():
        abs_path = body_paths.get(sid, "")
        if abs_path:
            cached = cache.get(sid, abs_path, body)
            if cached:
                summaries[sid] = cached
                continue
        pending[sid] = body

    if not pending:
        return summaries, {}

    # Name-based echo protocol: models echo function names far more
    # reliably than hash-like IDs. Disambiguate duplicates with #N.
    name_counts: Dict[str, int] = {}
    display_by_sid: Dict[str, str] = {}
    sid_by_display: Dict[str, str] = {}
    for sid in pending:
        fn = id_to_name.get(sid, sid)
        n = name_counts.get(fn, 0) + 1
        name_counts[fn] = n
        disp = fn if n == 1 else f"{fn}#{n}"
        display_by_sid[sid] = disp
        sid_by_display[disp] = sid

    # 单函数单调用: 模型的全部输出即该函数摘要, 无需解析函数名/编号/分隔符
    budget = _input_budget(backend)
    total_usage: Dict[str, int] = {}
    parse_fail = 0

    def _clean_summary(text: str) -> str:
        """接受模型全部输出, 仅做最小清洗: 去包裹引号/代码栅栏/标签, 压成单段"""
        t = (text or "").strip()
        t = re.sub(r"^```[a-z]*\s*|\s*```$", "", t).strip()
        t = re.sub(r"^(summary|行为|摘要)\s*[:：]\s*", "", t, flags=re.I).strip()
        t = t.strip('"').strip("'").strip("`").strip()
        t = re.sub(r"\s*\n\s*", " ", t)  # 多行压成一段
        return t.strip()

    for sid, body in pending.items():
        disp = display_by_sid[sid]
        short = "\n".join(body.split("\n")[:SUMMARY_CODE_MAX_LINES]) if body else "(no body)"
        prompt = (
            SUMMARIZE_USER_INSTRUCTION
            + f"\n\nFunction name: {disp}\nCode:\n```c\n{short}\n```"
        )

        response = call_llm_raw(
            prompt,
            backend,
            system=SUMMARIZE_SYSTEM_PROMPT,
            max_tokens=_summarize_max_tokens(backend, 1),
            max_input_tokens=budget,
            constrain_decision=False,
            disable_thinking=True,
        )

        u = get_last_usage()
        for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
            total_usage[k] = total_usage.get(k, 0) + u.get(k, 0)

        summ = _clean_summary(response)
        if summ and "insufficient" not in summ.lower():
            summaries[sid] = summ
            abs_path = body_paths.get(sid, "")
            if abs_path:
                cache.put(sid, abs_path, summ, body)
        elif summ:
            # 模型明确回答无法判断: 记为该函数无摘要
            parse_fail += 1
        else:
            parse_fail += 1
            LAST_SUMMARY_RAW = response
            LAST_SUMMARY_INCOMPLETE = True

    if parse_fail:
        print(f"    [摘要] {len(pending) - parse_fail}/{len(pending)} 个函数生成成功")

    return summaries, total_usage


# ========================= Prompt 构建 =========================

def build_user_prompt(
    pair: Dict[str, Any],
    target: str,
    summaries: Optional[Dict[str, str]] = None,
    node_to_summary_id: Optional[Dict[str, str]] = None,
    semantic_signals: Optional[Dict[str, Any]] = None,
) -> str:
    """Verifier input with function names as lightweight semantic cues.

    Function names are exposed; file paths and library/project identities
    are hidden. Boundary counts describe the supplied module only; they are
    not historical provenance evidence or proof that missing matches exist.
    """
    t_mod = pair.get("target_module") or {}
    l_mod = pair.get("library_module") or {}
    t_anchors = pair.get("target_anchors") or []
    l_anchors = pair.get("library_anchors") or []
    anchor_pairs = pair.get("anchor_pairs") or []
    summaries = summaries or {}
    node_to_summary_id = node_to_summary_id or {}

    t_roles = role_map_from_module(t_mod, t_anchors)
    l_roles = role_map_from_module(l_mod, l_anchors)

    def nodes_of(mod, role_map):
        nodes = set(mod.get("functions") or []) | set(role_map)
        for edge in mod.get("internal_calls") or []:
            if isinstance(edge, (list, tuple)) and len(edge) >= 2:
                nodes.update((edge[0], edge[1]))
        return sorted(nodes, key=str)

    t_nodes = nodes_of(t_mod, t_roles)
    l_nodes = nodes_of(l_mod, l_roles)
    t_ids = {nid: f"T{i+1}" for i, nid in enumerate(t_nodes)}
    l_ids = {nid: f"L{i+1}" for i, nid in enumerate(l_nodes)}

    valid_pairs = [
        (ap["target"], ap["library"])
        for ap in anchor_pairs
        if isinstance(ap, dict)
        and ap.get("target") in t_ids
        and ap.get("library") in l_ids
    ]
    matched_t = {a for a, _ in valid_pairs}
    matched_l = {b for _, b in valid_pairs}

    def observed_boundary(mod, matched, nodes):
        calls = [
            (e[0], e[1])
            for e in (mod.get("internal_calls") or [])
            if isinstance(e, (list, tuple)) and len(e) >= 2
        ]
        incoming = [(a, b) for a, b in calls if b in matched and a not in matched]
        outgoing = [(a, b) for a, b in calls if a in matched and b not in matched]
        core = [(a, b) for a, b in calls if a in matched and b in matched]
        return {
            "observed_internal_matched_edges": len(core),
            "observed_external_callers": len(set(a for a, _ in incoming)),
            "observed_external_callees": len(set(b for _, b in outgoing)),
            "observed_boundary_edges": len(incoming) + len(outgoing),
            "observed_non_anchor_functions": len(set(nodes) - set(matched)),
        }

    bt = observed_boundary(t_mod, matched_t, t_nodes)
    bl = observed_boundary(l_mod, matched_l, l_nodes)

    def fmt_mod(mod, role_map, label, side, nodes, ids, matched):
        calls = [
            (e[0], e[1])
            for e in (mod.get("internal_calls") or [])
            if isinstance(e, (list, tuple)) and len(e) >= 2
            and e[0] in ids and e[1] in ids
        ]
        # Preserve anchor-related edges before other edges.
        calls = sorted(calls, key=lambda e: (
            0 if (e[0] in matched or e[1] in matched) else 1,
            ids[e[0]], ids[e[1]]
        ))
        lines = [f"## {label} ({len(nodes)} observed functions)"]
        for nid in nodes:
            role = role_map.get(nid, "?")
            sid = node_to_summary_id.get(f"{side}::{nid}", "")
            summ = summaries.get(sid, "")
            fname = node_func_name(nid)
            # Stable ID, role, function name (lightweight semantic cue),
            # and behavioral summary are exposed.
            line = f"  {ids[nid]} [{role}] {fname}"
            if summ:
                # 摘要长度护栏: 喂入验证模型的单条摘要截断到 SUMMARY_MAX_CHARS,
                # 防止个别长摘要把验证 prompt 顶超模型输入预算
                if len(summ) > SUMMARY_MAX_CHARS:
                    summ = summ[:SUMMARY_MAX_CHARS].rstrip() + "..."
                line += f" | behavior: {summ}"
            lines.append(line)
        lines.append(
            f"Directed call edges (shown={min(40,len(calls))}, "
            f"total={len(calls)}, truncated={len(calls)>40}):"
        )
        lines.extend(f"  {ids[a]} -> {ids[b]}" for a, b in calls[:40])
        if len(calls) > 40:
            lines.append("  [Edges omitted: absence is not negative evidence.]")
        return "\n".join(lines)

    parts = [
        "Two localized modules are shown below. Function names are weak",
        "semantic cues; repository paths and project identities are omitted.",
        "Anchor correspondences are established by fingerprint matching.",
        "Boundary counts describe only the observed localized call graphs.",
        "Missing nodes/edges are unknown, not confirmed mismatches.",
        f"Anchor correspondences: observed={len(valid_pairs)}, "
        f"reported={len(anchor_pairs)}, unresolved={len(anchor_pairs)-len(valid_pairs)}",
    ]
    for t, l in sorted(valid_pairs, key=lambda p: (t_ids[p[0]], l_ids[p[1]]))[:20]:
        parts.append(f"  {t_ids[t]} -> {l_ids[l]}")
    if len(valid_pairs) > 20:
        parts.append(f"  [Anchor correspondences truncated: {len(valid_pairs)-20} omitted]")
    parts += [
        "",
        "OBSERVED MATCHED-COMPONENT BOUNDARY (not provenance):",
        f"  target: {bt}",
        f"  candidate: {bl}",
        "  Correspondence beyond matched anchors: not established by",
        "  these statistics; unpaired functions are NOT confirmed nonmatches.",
        "",
        fmt_mod(t_mod, t_roles, "Target Module", "T", t_nodes, t_ids, matched_t),
        "",
        fmt_mod(l_mod, l_roles, "Candidate Module", "L", l_nodes, l_ids, matched_l),
    ]

    if semantic_signals:
        ss = semantic_signals
        parts += [
            "",
            "LOCAL STRUCTURAL COUNTS (target-side observations only):",
            f"  max matched anchor nodes in one target-side region = {ss.get('max_region_anchors')}",
            f"  fraction of target anchor nodes in that region = {ss.get('max_region_ratio')}",
            f"  total target anchor nodes = {ss.get('total_anchors')}",
            f"  distinct candidate-side anchor IDs = {ss.get('distinct_anchor_fingerprints')}",
            f"  target anchor nodes with observed callers = {ss.get('anchors_with_callers')}",
            f"  distinct observed target-side callers = {ss.get('distinct_callers')}",
            f"  target-side anchor pairs sharing a caller = {ss.get('shared_caller_pairs')}",
            "These are descriptive counts, not cross-module correspondence",
            "proof, full call-graph equivalence, or library provenance.",
            "Evaluate them jointly with the observed edges and summaries.",
        ]

    parts += [
        "",
        "Answer with exactly one word: Reuse or NonReuse.",
    ]
    return "\n".join(parts)


# ========================= Provenance Attribution =========================

def score_upstream_from_one_side(
    func_name: str,
    rel_path: str,
    abs_path: str,
) -> Tuple[Dict[str, float], Dict[str, List[str]]]:
    scores: Dict[str, float] = defaultdict(float)
    reasons: Dict[str, List[str]] = defaultdict(list)

    fn_l = (func_name or "").lower()
    path_l = (rel_path or "").replace("\\", "/").lower()
    path_norm = norm_id(path_l)
    vendor_like = is_vendor_like_path(path_l)
    head = read_file_head(abs_path).lower() if abs_path else ""

    for family, meta in UPSTREAM_FAMILIES.items():
        for alias in meta.get("aliases", []):
            a = alias.lower()
            a_norm = norm_id(a)

            if a and a in path_l:
                add = 2.5 if vendor_like else 1.5
                scores[family] += add
                reasons[family].append(f"path contains '{alias}' (+{add})")
            elif a_norm and len(a_norm) >= 4 and a_norm in path_norm:
                add = 2.0 if vendor_like else 1.2
                scores[family] += add
                reasons[family].append(f"path fuzzy-matches '{alias}' (+{add})")

        for pat in meta.get("symbols", []):
            try:
                if re.search(pat, fn_l):
                    scores[family] += 2.0
                    reasons[family].append(f"symbol matches /{pat}/ (+2.0)")
            except re.error:
                continue

        for token in meta.get("headers", []):
            if token.lower() in head:
                scores[family] += 3.0
                reasons[family].append(f"header mentions '{token}' (+3.0)")

    return dict(scores), dict(reasons)


def score_candidate_native_from_one_side(
    func_name: str,
    rel_path: str,
    candidate_lib: str,
) -> Tuple[float, List[str]]:
    score = 0.0
    reasons: List[str] = []

    fn_norm = norm_id(func_name)
    path_l = (rel_path or "").replace("\\", "/").lower()
    path_norm = norm_id(path_l)
    vendor_like = is_vendor_like_path(path_l)

    aliases = candidate_aliases(candidate_lib)

    for alias in aliases:
        a_norm = norm_id(alias)
        if not a_norm or len(a_norm) < 4:
            continue

        if a_norm in path_norm and not vendor_like:
            score += 1.8
            reasons.append(f"non-vendor path matches candidate alias '{alias}' (+1.8)")
            break

    for alias in aliases:
        a_norm = norm_id(alias)
        if not a_norm or len(a_norm) < 4:
            continue

        if fn_norm.startswith(a_norm):
            score += 1.5
            reasons.append(f"function prefix matches candidate alias '{alias}' (+1.5)")
            break

    if rel_path and not vendor_like:
        score += 0.3
        reasons.append("non-vendor local path weak native prior (+0.3)")

    return score, reasons


def upstream_counts_as_candidate_native(upstream_owner: str, candidate_lib: str) -> bool:
    cand = norm_id(candidate_lib)
    allowed = PRIMARY_UPSTREAM_LIBS.get(upstream_owner, set())
    return cand in {norm_id(x) for x in allowed}


def infer_function_owner(
    *,
    func_name: str,
    candidate_lib: str,
    target_rel: str = "",
    target_abs: str = "",
    library_rel: str = "",
    library_abs: str = "",
) -> Dict[str, Any]:
    upstream_scores: Dict[str, float] = defaultdict(float)
    upstream_reasons: Dict[str, List[str]] = defaultdict(list)

    s1, r1 = score_upstream_from_one_side(func_name, target_rel, target_abs)
    for k, v in s1.items():
        upstream_scores[k] += v
        upstream_reasons[k].extend([f"target:{x}" for x in r1.get(k, [])])

    s2, r2 = score_upstream_from_one_side(func_name, library_rel, library_abs)
    for k, v in s2.items():
        upstream_scores[k] += v * 1.2
        upstream_reasons[k].extend([f"library:{x}" for x in r2.get(k, [])])

    native_score = 0.0
    native_reasons: List[str] = []

    ns, nr = score_candidate_native_from_one_side(func_name, target_rel, candidate_lib)
    native_score += ns
    native_reasons.extend([f"target:{x}" for x in nr])

    ns, nr = score_candidate_native_from_one_side(func_name, library_rel, candidate_lib)
    native_score += ns * 1.2
    native_reasons.extend([f"library:{x}" for x in nr])

    best_upstream = None
    best_upstream_score = 0.0

    if upstream_scores:
        best_upstream, best_upstream_score = max(upstream_scores.items(), key=lambda x: x[1])

    if best_upstream and upstream_counts_as_candidate_native(best_upstream, candidate_lib):
        return {
            "owner_type": "native",
            "owner": candidate_lib,
            "upstream_family": best_upstream,
            "confidence": min(1.0, best_upstream_score / 6.0),
            "scores": {
                "native": native_score,
                "best_upstream": best_upstream_score,
            },
            "reasons": upstream_reasons.get(best_upstream, [])[:6],
        }

    if (
        best_upstream
        and best_upstream_score >= OWNER_MIN_SCORE
        and best_upstream_score - native_score >= OWNER_MARGIN
    ):
        return {
            "owner_type": "upstream",
            "owner": best_upstream,
            "confidence": min(1.0, best_upstream_score / 6.0),
            "scores": {
                "native": native_score,
                "best_upstream": best_upstream_score,
            },
            "reasons": upstream_reasons.get(best_upstream, [])[:6],
        }

    if native_score >= OWNER_MIN_SCORE:
        return {
            "owner_type": "native",
            "owner": candidate_lib,
            "confidence": min(1.0, native_score / 5.0),
            "scores": {
                "native": native_score,
                "best_upstream": best_upstream_score,
            },
            "reasons": native_reasons[:6],
        }

    reasons = native_reasons[:]
    if best_upstream:
        reasons.extend(upstream_reasons.get(best_upstream, []))

    return {
        "owner_type": "ambiguous",
        "owner": "Ambiguous",
        "confidence": 0.0,
        "scores": {
            "native": native_score,
            "best_upstream": best_upstream_score,
        },
        "reasons": reasons[:6],
    }


def collect_attribution_records(pair: Dict[str, Any], target: str) -> List[Dict[str, Any]]:
    lib = pair.get("lib", "")
    version = pair.get("version", "")

    t_mod = pair.get("target_module") or {}
    l_mod = pair.get("library_module") or {}

    t_anchors = pair.get("target_anchors") or []
    l_anchors = pair.get("library_anchors") or []
    anchor_pairs = pair.get("anchor_pairs") or []

    t_roles = role_map_from_module(t_mod, t_anchors)
    l_roles = role_map_from_module(l_mod, l_anchors)

    target_cg = os.path.join(TARGET_CALL_GRAPH_DIR, target, "call_relations.txt")
    target_root = os.path.join(TARGET_SOURCE_ROOT, target)

    lib_cg = lib_call_graph_path(lib, version)
    lib_root = os.path.join(LIB_SOURCE_ROOT, lib)

    paired_by_target: Dict[str, str] = {}
    for ap in anchor_pairs:
        t = str(ap.get("target", "") or "")
        l = str(ap.get("library", "") or "")
        if t and l:
            paired_by_target[t] = l

    lib_by_name: Dict[str, List[str]] = defaultdict(list)
    for nid in set(list(l_mod.get("functions") or []) + list(l_roles.keys())):
        lib_by_name[node_func_name(nid)].append(nid)

    records: List[Dict[str, Any]] = []

    t_nodes = sorted(set(list(t_mod.get("functions") or []) + list(t_roles.keys())))

    for t_nid in t_nodes:
        fn = node_func_name(t_nid)
        role = t_roles.get(t_nid, "?")

        l_nid = paired_by_target.get(t_nid)
        if not l_nid and fn in lib_by_name:
            l_nid = lib_by_name[fn][0]

        t_rel, t_abs = get_node_source_paths(t_nid, target_cg, target_root)
        l_rel, l_abs = get_node_source_paths(l_nid, lib_cg, lib_root) if l_nid else ("", "")

        records.append(
            {
                "func": fn,
                "role": role,
                "target_node": t_nid,
                "library_node": l_nid or "",
                "target_rel": t_rel,
                "target_abs": t_abs,
                "library_rel": l_rel,
                "library_abs": l_abs,
            }
        )

    return records


def provenance_attribution(pair: Dict[str, Any], target: str) -> Dict[str, Any]:
    lib = pair.get("lib", "?")
    records = collect_attribution_records(pair, target)

    total_weight = 0.0
    native_score = 0.0
    upstream_scores: Dict[str, float] = defaultdict(float)
    ambiguous_score = 0.0
    evidence: List[Dict[str, Any]] = []

    for rec in records:
        role = rec.get("role", "?")
        w = ROLE_WEIGHTS.get(role, ROLE_WEIGHTS["?"])
        total_weight += w

        owner_info = infer_function_owner(
            func_name=rec["func"],
            candidate_lib=lib,
            target_rel=rec.get("target_rel", ""),
            target_abs=rec.get("target_abs", ""),
            library_rel=rec.get("library_rel", ""),
            library_abs=rec.get("library_abs", ""),
        )

        conf = float(owner_info.get("confidence", 0.0))

        if owner_info["owner_type"] == "native":
            native_score += w * max(conf, 0.5)
        elif owner_info["owner_type"] == "upstream":
            upstream_scores[owner_info["owner"]] += w * max(conf, 0.5)
        else:
            ambiguous_score += w

        evidence.append(
            {
                "func": rec["func"],
                "role": role,
                "owner_type": owner_info["owner_type"],
                "owner": owner_info["owner"],
                "confidence": round(conf, 3),
                "scores": owner_info.get("scores", {}),
                "reasons": owner_info.get("reasons", [])[:4],
                "target_path": rec.get("target_rel", ""),
                "library_path": rec.get("library_rel", ""),
            }
        )

    denom = max(total_weight, 1e-8)
    native_ratio = native_score / denom

    if upstream_scores:
        dominant_upstream, dominant_score = max(upstream_scores.items(), key=lambda x: x[1])
        dominant_upstream_ratio = dominant_score / denom
    else:
        dominant_upstream = None
        dominant_score = 0.0
        dominant_upstream_ratio = 0.0

    if native_score >= TAU_NATIVE_SCORE and native_ratio >= GAMMA_NATIVE_RATIO:
        decision = "DirectReuse"
        final_report = "Reuse"
        reason = (
            f"candidate-native evidence is sufficient: "
            f"NativeScore={native_score:.2f}, NativeRatio={native_ratio:.2f}"
        )

    elif (
        dominant_upstream is not None
        and dominant_score >= TAU_UPSTREAM_SCORE
        and dominant_upstream_ratio >= GAMMA_UPSTREAM_RATIO
        and native_ratio < GAMMA_LOW_NATIVE_RATIO
    ):
        decision = "SharedUpstream"
        final_report = "SharedUpstream"
        reason = (
            f"verified module is dominated by shared upstream code {dominant_upstream}: "
            f"UpstreamRatio={dominant_upstream_ratio:.2f}, NativeRatio={native_ratio:.2f}"
        )

    else:
        decision = "Uncertain"
        final_report = "Uncertain"
        reason = (
            f"insufficient candidate-native evidence and no dominant upstream: "
            f"NativeScore={native_score:.2f}, NativeRatio={native_ratio:.2f}, "
            f"DominantUpstream={dominant_upstream}, "
            f"DominantUpstreamRatio={dominant_upstream_ratio:.2f}"
        )

    return {
        "decision": decision,
        "final_report": final_report,
        "candidate": lib,
        "native_score": round(native_score, 3),
        "native_ratio": round(native_ratio, 3),
        "upstream_scores": {k: round(v, 3) for k, v in upstream_scores.items()},
        "dominant_upstream": dominant_upstream,
        "dominant_upstream_score": round(dominant_score, 3),
        "dominant_upstream_ratio": round(dominant_upstream_ratio, 3),
        "ambiguous_score": round(ambiguous_score, 3),
        "total_weight": round(total_weight, 3),
        "reason": reason,
        "evidence": evidence[:50],
    }


# ========================= 主流程 =========================

# ---- verify-all 回退：为构建期被跳过扩展的直接接受 pair 补做模块扩展 ----

_FALLBACK_GRAPH_CACHE: Dict[str, Any] = {}


def _module_to_dict(mod: Any) -> Dict[str, Any]:
    """与 expand_module_pairs.save_module_pairs 的序列化格式保持一致"""
    return {
        "name": mod.name,
        "functions": sorted(mod.functions),
        "internal_calls": sorted(list(mod.internal_calls)),
        "entry_points": sorted(mod.entry_points),
        "exit_points": sorted(mod.exit_points),
        "roles": {
            "A": sorted(mod.anchors),
            "U": sorted(mod.up_callers),
            "B": sorted(mod.bridges),
            "D": sorted(mod.down_callees),
        },
        "size": len(mod),
    }


def expand_pair_modules_on_demand(pair: Dict[str, Any], target: str,
                                  max_path_depth: int = 8) -> bool:
    """verify-all 模式下, 直接接受 pair 的模块扩展在构建期被跳过;
    为 LLM 验证按需补做 AUBD 扩展。返回是否成功获得目标侧模块。"""
    try:
        import expand_module_pairs as dmexp
    except Exception as e:  # pragma: no cover
        print(f"    [fallback] 无法导入模块构建器: {e}")
        return False

    pid = str(pair.get("pair_id") or "")
    lib = str(pair.get("lib") or "")
    version = str(pair.get("version") or "")
    t_anchors = {n for n in (pair.get("target_anchors") or []) if n}
    l_anchors = {n for n in (pair.get("library_anchors") or []) if n}
    if not t_anchors:
        return False
    try:
        gkey = f"target::{target}"
        if gkey not in _FALLBACK_GRAPH_CACHE:
            _FALLBACK_GRAPH_CACHE[gkey] = dmexp.load_target_graph(
                target, TARGET_CALL_GRAPH_DIR)[0]
        t_graph = _FALLBACK_GRAPH_CACHE[gkey]
        t_mod = dmexp.build_module_from_anchors(
            t_graph, t_anchors, f"target_{pid}",
            max_path_depth=max_path_depth)
        pair["target_module"] = _module_to_dict(t_mod)

        if l_anchors:
            lkey = f"lib::{lib}::{version}"
            if lkey not in _FALLBACK_GRAPH_CACHE:
                try:
                    _FALLBACK_GRAPH_CACHE[lkey] = dmexp.load_library_graph(
                        lib, version, LIB_CALL_GRAPH_DIR)[0]
                except Exception as e:
                    print(f"    [fallback] 库调用图加载失败 {lib}@{version}: {e}")
                    _FALLBACK_GRAPH_CACHE[lkey] = None
            l_graph = _FALLBACK_GRAPH_CACHE.get(lkey)
            if l_graph is not None:
                l_mod = dmexp.build_module_from_anchors(
                    l_graph, l_anchors, f"library_{pid}",
                    max_path_depth=max_path_depth)
                pair["library_module"] = _module_to_dict(l_mod)

        pair["module_expand_skipped"] = False
        pair["module_expand_skip_reason"] = ""
        pair["fallback_expanded"] = True
        print(f"    [fallback] 模块扩展补做完成: pair={pid} "
              f"(target_fn={len(pair['target_module']['functions'])})")
        return True
    except Exception as e:
        print(f"    [fallback] 扩展失败 pair={pid}: {e}")
        return False


def verify_target(
    target: str,
    modules_root: str,
    output_dir: str,
    backend: str = "local",
    *,
    use_summaries: bool = True,
    summarize_roles: Tuple[str, ...] = SUMMARIZE_ROLES_DEFAULT,
    summary_cache_dir: str = SUMMARY_CACHE_DIR,
    use_provenance: bool = USE_PROVENANCE_DEFAULT,
    semantic_audit: bool = False,
    libgrav_direct_accept: bool = USE_LIBGRAV_DIRECT_ACCEPT,
    verify_all: bool = False,
    module_semantic: bool = True,
) -> Dict[str, Any]:

    summary_path = os.path.join(modules_root, f"modules_{target}", "module_pairs_summary.json")
    if not os.path.isfile(summary_path):
        print(f"[跳过] 无模块对: {summary_path}")
        return {}

    with open(summary_path, "r", encoding="utf-8") as f:
        pairs = json.load(f)

    cache = SummaryCache(summary_cache_dir)

    verify_system = VERIFY_SYSTEM_MODULE

    results: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    llm_calls = 0
    summarize_calls = 0

    for pair in pairs:
        lib = pair.get("lib", "?")
        version = pair.get("version", "?")

        if any(r.get("decision") == "Reuse" for r in results[lib]):
            continue

        if pair.get("direct_reuse") and not verify_all:
            attribution = None
            final_decision = "Reuse"
            reason = "direct_reuse: " + str(pair.get("direct_reuse_reason") or "")

            if use_provenance:
                attribution = provenance_attribution(pair, target)
                pa_final = attribution["final_report"]
                if pa_final == "Reuse":
                    final_decision = "Reuse"
                    reason = "direct_reuse guarded by provenance: " + attribution["reason"]
                else:
                    final_decision = "NonReuse"
                    reason = "direct_reuse rejected by provenance: " + attribution["reason"]

            results[lib].append(
                {
                    "lib": lib,
                    "version": version,
                    "pair_id": pair.get("pair_id", ""),
                    "decision": final_decision,
                    "llm_decision": None,
                    "reason": reason,
                    "llm_called": False,
                    "summaries_used": False,
                    "provenance_used": bool(use_provenance),
                    "provenance_attribution": attribution,
                    "module_semantic_mode": module_semantic,
                }
            )

            print(f"  Direct: {target} -> {lib}@{version} => {final_decision}")
            continue

        # ---- LibGraV：计算区域级语义信号 ----
        semantic_signals = compute_module_semantic_signals(pair, target)

        # ---- 可选：LibGraV 风格的"充分局部证据直接接受" ----
        if libgrav_direct_accept and semantic_signals.get("direct_accept"):
            results[lib].append({
                "lib": lib,
                "version": version,
                "pair_id": pair.get("pair_id", ""),
                "decision": "Reuse",
                "llm_decision": None,
                "reason": "LibGraV direct accept: " + semantic_signals["direct_reason"],
                "llm_called": False,
                "summaries_used": False,
                "provenance_used": False,
                "module_semantic_signals": semantic_signals,
                "evidence_stage": semantic_signals["evidence_stage"],
                "module_semantic_mode": module_semantic,
            })
            print(f"  LibGraV-Direct: {target} -> {lib}@{version} "
                  f"[{semantic_signals['evidence_stage']}]")
            continue

        # ---- verify-all: 为直接接受 pair 补做被跳过的模块扩展 ----
        if verify_all and pair.get("direct_reuse") \
                and not (pair.get("target_module") or {}).get("functions"):
            expand_pair_modules_on_demand(pair, target)

        print(f"  LLM: {target} -> {lib}@{version}")

        summaries: Dict[str, str] = {}
        node_to_summary_id: Dict[str, str] = {}
        sum_usage: Dict[str, int] = {}
        sum_sec = 0.0
        n_bodies = 0

        if use_summaries:
            bodies, body_paths, id_to_name, node_to_summary_id = collect_pair_bodies_and_paths(
                pair,
                target,
                summarize_roles,
            )
            n_bodies = len(bodies)

            if bodies:
                t0 = time.perf_counter()
                summaries, sum_usage = generate_summaries(
                    bodies,
                    backend,
                    cache,
                    body_paths,
                    id_to_name,
                )
                sum_sec = time.perf_counter() - t0
                summarize_calls += 1
                print(
                    f"    [摘要] {len(summaries)}/{n_bodies} 个函数 "
                    f"({sum_sec:.1f}s, tokens: {sum_usage.get('total_tokens', 0)})"
                )
            else:
                print("    [摘要] 未读到函数体，回退为无摘要模式")

        user_prompt = build_user_prompt(
            pair,
            target,
            summaries if summaries else None,
            node_to_summary_id,
            semantic_signals=semantic_signals,
        )

        audit_text = ""
        audit_usage: Dict[str, int] = {}
        audit_sec = 0.0
        audit_decision = None
        if semantic_audit:
            ta = time.perf_counter()
            audit_text = call_llm_raw(
                user_prompt, backend, system=SEMANTIC_AUDIT_SYSTEM,
                max_tokens=2048 if backend == "openai" else 900,
                max_input_tokens=_input_budget(backend),
                constrain_decision=False,
            )
            audit_usage = get_last_usage()
            audit_sec = time.perf_counter() - ta
            audit_decision = parse_audit_decision(audit_text)
            # Audit is recorded independently. Do not treat its
            # speculative claims as new facts or replace source evidence.
            print(f"    [语义审计] {audit_sec:.1f}s, "
                  f"tokens={audit_usage.get('total_tokens', 0)}, "
                  f"suggested={audit_decision}")

        t1 = time.perf_counter()
        # openai 后端为推理模型: 验证阶段保留思考模式(默认开启),
        # 思考 token 与答案共享输出预算, 需给足空间防止 Reuse/NonReuse 被截断
        verify_max_tokens = {"openai": 4096, "api": 256}.get(backend, 16)
        answer = call_llm_raw(
            user_prompt,
            backend,
            system=verify_system,
            max_tokens=verify_max_tokens,
            max_input_tokens=_input_budget(backend),
            constrain_decision=True,
        )
        verify_usage = get_last_usage()
        verify_sec = time.perf_counter() - t1
        llm_calls += 1

        verify_reasoning = get_last_reasoning()
        constrained_decision = parse_llm_decision(answer)
        attribution = None

        llm_decision = constrained_decision
        final_decision = constrained_decision
        reason = f"LLM ({backend}): {llm_decision}"
        if semantic_audit and audit_decision:
            reason += f" | audit_suggested={audit_decision} (diagnostic only)"

        if use_provenance and llm_decision == "Reuse":
            attribution = provenance_attribution(pair, target)
            reason += f" | provenance: {attribution['reason']}"

            print(
                f"    [归因] {attribution['decision']} "
                f"native={attribution['native_ratio']:.2f}, "
                f"upstream={attribution.get('dominant_upstream')}:"
                f"{attribution.get('dominant_upstream_ratio'):.2f}"
            )

        pair_tokens = {
            "summarize_prompt_tokens": sum_usage.get("prompt_tokens", 0),
            "summarize_completion_tokens": sum_usage.get("completion_tokens", 0),
            "summarize_total_tokens": sum_usage.get("total_tokens", 0),
            "audit_prompt_tokens": audit_usage.get("prompt_tokens", 0),
            "audit_completion_tokens": audit_usage.get("completion_tokens", 0),
            "audit_total_tokens": audit_usage.get("total_tokens", 0),
            "verify_prompt_tokens": verify_usage.get("prompt_tokens", 0),
            "verify_completion_tokens": verify_usage.get("completion_tokens", 0),
            "verify_total_tokens": verify_usage.get("total_tokens", 0),
        }

        results[lib].append(
            {
                "lib": lib,
                "version": version,
                "pair_id": pair.get("pair_id", ""),
                "decision": final_decision,
                "llm_decision": llm_decision,
                "constrained_decision": constrained_decision,
                "decision_source": "constrained_verify",
                "reason": reason,
                "llm_called": True,
                "summaries_used": bool(summaries),
                "summarized_functions": len(summaries),
                "bodies_extracted": n_bodies,
                "summary_parse_incomplete": bool(
                    use_summaries and LAST_SUMMARY_INCOMPLETE
                ),
                "summary_raw_output": (
                    LAST_SUMMARY_RAW[-4000:]
                    if (use_summaries and LAST_SUMMARY_INCOMPLETE) else ""
                ),
                "summarize_seconds": round(sum_sec, 2),
                "semantic_audit": audit_text,
                "semantic_audit_system_prompt": SEMANTIC_AUDIT_SYSTEM if semantic_audit else "",
                "semantic_audit_seconds": round(audit_sec, 2),
                "verify_seconds": round(verify_sec, 2),
                "llm_seconds": round(sum_sec + audit_sec + verify_sec, 2),
                "token_usage": pair_tokens,
                "provenance_used": bool(use_provenance),
                "provenance_attribution": attribution,
                "raw_llm_answer": answer,
                "verify_system_prompt": verify_system,
                "verify_prompt_version": PROMPT_VERSION,
                "verify_user_prompt": user_prompt,
                "verify_reasoning": verify_reasoning,
                "module_semantic_signals": semantic_signals,
                "evidence_stage": semantic_signals.get("evidence_stage", "unknown"),
                "module_semantic_mode": module_semantic,
            }
        )

        print(
            f"    -> LLM={llm_decision}, Final={final_decision} "
            f"(verify={verify_sec:.1f}s, summaries={len(summaries)})"
        )

        if final_decision == "Reuse":
            print(f"    [早停] {lib} 确认复用")

    lib_summary: Dict[str, Any] = {}

    for lib, entries in results.items():
        lib_summary[lib] = {
            "lib": lib,
            "reused": any(e.get("decision") == "Reuse" for e in entries),
            "pairs": entries,
        }

    total_tokens = {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
    }

    for lib_entries in results.values():
        for e in lib_entries:
            tu = e.get("token_usage") or {}
            total_tokens["prompt_tokens"] += tu.get("summarize_prompt_tokens", 0) + tu.get("audit_prompt_tokens", 0) + tu.get("verify_prompt_tokens", 0)
            total_tokens["completion_tokens"] += tu.get("summarize_completion_tokens", 0) + tu.get("audit_completion_tokens", 0) + tu.get("verify_completion_tokens", 0)
            total_tokens["total_tokens"] += tu.get("summarize_total_tokens", 0) + tu.get("audit_total_tokens", 0) + tu.get("verify_total_tokens", 0)

    cost = 0.0
    if backend == "api":
        cost = (
            total_tokens["prompt_tokens"] / 1_000_000 * API_PRICE_PROMPT_PER_1M
            + total_tokens["completion_tokens"] / 1_000_000 * API_PRICE_COMPLETION_PER_1M
        )
    elif backend == "openai":
        prices = OPENAI_COMPAT_PRICES.get(_active_api_model(backend))
        if prices:
            cost = (
                total_tokens["prompt_tokens"] / 1_000_000 * prices[0]
                + total_tokens["completion_tokens"] / 1_000_000 * prices[1]
            )

    output = {
        "target": target,
        "backend": backend,
        "verify_prompt_version": PROMPT_VERSION,
        "use_summaries": use_summaries,
        "summarize_roles": list(summarize_roles),
        "use_provenance": use_provenance,
        "semantic_audit_enabled": semantic_audit,
        "module_semantic_mode": module_semantic,
        "libraries": list(lib_summary.values()),
        "llm_verify_calls": llm_calls,
        "llm_summarize_calls": summarize_calls,
        "total_token_usage": total_tokens,
        "estimated_cost_cny": round(cost, 4),
    }

    os.makedirs(output_dir, exist_ok=True)
    out_path = os.path.join(output_dir, f"{target}_llm_verification.json")

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)

    print(f"  [保存] {out_path}")
    return output


def main() -> None:
    ap = argparse.ArgumentParser(description="LLM 模块级复用验证 + provenance-aware attribution")

    ap.add_argument("--target", type=str, default=None)
    ap.add_argument("--backend", type=str, default="local", choices=["local", "api", "qwen", "openai"])
    ap.add_argument(
        "--api-model",
        type=str,
        default=None,
        choices=list(OPENAI_COMPAT_MODEL_CHOICES) + [OPENAI_COMPAT_MODEL],
        help="openai 后端使用的模型（阿里云 MaaS）: deepseek-v4.1-flash-1017 / glm-5.3 / qwen4-max",
    )
    ap.add_argument("--modules-root", type=str, default=MODULES_ROOT)
    ap.add_argument("--output-dir", type=str, default=OUTPUT_DIR)

    ap.add_argument(
        "--no-summaries",
        action="store_true",
        help="不生成函数摘要，仅传函数名与调用图结构",
    )

    ap.add_argument(
        "--summarize-roles",
        type=str,
        default="AUBD",
        help="参与摘要的角色，如 AU / AUB / AUBD，默认 AUBD",
    )

    ap.add_argument(
        "--semantic-audit",
        action="store_true",
        help="额外运行详细语义证据审计，保存分析但不覆盖二分类结果",
    )

    ap.add_argument(
        "--provenance",
        action="store_true",
        help="启用 provenance-aware attribution（默认关闭）",
    )

    ap.add_argument(
        "--libgrav-direct-accept",
        action="store_true",
        help="启用 LibGraV 证据自适应：区域锚点证据充分时跳过 LLM 直接接受",
    )

    ap.add_argument(
        "--verify-all",
        action="store_true",
        help="全部候选走 LLM 验证：跳过 |A|>=τ 的 direct_reuse 快速通道",
    )

    ap.add_argument(
        "--no-module-semantic",
        action="store_true",
        help="保留的旧参数；本脚本未提供旧提示词，传入时明确报错",
    )

    ap.add_argument(
        "--seed",
        type=int,
        default=1234,
        help="随机种子（固定 torch/random 种子，贪心解码下保证可复现）",
    )
    ap.add_argument(
        "--run-tag",
        type=str,
        default="",
        help="运行标签，输出目录变为 <backend>/<run_date>__<tag>，避免覆盖",
    )
    ap.add_argument(
        "--summary-cache-source",
        type=str,
        default=None,
        help="冻结摘要来源：启动时把该目录的缓存摘要拷入本次 run，保证输入逐次一致",
    )
    ap.add_argument(
        "--perturb-order",
        type=int,
        default=0,
        help=">0 时按该种子扰动 prompt 中证据顺序（锚点对/函数摘要/调用边），用于稳定性实验 2",
    )

    ap.add_argument(
        "--api-key",
        type=str,
        default=None,
        help="DeepSeek API key。建议使用环境变量 DEEPSEEK_API_KEY。",
    )

    args = ap.parse_args()
    if args.no_module_semantic:
        ap.error("--no-module-semantic is unavailable: this script has no legacy anchor-centric prompt.")

    if args.api_key:
        os.environ["DEEPSEEK_API_KEY"] = args.api_key

    global _API_MODEL_OVERRIDE
    if args.api_model:
        _API_MODEL_OVERRIDE = args.api_model

    run_date = datetime.now().strftime("%Y%m%d")
    backend_subdir = {
        "api": "deepseek",
        "qwen": "qwen",
        "openai": f"openai_{args.api_model or OPENAI_COMPAT_MODEL}",
        "local": "local",
    }.get(args.backend, "local")
    run_dir_name = f"{run_date}__{args.run_tag}" if args.run_tag else run_date
    args.output_dir = os.path.join(args.output_dir, backend_subdir, run_dir_name)
    os.makedirs(args.output_dir, exist_ok=True)
    global TRUNCATION_LOG_PATH
    TRUNCATION_LOG_PATH = os.path.join(args.output_dir, "input_truncations.jsonl")

    # 稳定性实验: 固定种子 + prompt 扰动
    global _PERTURB_SEED
    if args.seed is not None:
        import torch as _torch
        random.seed(args.seed)
        _torch.manual_seed(args.seed)
        if _torch.cuda.is_available():
            _torch.cuda.manual_seed_all(args.seed)
    _PERTURB_SEED = args.perturb_order if args.perturb_order > 0 else None

    # 摘要缓存放在当次运行的 run_date 目录下, 与验证结果一起归档:
    # 1) 每次重跑(新 run_date)缓存自然为冷, 时间/token 统计包含完整摘要生成
    # 2) 摘要与验证结果、run_metadata.json 同目录存放, 便于追溯
    run_summary_cache_dir = os.path.join(args.output_dir, "summary_cache")

    # 稳定性实验: 从既有 run 冻结摘要 (只拷贝一次, 摘要与主链 run 逐字节一致)
    if args.summary_cache_source and os.path.isdir(args.summary_cache_source):
        os.makedirs(run_summary_cache_dir, exist_ok=True)
        n_seeded = 0
        for fn in os.listdir(args.summary_cache_source):
            if fn.endswith(".json"):
                shutil.copy2(os.path.join(args.summary_cache_source, fn), run_summary_cache_dir)
                n_seeded += 1
        print(f"[摘要缓存] 已从 {args.summary_cache_source} 冻结 {n_seeded} 条摘要")

    roles = tuple(c for c in args.summarize_roles.upper() if c in "AUBD")
    if not roles:
        roles = SUMMARIZE_ROLES_DEFAULT

    targets = [args.target] if args.target else sorted(
        d[len("modules_"):]
        for d in os.listdir(args.modules_root)
        if d.startswith("modules_")
        and os.path.isdir(os.path.join(args.modules_root, d))
    )

    total_verify = 0
    total_sum = 0
    total_tokens = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    total_cost = 0.0
    t_run_start = time.perf_counter()

    for tgt in targets:
        # 断点续跑: 该 target 的结果文件已存在则跳过(删除对应文件可强制重算)
        out_path = os.path.join(args.output_dir, f"{tgt}_llm_verification.json")
        if os.path.exists(out_path):
            print(f"[跳过] {tgt}: 结果已存在 {out_path}")
            continue

        print(f"\n{'=' * 50}\n[目标] {tgt}\n{'=' * 50}")

        result = verify_target(
            tgt,
            args.modules_root,
            args.output_dir,
            args.backend,
            use_summaries=not args.no_summaries,
            summarize_roles=roles,
            summary_cache_dir=run_summary_cache_dir,
            use_provenance=args.provenance,
            semantic_audit=args.semantic_audit,
            libgrav_direct_accept=args.libgrav_direct_accept,
            verify_all=args.verify_all,
            module_semantic=not args.no_module_semantic,
        )

        total_verify += result.get("llm_verify_calls", 0)
        total_sum += result.get("llm_summarize_calls", 0)
        ttu = result.get("total_token_usage") or {}
        total_tokens["prompt_tokens"] += ttu.get("prompt_tokens", 0)
        total_tokens["completion_tokens"] += ttu.get("completion_tokens", 0)
        total_tokens["total_tokens"] += ttu.get("total_tokens", 0)
        total_cost += result.get("estimated_cost_cny", 0.0)

    # 扣除本地模型一次性加载耗时, 使 elapsed 只反映验证本身的计算开销
    elapsed = time.perf_counter() - t_run_start - _MODEL_LOAD_SECONDS

    print(
        f"\n总计: 验证 LLM={total_verify}, 摘要 LLM={total_sum}, "
        f"总耗时={elapsed:.1f}s, Token={total_tokens['total_tokens']}, "
        f"估算费用 ¥{total_cost:.4f}"
    )

    run_meta = {
        "run_date": run_date,
        "backend": args.backend,
        "verify_prompt_version": PROMPT_VERSION,
        "api_model": _API_MODEL_OVERRIDE if args.backend in ("api", "openai") else None,
        "targets": targets,
        "seed": args.seed,
        "perturb_order": args.perturb_order,
        "run_tag": args.run_tag,
        "elapsed_seconds": round(elapsed, 1),
        "llm_verify_calls": total_verify,
        "llm_summarize_calls": total_sum,
        "total_token_usage": total_tokens,
        "estimated_cost_cny": round(total_cost, 4),
        "use_summaries": not args.no_summaries,
        "use_provenance": args.provenance,
        "semantic_audit": args.semantic_audit,
        "libgrav_direct_accept": args.libgrav_direct_accept,
        "verify_all": args.verify_all,
        "module_semantic_mode": not args.no_module_semantic,
        "tau_region_anchors": TAU_REGION_ANCHORS,
    }

    os.makedirs(args.output_dir, exist_ok=True)
    meta_path = os.path.join(args.output_dir, "run_metadata.json")

    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(run_meta, f, indent=2, ensure_ascii=False)

    print(f"[运行元信息] {meta_path}")


if __name__ == "__main__":
    main()