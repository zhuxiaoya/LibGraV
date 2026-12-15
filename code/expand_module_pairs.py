#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
模块对扩展（LibSA 主链 Step 2）。

CNEPS 借鉴:
  - 目标侧: 结构模块节点 universe = target.hidx 函数（非调用图全节点）
  - 每个头文件一个结构模块中心；Rule 2 用 ctags prototype 收紧归属
  - 库侧: 锚点在版本调用图上 B/U/D 扩展（不搜上游同名头文件）
  - Tier A/B/C: distinguishable vs indistinguishable → direct_reuse / LLM / LLM+结构上下文
"""

# 运行方式（示例）
# python expand_module_pairs.py --detection-dir <检测结果目录> --output-base <输出根目录>
import os
import json
import pickle
import argparse
import sys
import contextlib
import hashlib
import math
import subprocess
import time
from pathlib import Path
from collections import defaultdict, deque
from typing import Dict, List, Set, Tuple, Optional

import networkx as nx

import libgrav_config as cfg

DETECTION_INPUT_DIR = str(cfg.DETECTION_RESULT_DIR)
REPO_FUNCTIONS_DIR = str(cfg.SIG_REPO_FUNCTIONS)

MODULE_OUTPUT_BASE = DETECTION_INPUT_DIR
TARGET_MODULE_CACHE_DIR = str(cfg.RESULT_ROOT / "target_module")
TARGET_CALL_GRAPH_DIR = str(cfg.CALLGRAPH_TARGET_DIR)
LIB_CALL_GRAPH_DIR = str(cfg.CALLGRAPH_LIB_DIR)
TARGET_SIGNATURE_DIR = str(cfg.TARGET_SIGNATURE_DIR)
DEFAULT_TARGET_SOURCE_ROOT = str(cfg.TARGET_SOURCE_ROOT)

# 组件内锚点数 ≥ 该值时直接判复用，跳过 B/U/D 扩展和 LLM（性能优化: ≥30 时 P=0.982）
DIRECT_REUSE_ANCHOR_MIN = 10

# U层调用者数量阈值，超过此值说明锚点是通用函数，不进行BUD扩展
MAX_U_LAYER_SIZE = 10

CTAGS_PATH = cfg.CTAGS_PATH


class TeeStream:
    """同时写到终端和日志文件。"""

    def __init__(self, *streams):
        self.streams = streams

    def write(self, data):
        for s in self.streams:
            s.write(data)
        return len(data)

    def flush(self):
        for s in self.streams:
            s.flush()


STANDARD_LIB_FUNCTIONS = {
    "printf", "scanf", "malloc", "free", "strcpy", "strcmp", "strlen",
    "memcpy", "memset", "fopen", "fclose", "fread", "fwrite",
    "calloc", "realloc", "exit", "abort", "getenv", "setenv",
    "atoi", "atol", "atof", "sprintf", "snprintf",
    "std::cout", "std::cin", "std::string", "std::vector", "std::map",
    "new", "delete", "operator new", "operator delete",
    "system", "fork", "exec", "pthread_create", "pthread_mutex_lock",
    "munmap", "mmap", "open", "close", "read", "write",
}


def is_standard_library_function(func_name: str) -> bool:
    if "|" in func_name:
        func_name = func_name.split("|", 1)[1]
    if func_name in STANDARD_LIB_FUNCTIONS:
        return True
    prefixes = ("__libc_", "__std_", "std::", "boost::", "__builtin_")
    return func_name.startswith(prefixes)


class Module:
    def __init__(self, name: str):
        self.name = name
        self.functions: Set[str] = set()
        self.internal_calls: Set[Tuple[str, str]] = set()
        self.entry_points: Set[str] = set()
        self.exit_points: Set[str] = set()
        # 真实角色(由 build_module_from_anchors 赋值)
        self.anchors: Set[str] = set()  # A: TLSH锚点
        self.up_callers: Set[str] = set()  # U: 直接调用者
        self.bridges: Set[str] = set()  # B: 锚点间路径节点
        self.down_callees: Set[str] = set()  # D: A∪B的直接后继
        # CNEPS-style
        self.center_header: str = ""
        self.module_kind: str = "header_centered"

    def add_function(self, func: str) -> None:
        self.functions.add(func)

    def add_internal_call(self, caller: str, callee: str) -> None:
        self.internal_calls.add((caller, callee))

    def __len__(self) -> int:
        return len(self.functions)


class ModulePair:
    def __init__(
            self,
            lib: str,
            version: str,
            pair_id: str,
            target_anchors: List[str],
            library_anchors: List[str],
            version_support: int,
            support_ratio: float,
            direct_reuse: bool = False,
            direct_reuse_reason: str = "",
            raw_group_anchor_count: int = 0,
            module_expand_skipped: bool = False,
            module_expand_skip_reason: str = "",
            verification_tier: str = "B",
            verification_tier_reason: str = "",
            distinguishability_score: float = 0.0,
            a_coverage: float = 0.0,
            structural_module_index: int = 0,
            structural_module_kind: str = "",
            structural_center_header: str = "",
            structural_module_functions: Optional[List[str]] = None,
            anchor_pairs: Optional[List[Dict[str, str]]] = None,
    ):
        self.lib = lib
        self.version = version
        self.pair_id = pair_id
        self.target_anchors = target_anchors
        self.library_anchors = library_anchors
        self.version_support = version_support
        self.support_ratio = support_ratio
        self.direct_reuse = direct_reuse
        self.direct_reuse_reason = direct_reuse_reason
        self.raw_group_anchor_count = raw_group_anchor_count
        self.module_expand_skipped = module_expand_skipped
        self.module_expand_skip_reason = module_expand_skip_reason
        self.verification_tier = verification_tier
        self.verification_tier_reason = verification_tier_reason
        self.distinguishability_score = distinguishability_score
        self.a_coverage = a_coverage
        self.structural_module_index = structural_module_index
        self.structural_module_kind = structural_module_kind
        self.structural_center_header = structural_center_header
        self.structural_module_functions = structural_module_functions or []
        self.anchor_pairs = anchor_pairs or []
        self.target_module = Module(f"target_{pair_id}")
        self.library_module = Module(f"library_{pair_id}")


def tag_to_hidx_basename(tag: Optional[str]) -> str:
    """
    与 build_signature_db.tag_to_hidx_basename 一致：
    fuzzy_<basename>.hidx 及 call_graph_lib/<lib>/<basename>/ 使用同一 basename。
    """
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


def sanitize_tag_for_filename(tag: str) -> str:
    if tag is None:
        return "unknown"
    out = str(tag).strip()
    out = out.replace("/", "_SLASH_")
    out = out.replace("\\", "_BSLASH_")
    out = out.replace(":", "_COLON_")
    out = out.replace("*", "_STAR_")
    out = out.replace("?", "_QMARK_")
    out = out.replace('"', "_QUOTE_")
    out = out.replace("<", "_LT_")
    out = out.replace(">", "_GT_")
    out = out.replace("|", "_PIPE_")
    out = out.replace("\n", "").replace("\r", "").strip()
    return out


def parse_target_hidx(hidx_path: str) -> List[Tuple[str, str, str]]:
    records = []
    if not os.path.exists(hidx_path):
        return records
    with open(hidx_path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            h, fn, fp = parts[0].strip(), parts[1].strip(), parts[2].strip()
            if not h or not fn or not fp:
                continue
            if not fp.startswith("/"):
                fp = "/" + fp
            records.append((h, fn, fp))
    return records


# hidx 解析全局缓存 (同一库版本的签名文件在多个 target 间复用, 避免重复 I/O 解析)
_hidx_parse_cache: Dict[str, List[Tuple[str, str, str]]] = {}


def parse_repo_hidx(hidx_path: str) -> List[Tuple[str, str, str]]:
    if hidx_path in _hidx_parse_cache:
        return _hidx_parse_cache[hidx_path]
    records = []
    if not os.path.exists(hidx_path):
        _hidx_parse_cache[hidx_path] = records
        return records
    with open(hidx_path, "r", encoding="utf-8", errors="ignore") as f:
        lines = [x.strip() for x in f if x.strip()]
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        h = parts[0].strip()
        fp = parts[1].strip()
        feature = parts[2].strip()
        fn = feature.split("@", 1)[0].strip()
        if not h or not fn or not fp:
            continue
        if not fp.startswith("/"):
            fp = "/" + fp
        records.append((h, fn, fp))
    _hidx_parse_cache[hidx_path] = records
    return records


def infer_target_program_from_filename(detection_file: str) -> str:
    name = os.path.basename(detection_file)
    if name.startswith("result_") and name.endswith("_func_detail.json"):
        return name[len("result_"):-len("_func_detail.json")]
    if name.startswith("result_") and name.endswith("_func"):
        return name[len("result_"):-len("_func")]
    if name.startswith("result_") and name.endswith(".json"):
        core = name[len("result_"):-len(".json")]
        return core[:-len("_func")] if core.endswith("_func") else core
    if name.startswith("detection_") and name.endswith(".txt"):
        return name[len("detection_"):-len(".txt")]
    return os.path.splitext(name)[0]


def _norm_rel_path(path_str: str) -> str:
    s = str(path_str).strip()
    if not s:
        return ""
    return s if s.startswith("/") else "/" + s


def load_detection_results(detection_file: str) -> Dict[str, Dict[str, Dict[str, List[Dict[str, str]]]]]:
    """
    统一输出格式：
    {
      target_program: {
        lib_name: {
          version: [{"target_hash","target_func","target_file","oss_hash","oss_func","oss_file"}, ...]
        }
      }
    }
    """
    results = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    path = Path(detection_file)
    if not path.exists():
        return {}

    with open(path, "r", encoding="utf-8") as f:
        content = f.read().strip()
    if not content:
        return {}

    # JSON 输入：兼容 result_*_func 与 result_*_func_detail.json
    # {
    #   "<target>": [
    #     {"lib":"x","version":"v","matched_pairs":[
    #        {"target_hash":"...","target_func_name":"...","target_paths":[...],
    #         "oss_hash":"...","oss_func_name":"...","oss_paths":[...]}
    #     ]}
    #   ]
    # }
    if content.startswith("{"):
        try:
            payload = json.loads(content)
            for target_program, items in payload.items():
                if not isinstance(items, list):
                    continue
                for item in items:
                    # 详细格式: dict
                    if not isinstance(item, dict):
                        # 旧格式: [lib, version, {file:[funcs]}]
                        if not isinstance(item, list) or len(item) < 3:
                            continue
                        lib_name = str(item[0]).strip()
                        version = str(item[1]).strip()
                        if not lib_name:
                            continue
                        if not version:
                            version = lib_name

                        file_to_funcs = item[2] if isinstance(item[2], dict) else {}
                        for file_path, func_list in file_to_funcs.items():
                            if not isinstance(func_list, list):
                                continue
                            for func_name in func_list:
                                target_func = str(func_name).strip()
                                if not target_func:
                                    continue
                                results[target_program][lib_name][version].append({
                                    "target_hash": "",
                                    "target_func": target_func,
                                    "target_file": _norm_rel_path(file_path),
                                    "oss_hash": "",
                                    "oss_func": target_func,
                                    "oss_file": "",
                                })
                        continue

                    lib_name = str(item.get("lib", "")).strip()
                    version = str(item.get("version", "")).strip()
                    if not lib_name:
                        continue
                    if not version:
                        version = lib_name
                    pairs = item.get("matched_pairs", [])
                    if not isinstance(pairs, list):
                        continue
                    for mp in pairs:
                        if not isinstance(mp, dict):
                            continue
                        t_hash = str(mp.get("target_hash", "")).strip()
                        t_func = str(mp.get("target_func_name", "")).strip()
                        t_paths = mp.get("target_paths", []) if isinstance(mp.get("target_paths", []), list) else []
                        o_hash = str(mp.get("oss_hash", "")).strip()
                        o_func = str(mp.get("oss_func_name", "")).strip()
                        o_paths = mp.get("oss_paths", []) if isinstance(mp.get("oss_paths", []), list) else []
                        t_path = _norm_rel_path(t_paths[0]) if t_paths else ""
                        o_path = _norm_rel_path(o_paths[0]) if o_paths else ""
                        if not t_func and "|" in t_hash:
                            t_func = t_hash.split("|", 1)[1]
                        if not o_func and "|" in o_hash:
                            o_func = o_hash.split("|", 1)[1]
                        if not t_func and not t_hash:
                            continue
                        results[target_program][lib_name][version].append({
                            "target_hash": t_hash,
                            "target_func": t_func,
                            "target_file": t_path,
                            "oss_hash": o_hash,
                            "oss_func": o_func,
                            "oss_file": o_path,
                        })
            if results:
                return results
        except Exception:
            pass

    # 兼容 detection_*.txt（列可能不同）
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    for line in lines:
        if line.startswith("目标程序"):
            continue
        parts = line.split("\t")
        if len(parts) >= 8:
            target_program, lib_name, version = parts[0], parts[1], parts[2]
            target_func, oss_func = parts[5], parts[6]

            results[target_program][lib_name][version].append({
                "target_hash": "",
                "target_func": target_func,
                "target_file": "",
                "oss_hash": "",
                "oss_func": oss_func,
                "oss_file": "",
            })
        elif len(parts) >= 7:
            target_program, lib_name, version = parts[0], parts[1], parts[2]
            func_name = parts[5]
            results[target_program][lib_name][version].append({
                "target_hash": "",
                "target_func": func_name,
                "target_file": "",
                "oss_hash": "",
                "oss_func": func_name,
                "oss_file": "",
            })
    return results


def load_call_graph_from_path(file_path: str) -> Tuple[nx.DiGraph, Dict[str, Dict[str, object]]]:
    if not os.path.exists(file_path):
        raise FileNotFoundError(file_path)

    graph = nx.DiGraph()
    info: Dict[str, Dict[str, object]] = {}

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or "：" not in line:
                continue
            caller, rhs = line.split("：", 1)
            caller = caller.strip()
            if not caller:
                continue

            tokens = [t.strip() for t in rhs.split("，") if t.strip()]
            file_path_value = tokens[-1] if len(tokens) >= 2 else ""
            raw_callees = tokens[1:-1] if len(tokens) >= 2 else []
            callees = {c for c in raw_callees if c and c != caller}

            info[caller] = {"callees": callees, "file_path": file_path_value}
            graph.add_node(caller)
            for callee in callees:
                graph.add_edge(caller, callee)
                graph.add_node(callee)
    return graph, info


def load_target_graph(target_name: str, target_call_graph_dir: str) -> Tuple[nx.DiGraph, Dict[str, Dict[str, object]]]:
    file_path = os.path.join(target_call_graph_dir, target_name, "call_relations.txt")
    return load_call_graph_from_path(file_path)


# 库调用图 LRU 缓存 (同一库版本在多个目标间复用)
_lib_graph_cache: Dict[Tuple[str, str], Tuple[nx.DiGraph, Dict[str, Dict[str, object]]]] = {}
_LIB_GRAPH_CACHE_MAX = 4096  # 覆盖基准中全部库版本, 避免跨 target 重复加载调用图


def load_library_graph(library_name: str, version: str, lib_call_graph_dir: str) -> Tuple[
    nx.DiGraph, Dict[str, Dict[str, object]]]:
    """按 tag_to_hidx_basename(version) 子目录加载 call_relations.txt。带 LRU 缓存。"""
    cache_key = (library_name, version)
    if cache_key in _lib_graph_cache:
        return _lib_graph_cache[cache_key]

    lib_dir = os.path.join(lib_call_graph_dir, library_name)
    if not os.path.isdir(lib_dir):
        raise FileNotFoundError(f"库目录不存在: {lib_dir}")

    encoded = tag_to_hidx_basename(version)
    candidates_paths = [
        os.path.join(lib_dir, encoded, "call_relations.txt"),
        os.path.join(lib_dir, version, "call_relations.txt"),
        os.path.join(lib_dir, sanitize_tag_for_filename(version), "call_relations.txt"),
    ]
    result = None
    for preferred in candidates_paths:
        if os.path.exists(preferred):
            result = load_call_graph_from_path(preferred)
            break

    if result is None:
        legacy = os.path.join(lib_dir, f"{version}_call_relations.txt")
        if os.path.exists(legacy):
            result = load_call_graph_from_path(legacy)
    if result is None:
        candidates = [x for x in os.listdir(lib_dir) if x.endswith("call_relations.txt")]
        fuzzy = [x for x in candidates if version in x]
        if fuzzy:
            result = load_call_graph_from_path(os.path.join(lib_dir, fuzzy[0]))
    if result is None:
        # version == 库名 (如 fpconv@fpconv, 无git tag) → 查库名目录
        if version == library_name:
            for d in sorted(os.listdir(lib_dir)):
                cg = os.path.join(lib_dir, d, "call_relations.txt")
                if os.path.isfile(cg):
                    result = load_call_graph_from_path(cg);
                    break
        elif version == "master":
            starts = [x for x in candidates if x.startswith(library_name)]
            if starts:
                result = load_call_graph_from_path(os.path.join(lib_dir, starts[0]))
    if result is None:
        raise FileNotFoundError(f"未找到版本调用图: {library_name} {version}")

    # LRU 淘汰
    if len(_lib_graph_cache) >= _LIB_GRAPH_CACHE_MAX:
        _lib_graph_cache.pop(next(iter(_lib_graph_cache)))
    _lib_graph_cache[cache_key] = result
    return result


def find_directed_shortest_path_with_cutoff(
        graph: nx.DiGraph,
        src: str,
        dst: str,
        cutoff: int = 8,
) -> Optional[List[str]]:
    if src == dst:
        return [src]
    queue = deque([(src, [src])])
    visited = {src}
    while queue:
        node, path = queue.popleft()
        if len(path) - 1 >= cutoff:
            continue
        for nxt in graph.successors(node):
            if nxt == dst:
                return path + [nxt]
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, path + [nxt]))
    return None


def collect_bridge_nodes_with_sources(
        graph: nx.DiGraph,
        anchors: Set[str],
        max_path_depth: int = 8,
) -> Tuple[Set[str], Dict[str, Set[str]]]:
    bridge_nodes: Set[str] = set()
    bridge_sources: Dict[str, Set[str]] = defaultdict(set)
    anchor_list = sorted(anchors)
    for i in range(len(anchor_list)):
        for j in range(len(anchor_list)):
            if i == j:
                continue
            src, dst = anchor_list[i], anchor_list[j]
            path = find_directed_shortest_path_with_cutoff(graph, src, dst, max_path_depth)
            if path and len(path) >= 3:
                mids = path[1:-1]
                bridge_nodes.update(mids)
                for mid in mids:
                    bridge_sources[mid].add(f"{src}->{dst}")
    return bridge_nodes, bridge_sources


def collect_direct_callers(graph: nx.DiGraph, anchors: Set[str]) -> Set[str]:
    callers: Set[str] = set()
    for func in anchors:
        for parent in graph.predecessors(func):
            if not is_standard_library_function(parent):
                callers.add(parent)
    return callers


def collect_direct_callees(graph: nx.DiGraph, nodes: Set[str]) -> Set[str]:
    callees: Set[str] = set()
    for func in nodes:
        for child in graph.successors(func):
            if not is_standard_library_function(child):
                callees.add(child)
    return callees


def graph_node_tls_hash(node_id: str) -> str:
    """调用图节点 id 约定为 ``TLSH|symbol``，与 hidx 一致；配对与索引以 TLSH 为键。"""
    if not node_id:
        return ""
    return node_id.split("|", 1)[0].strip()


def graph_node_func_name(node_id: str) -> str:
    if not node_id:
        return ""
    parts = node_id.split("|", 1)
    return parts[1] if len(parts) > 1 else parts[0]


def _parse_prototypes_ctags(file_path: str) -> Set[str]:
    """解析头文件中的函数 prototype（CNEPS findHdr 语义）。"""
    if not os.path.isfile(file_path):
        return set()
    try:
        ctags_out = subprocess.check_output(
            f'{CTAGS_PATH} -f - --output-format=json --kinds-C=p '
            f'--fields="*" "{file_path}"',
            stderr=subprocess.STDOUT,
            shell=True,
        ).decode(errors="ignore")
    except (subprocess.CalledProcessError, OSError):
        return set()
    protos: Set[str] = set()
    for rec in ctags_out.split("\n"):
        if not rec:
            continue
        try:
            row = json.loads(rec)
        except json.JSONDecodeError:
            continue
        if row.get("kind") == "prototype":
            protos.add(row["name"])
    return protos


def build_hidx_node_maps(
        hidx_records: List[Tuple[str, str, str]],
) -> Tuple[Set[str], Dict[str, str]]:
    """从 target.hidx 构建节点集合与 node→file 映射（TLSH|symbol）。"""
    nodes: Set[str] = set()
    node_to_file: Dict[str, str] = {}
    for h, fn, fp in hidx_records:
        node = f"{h}|{fn}"
        fp_norm = _norm_rel_path(fp)
        nodes.add(node)
        node_to_file[node] = fp_norm
    return nodes, node_to_file


def resolve_target_abs_path(
        rel_path: str,
        target_program: str,
        source_root: str = DEFAULT_TARGET_SOURCE_ROOT,
) -> Optional[str]:
    rel = _norm_rel_path(rel_path).lstrip("/")
    if not rel or not target_program:
        return None
    cand = os.path.join(source_root, target_program, rel)
    return cand if os.path.isfile(cand) else None


def build_path_to_proto(
        node_to_file: Dict[str, str],
        *,
        target_program: str = "",
        source_root: str = DEFAULT_TARGET_SOURCE_ROOT,
) -> Dict[str, Set[str]]:
    """头文件路径 → prototype 集合；扫描 hidx 涉及目录下的 .h。"""
    path2proto: Dict[str, Set[str]] = {}
    header_rel_paths: Set[str] = set()
    for fp in set(node_to_file.values()):
        if not fp:
            continue
        if _extract_header_name(fp):
            header_rel_paths.add(_norm_rel_path(fp))
            continue
        abs_impl = resolve_target_abs_path(fp, target_program, source_root)
        if not abs_impl:
            continue
        hdir_abs = os.path.dirname(abs_impl)
        hdir_rel = os.path.dirname(_norm_rel_path(fp))
        if not os.path.isdir(hdir_abs):
            continue
        for fn in os.listdir(hdir_abs):
            if not fn.lower().endswith((".h", ".hpp", ".hxx", ".h++")):
                continue
            header_rel_paths.add(_norm_rel_path(os.path.join(hdir_rel, fn)))

    for hp in header_rel_paths:
        abs_hp = resolve_target_abs_path(hp, target_program, source_root)
        if not abs_hp:
            continue
        protos = _parse_prototypes_ctags(abs_hp)
        if protos:
            path2proto[_norm_rel_path(hp)] = protos
    return path2proto


def _impl_declared_in_header(
        impl_node: str,
        header_path: str,
        path2proto: Dict[str, Set[str]],
) -> bool:
    fn = graph_node_func_name(impl_node)
    return bool(fn and fn in path2proto.get(header_path, set()))


def build_module_from_anchors(
        graph: nx.DiGraph,
        anchors: Set[str],
        module_name: str,
        max_path_depth: int = 8,
        verbose_expand: bool = False,
        verbose_func_limit: int = 20,
        verbose_prefix: str = "",
) -> Module:
    """
    目标/库侧局部模块：与论文一致的四步构造。
    (1) A：传入锚点集（目标侧为 C_i^P ∩ V；库侧为对应版本已配对的库节点）。
    (2) B：锚点间有向路径上的中间节点（长度≥3 的最短路径中间段）。
    (3) U：A 中每个匹配点在 G 上的直接前驱（caller），去重并排除标准库节点。
    (4) D：A∪B 上每个节点的直接后继（callee），一跳，排除标准库节点。
    """
    module = Module(module_name)
    A = {f for f in anchors if f in graph}
    if not A:
        if verbose_expand:
            print(f"{verbose_prefix}A=0, B=0, U=0, D=0, ALL=0（无有效锚点）")
        return module

    # |A|过大时 O(|A|²) BFS 开销太高, 跳过 B 计算
    if len(A) <= 50:
        B, B_sources = collect_bridge_nodes_with_sources(graph, A, max_path_depth=max_path_depth)
    else:
        B, B_sources = set(), {}

    U_raw = collect_direct_callers(graph, A)
    U = {u for u in U_raw if u in graph}
    
    # U层调用者过多说明锚点是通用函数，跳过U层扩展，但保留B/D层扩展
    if len(U) > MAX_U_LAYER_SIZE:
        if verbose_expand:
            print(f"{verbose_prefix}U层调用者={len(U)}>{MAX_U_LAYER_SIZE}，锚点为通用函数，跳过U层扩展")
        U = set()
    
    U_sources: Dict[str, Set[str]] = defaultdict(set)
    for a in A:
        for parent in graph.predecessors(a):
            if parent in U:
                U_sources[parent].add(a)

    D_raw = collect_direct_callees(graph, A | B)
    D = {d for d in D_raw if d in graph}
    D_sources: Dict[str, Set[str]] = defaultdict(set)
    for src in A | B:
        for child in graph.successors(src):
            if child in D:
                D_sources[child].add(src)

    all_nodes = A | B | U | D
    for f in all_nodes:
        module.add_function(f)

    # 保存真实角色
    module.anchors = set(A)
    module.up_callers = set(U - A)  # U中排除了已经在A中的
    module.bridges = set(B - A)  # B中排除了已经在A中的
    module.down_callees = set(D - A - B)  # D中排除已在A/B中的

    for caller in all_nodes:
        for callee in graph.successors(caller):
            if callee in all_nodes:
                module.add_internal_call(caller, callee)

    for f in all_nodes:
        for parent in graph.predecessors(f):
            if parent not in all_nodes:
                module.entry_points.add(f)
        for child in graph.successors(f):
            if child not in all_nodes:
                module.exit_points.add(f)

    if verbose_expand:
        def _show_set(name: str, values: Set[str], source_map: Optional[Dict[str, Set[str]]] = None) -> None:
            ordered = sorted(values)
            show = ordered[:verbose_func_limit]
            suffix = "" if len(ordered) <= verbose_func_limit else f" ... (+{len(ordered) - verbose_func_limit})"
            print(f"{verbose_prefix}{name}={len(values)}")
            if show:
                lines = []
                for func in show:
                    if source_map is None:
                        lines.append(func)
                        continue
                    introducers = sorted(source_map.get(func, set()))
                    if introducers:
                        intro_str = ",".join(introducers[:3])
                        if len(introducers) > 3:
                            intro_str += f"...(+{len(introducers) - 3})"
                        lines.append(f"{func} [引入函数: {intro_str}]")
                    else:
                        lines.append(func)
                print(f"{verbose_prefix}{name}_funcs: {lines}{suffix}")

        print(
            f"{verbose_prefix}A={len(A)}, B={len(B)}, U={len(U)}, D={len(D)}, ALL={len(all_nodes)}"
        )
        _show_set("A", A)
        _show_set("B", B, B_sources)
        _show_set("U", U, U_sources)
        _show_set("D", D, D_sources)

    return module


def save_module_pairs(module_pairs: List[ModulePair], output_dir: str) -> None:
    os.makedirs(output_dir, exist_ok=True)

    pkl_path = os.path.join(output_dir, "module_pairs_complete.pkl")
    with open(pkl_path, "wb") as f:
        pickle.dump(module_pairs, f)

    summary = []
    for pair in module_pairs:
        summary.append(
            {
                "lib": pair.lib,
                "version": pair.version,
                "pair_id": pair.pair_id,
                "target_anchors": pair.target_anchors,
                "library_anchors": pair.library_anchors,
                "version_support": pair.version_support,
                "support_ratio": pair.support_ratio,
                "direct_reuse": pair.direct_reuse,
                "direct_reuse_reason": pair.direct_reuse_reason,
                "raw_group_anchor_count": pair.raw_group_anchor_count,
                "module_expand_skipped": pair.module_expand_skipped,
                "module_expand_skip_reason": pair.module_expand_skip_reason,
                "verification_tier": pair.verification_tier,
                "verification_tier_reason": pair.verification_tier_reason,
                "distinguishability_score": round(pair.distinguishability_score, 6),
                "a_coverage": round(pair.a_coverage, 6),
                "structural_module_index": pair.structural_module_index,
                "structural_module_kind": pair.structural_module_kind,
                "structural_center_header": pair.structural_center_header,
                "structural_module_functions": pair.structural_module_functions,
                "anchor_pairs": pair.anchor_pairs,
                "target_module": {
                    "name": pair.target_module.name,
                    "functions": sorted(pair.target_module.functions),
                    "internal_calls": sorted(list(pair.target_module.internal_calls)),
                    "entry_points": sorted(pair.target_module.entry_points),
                    "exit_points": sorted(pair.target_module.exit_points),
                    "roles": {
                        "A": sorted(pair.target_module.anchors),
                        "U": sorted(pair.target_module.up_callers),
                        "B": sorted(pair.target_module.bridges),
                        "D": sorted(pair.target_module.down_callees),
                    },
                    "size": len(pair.target_module),
                },
                "library_module": {
                    "name": pair.library_module.name,
                    "functions": sorted(pair.library_module.functions),
                    "internal_calls": sorted(list(pair.library_module.internal_calls)),
                    "entry_points": sorted(pair.library_module.entry_points),
                    "exit_points": sorted(pair.library_module.exit_points),
                    "roles": {
                        "A": sorted(pair.library_module.anchors),
                        "U": sorted(pair.library_module.up_callers),
                        "B": sorted(pair.library_module.bridges),
                        "D": sorted(pair.library_module.down_callees),
                    },
                    "size": len(pair.library_module),
                },
            }
        )

    json_path = os.path.join(output_dir, "module_pairs_summary.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print(f"  [Pickle] {pkl_path}")
    print(f"  [JSON]   {json_path}")


def resolve_target_nodes_from_triple(
        m: dict,
        target_graph: nx.DiGraph,
        target_by_file_func: Dict[Tuple[str, str], Set[str]],
        target_by_func: Dict[str, Set[str]],
) -> Set[str]:
    """
    从检测 triple 解析目标侧节点 id（TLSH|symbol）。
    优先 hidx/检测报告，不强制要求节点存在于调用图。
    """
    target_func = m.get("target_func", "")
    target_file = m.get("target_file", "")
    file_key = _norm_rel_path(target_file) if target_file else ""
    t_nodes: Set[str] = set()
    t_hash = str(m.get("target_hash", "") or "").strip()

    if t_hash and target_func:
        t_nodes.add(f"{t_hash}|{target_func}")
    if t_hash and target_graph is not None:
        # 按图懒构建 TLSH 哈希 -> 节点集合 的索引, 避免每条 triple 全图重扫描+重复切分
        idx = target_graph.graph.get("nodes_by_hash")
        if idx is None:
            idx = defaultdict(set)
            for n in target_graph.nodes:
                idx[graph_node_tls_hash(n)].add(n)
            target_graph.graph["nodes_by_hash"] = idx
        t_nodes |= idx.get(t_hash, set())
    if file_key:
        t_nodes |= target_by_file_func.get((file_key, target_func), set())
    if not t_nodes and target_func:
        t_nodes |= target_by_func.get(target_func, set())
    return t_nodes


def build_tls_target_to_lib_map(
        triples_primary: list,
        target_graph: nx.DiGraph,
        target_by_file_func: Dict[Tuple[str, str], Set[str]],
        target_by_func: Dict[str, Set[str]],
        lib_sig_by_hash: Dict[str, Set[str]],
) -> Dict[str, str]:
    """主版本检测报告 triples → 目标节点到库签名节点的一一配对（锚点 A 不要求在调用图中）。"""
    map_target_to_lib: Dict[str, str] = {}
    cand_map: Dict[str, Set[str]] = defaultdict(set)
    for m in triples_primary:
        t_nodes = resolve_target_nodes_from_triple(
            m, target_graph, target_by_file_func, target_by_func,
        )
        t_hash = m.get("target_hash", "")
        o_hash = m.get("oss_hash", "")

        l_nodes = set()
        th_m = str(t_hash).strip() if t_hash else ""
        oh_m = str(o_hash).strip() if o_hash else ""
        for hk in (th_m, oh_m):
            if hk:
                l_nodes.update(lib_sig_by_hash.get(hk, set()))
        if not l_nodes:
            for tn in t_nodes:
                th = graph_node_tls_hash(tn)
                if th:
                    l_nodes.update(lib_sig_by_hash.get(th, set()))

        for tn in t_nodes:
            if l_nodes:
                cand_map[tn].update(l_nodes)

    used_lib_nodes: Set[str] = set()
    for tn in sorted(cand_map.keys()):
        candidates = sorted(cand_map[tn])
        chosen = None
        for ln in candidates:
            if ln not in used_lib_nodes:
                chosen = ln
                break
        if chosen is None:
            continue
        map_target_to_lib[tn] = chosen
        used_lib_nodes.add(chosen)
    return map_target_to_lib


def resolve_primary_lib_version(
        detection_file: str,
        target_program: str,
        lib_name: str,
        versions_map: Dict[str, list],
) -> str:
    """
    固定使用主版本：单一 version 键则用之；多键时优先 func_detail 的 primary_predicted_version，
    否则取 matched 条数最多的键。
    """
    if not versions_map:
        return lib_name
    if len(versions_map) == 1:
        return next(iter(versions_map))
    path = Path(detection_file)
    if path.suffix.lower() == ".json" and "func_detail" in path.name:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            items = payload.get(target_program)
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    if str(item.get("lib", "")).strip() != lib_name:
                        continue
                    pv = str(
                        item.get("primary_predicted_version")
                        or item.get("version")
                        or ""
                    ).strip()
                    if pv and pv in versions_map:
                        return pv
        except Exception:
            pass
    return max(versions_map.keys(), key=lambda vk: len(versions_map[vk]))


def _extract_header_name(file_path: str) -> Optional[str]:
    """如果 file_path 是头文件，返回其完整路径；否则返回 None。"""
    if not file_path:
        return None
    ext = os.path.splitext(file_path)[1].lower()
    if ext in (".h", ".hpp", ".hxx", ".h++"):
        return file_path
    return None


def build_target_modules(
        target_graph: nx.DiGraph,
        hidx_nodes: Set[str],
        node_to_file: Dict[str, str],
        *,
        target_program: str = "",
        source_root: str = DEFAULT_TARGET_SOURCE_ROOT,
) -> List[Module]:
    """
    Cneps-inspired: 每个头文件一个模块中心；节点 universe 仅来自 target.hidx。

    Rule 1: hidx 内 impl↔header 调用图边 → impl 归入 header 模块
    Rule 2: 同目录扩展（hidx 节点间）且 prototype 在该 header 中声明
    Rule 3: 未归属 hidx impl → orphan 模块（按源文件）
    """
    if not hidx_nodes:
        return []

    path2proto = build_path_to_proto(
        node_to_file, target_program=target_program, source_root=source_root,
    )

    header_nodes: Set[str] = set()
    impl_nodes: Set[str] = set()

    for node in hidx_nodes:
        fpath = node_to_file.get(node, "")
        if _extract_header_name(fpath):
            header_nodes.add(node)
        elif fpath:
            impl_nodes.add(node)

    header_to_module: Dict[str, Module] = {}
    assigned_impl: Set[str] = set()

    def graph_neighbors_in_hidx(node: str, outward: bool) -> Set[str]:
        it = target_graph.successors(node) if outward else target_graph.predecessors(node)
        return {n for n in it if n in hidx_nodes}

    for h_node in header_nodes:
        h_file = node_to_file[h_node]
        if h_file not in header_to_module:
            mod = Module(f"target_hdr_{h_file.replace('/', '_').replace('.', '_')}")
            mod.center_header = h_file
            mod.module_kind = "header_centered"
            mod.functions = {h_node}
            header_to_module[h_file] = mod
        else:
            header_to_module[h_file].functions.add(h_node)

        h_dir = os.path.dirname(h_file)
        related: Set[str] = set()

        for pred in graph_neighbors_in_hidx(h_node, outward=False):
            if pred in impl_nodes:
                related.add(pred)
        for succ in graph_neighbors_in_hidx(h_node, outward=True):
            if succ in impl_nodes:
                related.add(succ)

        for impl in list(related):
            impl_file = node_to_file.get(impl, "")
            if impl_file and os.path.dirname(impl_file) == h_dir:
                for other in graph_neighbors_in_hidx(impl, outward=True):
                    if other not in impl_nodes:
                        continue
                    if os.path.dirname(node_to_file.get(other, "")) != h_dir:
                        continue
                    if _impl_declared_in_header(other, h_file, path2proto):
                        related.add(other)
                for other in graph_neighbors_in_hidx(impl, outward=False):
                    if other not in impl_nodes:
                        continue
                    if os.path.dirname(node_to_file.get(other, "")) != h_dir:
                        continue
                    if _impl_declared_in_header(other, h_file, path2proto):
                        related.add(other)

        for node in related:
            header_to_module[h_file].functions.add(node)
            if node in impl_nodes:
                assigned_impl.add(node)

    unassigned = impl_nodes - assigned_impl
    file_to_unassigned: Dict[str, Set[str]] = defaultdict(set)
    for node in unassigned:
        f = node_to_file.get(node, "")
        if f:
            file_to_unassigned[f].add(node)

    for fpath, fnodes in file_to_unassigned.items():
        if not fnodes:
            continue
        mod = Module(f"target_file_{fpath.replace('/', '_').replace('.', '_')}")
        mod.functions = fnodes
        mod.module_kind = "orphan_file"
        mod.center_header = ""
        header_to_module[f"(orphan){fpath}"] = mod

    modules = list(header_to_module.values())
    modules.sort(key=lambda m: -len(m.functions))
    return modules


TARGET_MODULES_CACHE_VERSION = 3


def _hidx_fingerprint(hidx_path: str) -> str:
    if not os.path.isfile(hidx_path):
        return ""
    st = os.stat(hidx_path)
    return f"{st.st_mtime_ns}:{st.st_size}"


def _call_graph_fingerprint(call_graph_path: str) -> str:
    """调用图变更时使缓存失效。"""
    if not os.path.isfile(call_graph_path):
        return ""
    st = os.stat(call_graph_path)
    return f"{st.st_mtime_ns}:{st.st_size}"


def target_modules_cache_path(output_base: str, target_program: str) -> str:
    return os.path.join(output_base, f"target_modules_{target_program}", "structure_modules.json")


def _serialize_target_modules(modules: List[Module]) -> List[Dict[str, object]]:
    return [
        {
            "name": mod.name,
            "functions": sorted(mod.functions),
            "center_header": mod.center_header,
            "module_kind": mod.module_kind,
        }
        for mod in modules
    ]


def _deserialize_target_modules(items: List[Dict[str, object]]) -> List[Module]:
    modules: List[Module] = []
    for item in items:
        name = str(item.get("name", ""))
        funcs = item.get("functions") or []
        mod = Module(name)
        mod.functions = {str(f) for f in funcs}
        mod.center_header = str(item.get("center_header") or "")
        mod.module_kind = str(item.get("module_kind") or "header_centered")
        if not mod.center_header and mod.module_kind == "header_centered" and "(orphan)" in name:
            mod.module_kind = "orphan_file"
        modules.append(mod)
    modules.sort(key=lambda m: -len(m.functions))
    return modules


def load_or_build_target_modules(
        target_program: str,
        target_graph: nx.DiGraph,
        hidx_records: List[Tuple[str, str, str]],
        target_call_graph_dir: str,
        target_signature_dir: str,
        output_base: str,
        force_rebuild: bool = False,
        source_root: str = DEFAULT_TARGET_SOURCE_ROOT,
) -> Tuple[List[Module], bool, float]:
    """
    加载或构建目标程序结构模块（节点 universe = target.hidx 函数）。

    返回 (modules, from_cache, partition_sec)。
    """
    call_graph_path = os.path.join(target_call_graph_dir, target_program, "call_relations.txt")
    hidx_path = os.path.join(target_signature_dir, f"{target_program}.hidx")
    cache_path = target_modules_cache_path(output_base, target_program)
    cg_fp = _call_graph_fingerprint(call_graph_path)
    hidx_fp = _hidx_fingerprint(hidx_path)

    t0 = time.perf_counter()
    if not force_rebuild and os.path.isfile(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as f:
                payload = json.load(f)
            if (
                    payload.get("version") == TARGET_MODULES_CACHE_VERSION
                    and payload.get("call_graph_fingerprint") == cg_fp
                    and payload.get("hidx_fingerprint") == hidx_fp
                    and payload.get("target_program") == target_program
            ):
                modules = _deserialize_target_modules(payload.get("modules") or [])
                if modules:
                    return modules, True, time.perf_counter() - t0
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass

    hidx_nodes, node_to_file = build_hidx_node_maps(hidx_records)
    modules = build_target_modules(
        target_graph,
        hidx_nodes,
        node_to_file,
        target_program=target_program,
        source_root=source_root,
    )
    partition_sec = time.perf_counter() - t0

    os.makedirs(os.path.dirname(cache_path), exist_ok=True)
    payload = {
        "version": TARGET_MODULES_CACHE_VERSION,
        "target_program": target_program,
        "call_graph_path": call_graph_path,
        "hidx_path": hidx_path,
        "call_graph_fingerprint": cg_fp,
        "hidx_fingerprint": hidx_fp,
        "hidx_node_count": len(hidx_nodes),
        "module_count": len(modules),
        "modules": _serialize_target_modules(modules),
    }
    with open(cache_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return modules, False, partition_sec


def build_target_module_anchor_index(
        target_modules: List[Module],
) -> Tuple[Dict[int, Module], Dict[str, List[int]]]:
    """
    构建模块反向索引：node -> 所属模块编号列表（1-based）。
    仅构建一次，供各候选库复用。
    """
    idx_to_module: Dict[int, Module] = {}
    node_to_mod_indices: Dict[str, List[int]] = defaultdict(list)
    for mod_idx, tmod in enumerate(target_modules, 1):
        idx_to_module[mod_idx] = tmod
        for node in tmod.functions:
            node_to_mod_indices[node].append(mod_idx)
    return idx_to_module, node_to_mod_indices


def build_file_to_mod_indices(
        target_modules: List[Module],
        node_to_file: Dict[str, str],
) -> Dict[str, List[int]]:
    """源文件路径 → 包含该文件函数的结构模块编号（1-based）。"""
    file_to_mod: Dict[str, List[int]] = defaultdict(list)
    for mod_idx, tmod in enumerate(target_modules, 1):
        seen_files: Set[str] = set()
        for node in tmod.functions:
            fp = node_to_file.get(node, "")
            if fp and fp not in seen_files:
                seen_files.add(fp)
                file_to_mod[fp].append(mod_idx)
    return file_to_mod


def count_module_effective_functions(
        tmod: Module,
        node_to_file: Dict[str, str],
        hidx_by_file: Dict[str, Set[str]],
) -> int:
    """结构模块内函数 + 同源文件 hidx 函数（用于 a_coverage 分母）。"""
    files = {node_to_file.get(n, "") for n in tmod.functions} - {""}
    funcs = set(tmod.functions)
    for fp in files:
        funcs |= hidx_by_file.get(fp, set())
    return len(funcs)


def group_paired_anchors_by_module(
        paired_targets: Set[str],
        node_to_mod_indices: Dict[str, List[int]],
        node_to_file: Dict[str, str],
        file_to_mod_indices: Dict[str, List[int]],
        target_file_map: Optional[Dict[str, str]] = None,
        idx_to_module: Optional[Dict[int, Module]] = None,
) -> Dict[int, Set[str]]:
    """将 TLSH 配对锚点按结构模块分组（模块成员来自 target.hidx）。"""
    module_anchors: Dict[int, Set[str]] = defaultdict(set)
    # 构建 file -> node 的反向索引(用于文件路径回退)
    file_nodes: Dict[str, Set[str]] = {}
    if target_file_map and idx_to_module:
        for mod_idx, tmod in idx_to_module.items():
            for n in tmod.functions:
                fp = target_file_map.get(n, "")
                if fp and fp not in file_nodes:
                    file_nodes[fp] = set()
                if fp:
                    file_nodes[fp].add(n)

    for node in paired_targets:
        mod_indices = node_to_mod_indices.get(node)
        if not mod_indices:
            fp = node_to_file.get(node, "")
            if fp:
                # 用文件路径找同文件的其他调用图函数所在的模块
                mod_indices = file_to_mod_indices.get(fp, ())
                if not mod_indices and fp in file_nodes:
                    # 通过同文件的调用图函数反查模块
                    for other_node in file_nodes[fp]:
                        other_mods = node_to_mod_indices.get(other_node, [])
                        if other_mods:
                            mod_indices = tuple(other_mods)
                            break
        if not mod_indices:
            continue
        for mod_idx in mod_indices:
            module_anchors[mod_idx].add(node)
    return module_anchors


def process_detection_file(
        detection_file: str,
        output_base: str,
        target_call_graph_dir: str,
        lib_call_graph_dir: str,
        target_signature_dir: str,
        repo_functions_dir: str,
        max_path_depth: int,
        verbose_expand: bool,
        verbose_func_limit: int,
        timing_log_path: Optional[str] = None,
        rebuild_target_modules: bool = False,
) -> None:
    target_program = infer_target_program_from_filename(detection_file)
    print(f"\n{'=' * 80}")
    print(f"[处理] {target_program}")
    print(f"{'=' * 80}")

    detection_data = load_detection_results(detection_file)
    if target_program not in detection_data and len(detection_data) == 1:
        target_program = next(iter(detection_data.keys()))
    if target_program not in detection_data:
        print("  ✗ 结果中未找到该目标程序")
        return

    try:
        target_graph, target_info = load_target_graph(target_program, target_call_graph_dir)
    except Exception as e:
        print(f"  ✗ 目标调用图加载失败: {e}")
        return

    target_hidx_path = os.path.join(target_signature_dir, f"{target_program}.hidx")
    target_sig = parse_target_hidx(target_hidx_path)
    if not target_sig:
        print(f"  ✗ 未找到或空的 target.hidx: {target_hidx_path}")
        return

    hidx_nodes, hidx_node_to_file = build_hidx_node_maps(target_sig)
    print(f"  [hidx] {len(hidx_nodes)} 个函数节点 ({target_hidx_path})")

    target_modules, modules_from_cache, partition_sec = load_or_build_target_modules(
        target_program=target_program,
        target_graph=target_graph,
        hidx_records=target_sig,
        target_call_graph_dir=target_call_graph_dir,
        target_signature_dir=target_signature_dir,
        output_base=TARGET_MODULE_CACHE_DIR,
        force_rebuild=rebuild_target_modules,
    )
    cache_path = target_modules_cache_path(TARGET_MODULE_CACHE_DIR, target_program)
    if modules_from_cache:
        print(
            f"  [目标模块] 从缓存加载 {len(target_modules)} 个模块 "
            f"({partition_sec:.3f}s, 不计入扩展计时)"
        )
        print(f"  [目标模块] 缓存路径: {cache_path}")
    else:
        print(
            f"  [目标模块] 新划分 {len(target_modules)} 个模块 "
            f"({partition_sec:.3f}s, 不计入扩展计时)"
        )
        print(f"  [目标模块] 已保存: {cache_path}")

    idx_to_module, node_to_mod_indices = build_target_module_anchor_index(target_modules)

    t_expand_start = time.perf_counter()

    target_by_func = defaultdict(set)
    target_by_file_func = defaultdict(set)
    target_node_to_file: Dict[str, str] = dict(hidx_node_to_file)
    target_hidx_by_file: Dict[str, Set[str]] = defaultdict(set)
    for h, fn, fp in target_sig:
        node = f"{h}|{fn}"
        fp_norm = _norm_rel_path(fp)
        target_by_func[fn].add(node)
        target_by_file_func[(fp_norm, fn)].add(node)
        target_hidx_by_file[fp_norm].add(node)
    for node, info in target_info.items():
        fp = str(info.get("file_path", "") or "").strip()
        if fp:
            target_node_to_file.setdefault(node, _norm_rel_path(fp))

    file_to_mod_indices = build_file_to_mod_indices(target_modules, target_node_to_file)
    module_pairs_all: List[ModulePair] = []

    # 每个候选库单独处理（固定主版本：不按 Group 再选版本）
    for lib_name, versions_map in detection_data[target_program].items():
        print(f"\n[库] {lib_name} | 检测中的 version 键数: {len(versions_map)}")

        lib_version = resolve_primary_lib_version(
            detection_file, target_program, lib_name, versions_map
        )
        print(f"  使用主版本（固定）: {lib_version}")

        try:
            lib_graph, _lib_info = load_library_graph(lib_name, lib_version, lib_call_graph_dir)
        except Exception as e:
            print(f"  ✗ 库调用图不存在: {lib_name}@{lib_version}")
            continue

        lib_sig_by_hash: Dict[str, Set[str]] = defaultdict(set)
        safe_ver = tag_to_hidx_basename(lib_version)
        lib_hidx = os.path.join(repo_functions_dir, lib_name, f"fuzzy_{safe_ver}.hidx")
        if not os.path.isfile(lib_hidx):
            print(f"  ✗ 库签名不存在: {lib_name}@{lib_version} ({lib_hidx})")
            continue
        for h, fn, _fp in parse_repo_hidx(lib_hidx):
            node = f"{h}|{fn}"
            lib_sig_by_hash[h].add(node)

        # 1) 该库在检测报告中的全部匹配节点并集（含不在调用图中的 hidx 节点）
        all_target_nodes: Set[str] = set()
        for version, triples in versions_map.items():
            for m in triples:
                for node in resolve_target_nodes_from_triple(
                        m, target_graph, target_by_file_func, target_by_func,
                ):
                    all_target_nodes.add(node)
        triples_primary = versions_map.get(lib_version) or []
        map_target_to_lib = build_tls_target_to_lib_map(
            triples_primary,
            target_graph,
            target_by_file_func,
            target_by_func,
            lib_sig_by_hash,
        )
        paired_targets_global = set(map_target_to_lib.keys())

        if not paired_targets_global:
            print(f"  ✗ 主版本 {lib_version} 下无任何 TLSH 配对，跳过该库")
            continue

        module_anchors_map = group_paired_anchors_by_module(
            paired_targets_global,
            node_to_mod_indices,
            target_node_to_file,
            file_to_mod_indices,
            target_file_map=hidx_node_to_file,
            idx_to_module=idx_to_module,
        )
        if not module_anchors_map:
            # 锚点不在调用图中(树哥特解析缺失) → 用原始锚点总数判定
            total_anchors = len(paired_targets_global)
            if total_anchors >= DIRECT_REUSE_ANCHOR_MIN:
                module_pair = ModulePair(
                    lib=lib_name, version=lib_version,
                    pair_id=f"nogroup__{lib_version}",
                    target_anchors=sorted(paired_targets_global),
                    library_anchors=[],
                    version_support=total_anchors, support_ratio=1.0,
                    raw_group_anchor_count=total_anchors,
                    direct_reuse=True,
                    direct_reuse_reason=f"|A|={total_anchors}≥{DIRECT_REUSE_ANCHOR_MIN} (不在调用图中, TLSH直接判复用)",
                    module_expand_skipped=True,
                    module_expand_skip_reason="anchors_not_in_callgraph",
                    anchor_pairs=[],
                )
                module_pairs_all.append(module_pair)
                print(f"  [无模块] |A|={total_anchors}≥{DIRECT_REUSE_ANCHOR_MIN} (不在调用图中) → direct_reuse")
            else:
                print(f"  ✗ 配对锚点未落入任何结构模块 (|A|={total_anchors}<{DIRECT_REUSE_ANCHOR_MIN})，跳过该库")
            continue

        for mod_idx in sorted(module_anchors_map.keys(),
                              key=lambda mi: -len(module_anchors_map[mi])):
            tmod = idx_to_module[mod_idx]
            target_seed_A: Set[str] = set(module_anchors_map[mod_idx])
            if not target_seed_A:
                continue

            a_count = len(target_seed_A)
            center_hdr = getattr(tmod, "center_header", "")

            lib_anchors_in_graph: Set[str] = {
                map_target_to_lib[n] for n in target_seed_A
                if map_target_to_lib[n] in lib_graph
            }
            if not lib_anchors_in_graph:
                # 锚点签名节点均不在库调用图中：无法 B/U/D 扩展，但 TLSH 锚点
                # 匹配证据本身成立。达到直接复用阈值时保留 pair（与 nogroup
                # 分支语义一致）；低于阈值且无扩展上下文时才跳过。
                if a_count >= DIRECT_REUSE_ANCHOR_MIN:
                    module_pair = ModulePair(
                        lib=lib_name, version=lib_version,
                        pair_id=f"noglib__{mod_idx}__{lib_version}",
                        target_anchors=sorted(target_seed_A),
                        library_anchors=sorted({map_target_to_lib[n] for n in target_seed_A}),
                        version_support=a_count,
                        support_ratio=a_count / max(1, len(all_target_nodes & tmod.functions)),
                        raw_group_anchor_count=a_count,
                        direct_reuse=True,
                        direct_reuse_reason=f"|A|={a_count}>={DIRECT_REUSE_ANCHOR_MIN} (锚点不在库调用图, TLSH直接判复用)",
                        module_expand_skipped=True,
                        module_expand_skip_reason="anchors_not_in_lib_callgraph",
                        anchor_pairs=[
                            {"target": t, "library": map_target_to_lib[t]}
                            for t in sorted(target_seed_A)
                        ],
                    )
                    module_pairs_all.append(module_pair)
                    print(f"  [组件 {mod_idx}] |A|={a_count}>={DIRECT_REUSE_ANCHOR_MIN} (锚点不在库调用图) → direct_reuse")
                else:
                    print(f"  [组件 {mod_idx}] 跳过: {a_count} 个锚点均不在库调用图中且 |A|<{DIRECT_REUSE_ANCHOR_MIN}")
                continue

            pair_id = f"comp{mod_idx}__{lib_version}"
            anchor_pairs = [
                {"target": t, "library": map_target_to_lib[t]}
                for t in sorted(target_seed_A)
                if map_target_to_lib.get(t) in lib_graph
            ]
            support_ratio = a_count / max(1, len(all_target_nodes & tmod.functions))

            if a_count >= DIRECT_REUSE_ANCHOR_MIN:
                module_pair = ModulePair(
                    lib=lib_name, version=lib_version, pair_id=pair_id,
                    target_anchors=sorted(target_seed_A),
                    library_anchors=sorted(lib_anchors_in_graph),
                    version_support=a_count, support_ratio=support_ratio,
                    raw_group_anchor_count=a_count,
                    direct_reuse=True,
                    direct_reuse_reason=f"|A|={a_count}>={DIRECT_REUSE_ANCHOR_MIN}",
                    module_expand_skipped=True,
                    module_expand_skip_reason="direct_reuse_by_anchor_count",
                    anchor_pairs=anchor_pairs,
                )
                module_pairs_all.append(module_pair)
                print(f"  [组件 {mod_idx}] |A|={a_count}≥{DIRECT_REUSE_ANCHOR_MIN} → direct_reuse")
                continue

            # <30 → B/U/D 扩展 + LLM
            module_pair = ModulePair(
                lib=lib_name, version=lib_version, pair_id=pair_id,
                target_anchors=sorted(target_seed_A),
                library_anchors=sorted(lib_anchors_in_graph),
                version_support=a_count, support_ratio=support_ratio,
                raw_group_anchor_count=a_count,
                direct_reuse=False, direct_reuse_reason="",
                module_expand_skipped=False, module_expand_skip_reason="",
                anchor_pairs=anchor_pairs,
            )
            module_pair.target_module = build_module_from_anchors(
                target_graph, target_seed_A,
                f"target_{pair_id}",
                max_path_depth=max_path_depth,
                verbose_expand=verbose_expand,
                verbose_func_limit=verbose_func_limit,
                verbose_prefix="      [Target] ",
            )
            module_pair.library_module = build_module_from_anchors(
                lib_graph, lib_anchors_in_graph,
                f"library_{pair_id}",
                max_path_depth=max_path_depth,
                verbose_expand=verbose_expand,
                verbose_func_limit=verbose_func_limit,
                verbose_prefix="      [Library] ",
            )
            module_pairs_all.append(module_pair)
            print(
                f"  [组件 {mod_idx}/{len(target_modules)}] "
                f"|A|={a_count}<{DIRECT_REUSE_ANCHOR_MIN} → BUD expand "
                f"| target_mod={len(module_pair.target_module)} "
                f"lib_mod={len(module_pair.library_module)}"
            )

    if module_pairs_all:
        output_dir = os.path.join(output_base, f"modules_{target_program}")
        save_module_pairs(module_pairs_all, output_dir)
        print(f"\n[完成] 模块对数量: {len(module_pairs_all)}")
        print(f"输出目录: {output_dir}")
    else:
        print("\n[完成] 未生成模块对")

    elapsed = time.perf_counter() - t_expand_start
    n_pairs = len(module_pairs_all)
    print(
        f"\n[计时] 模块扩展（本目标 {target_program}，不含目标模块划分）: "
        f"{elapsed:.3f}s | 模块对数: {n_pairs}"
    )
    log_path = timing_log_path if timing_log_path else os.path.join(output_base, "module_expand_time.txt")
    try:
        log_dir = os.path.dirname(log_path)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as tf:
            if not os.path.isfile(log_path) or os.path.getsize(log_path) == 0:
                tf.write("# target,expand_sec,num_pairs  (expand_sec excludes target module partition)\n")
            tf.write(f"{target_program},{elapsed:.6f},{n_pairs}\n")
    except OSError as e:
        print(f"  [-] 计时日志写入失败 {log_path}: {e}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "基于检测结果构建模块对：CNEPS 式头文件结构模块 + Tier A/B/C 路由 "
            "(A=direct_reuse, B/C=BUD+LLM；C 附带整结构模块上下文)。"
        )
    )
    parser.add_argument("--detection-dir", type=str, default=DETECTION_INPUT_DIR, help="检测结果目录")
    parser.add_argument("--output-base", type=str, default=MODULE_OUTPUT_BASE, help="输出根目录")
    parser.add_argument("--target-call-graph-dir", type=str, default=TARGET_CALL_GRAPH_DIR, help="目标调用图目录")
    parser.add_argument("--lib-call-graph-dir", type=str, default=LIB_CALL_GRAPH_DIR, help="库调用图目录")
    parser.add_argument("--target-signature-dir", type=str, default=TARGET_SIGNATURE_DIR, help="目标程序签名目录")
    parser.add_argument("--repo-functions-dir", type=str, default=REPO_FUNCTIONS_DIR, help="库版本签名目录")
    parser.add_argument("--max-path-depth", type=int, default=8, help="有向路径搜索深度上限")
    parser.add_argument("--verbose-expand", action="store_true", help="输出每次模块扩展的 A/B/U/D 统计与函数名样本")
    parser.add_argument("--verbose-func-limit", type=int, default=20, help="详细日志中每个集合最多打印的函数名数量")
    parser.add_argument("--save-verbose-log", action="store_true",
                        help="为每个目标程序保存一份 module_expand_verbose.log")
    parser.add_argument(
        "--timing-log",
        type=str,
        default=None,
        help="追加写入每目标一行 CSV：target,expand_sec,num_pairs（expand_sec 不含目标模块划分）；"
             "默认写入 --output-base/module_expand_time.txt",
    )
    parser.add_argument(
        "--rebuild-target-modules",
        action="store_true",
        help="忽略已缓存的目标结构模块，重新划分并覆盖缓存",
    )
    args = parser.parse_args()

    detection_dir = os.path.abspath(os.path.expanduser(args.detection_dir))
    output_base = os.path.abspath(os.path.expanduser(args.output_base))
    target_call_graph_dir = os.path.abspath(os.path.expanduser(args.target_call_graph_dir))
    lib_call_graph_dir = os.path.abspath(os.path.expanduser(args.lib_call_graph_dir))
    target_signature_dir = os.path.abspath(os.path.expanduser(args.target_signature_dir))
    repo_functions_dir = os.path.abspath(os.path.expanduser(args.repo_functions_dir))

    if not os.path.isdir(detection_dir):
        raise FileNotFoundError(f"检测目录不存在: {detection_dir}")

    # 按 target 去重并优先选择 detail -> _func -> detection_.txt
    detection_by_target: Dict[str, Tuple[int, str]] = {}
    for name in sorted(os.listdir(detection_dir)):
        full = os.path.join(detection_dir, name)
        if not os.path.isfile(full):
            continue
        priority = None
        if name.startswith("result_") and name.endswith("_func_detail.json"):
            priority = 0
        elif name.startswith("result_") and name.endswith("_func"):
            priority = 1
        elif name.startswith("detection_") and name.endswith(".txt"):
            priority = 2
        if priority is None:
            continue
        tgt = infer_target_program_from_filename(full)
        old = detection_by_target.get(tgt)
        if old is None or priority < old[0]:
            detection_by_target[tgt] = (priority, full)

    detection_files = [v[1] for _, v in sorted(detection_by_target.items(), key=lambda kv: kv[0])]

    if not detection_files:
        print(f"未在 {detection_dir} 中找到检测结果文件")
        return

    print("=" * 80)
    print("expand_module_pairs")
    print("=" * 80)
    print(f"检测输入目录: {detection_dir}")
    print(f"输出根目录: {output_base}")
    print(f"目标调用图目录: {target_call_graph_dir}")
    print(f"库调用图目录: {lib_call_graph_dir}")
    print(f"目标签名目录: {target_signature_dir}")
    print(f"库签名目录: {repo_functions_dir}")
    print(f"检测结果文件数量: {len(detection_files)}")

    for i, file_path in enumerate(detection_files, 1):
        print(f"\n[{i}/{len(detection_files)}] {os.path.basename(file_path)}")
        try:
            if args.save_verbose_log:
                target_name = infer_target_program_from_filename(file_path)
                target_log_dir = os.path.join(output_base, f"modules_{target_name}")
                os.makedirs(target_log_dir, exist_ok=True)
                log_path = os.path.join(target_log_dir, "module_expand_verbose.log")
                with open(log_path, "w", encoding="utf-8") as log_f:
                    tee_out = TeeStream(sys.stdout, log_f)
                    with contextlib.redirect_stdout(tee_out), contextlib.redirect_stderr(tee_out):
                        process_detection_file(
                            detection_file=file_path,
                            output_base=output_base,
                            target_call_graph_dir=target_call_graph_dir,
                            lib_call_graph_dir=lib_call_graph_dir,
                            target_signature_dir=target_signature_dir,
                            repo_functions_dir=repo_functions_dir,
                            max_path_depth=args.max_path_depth,
                            verbose_expand=args.verbose_expand,
                            verbose_func_limit=max(1, args.verbose_func_limit),
                            timing_log_path=(
                                os.path.abspath(os.path.expanduser(args.timing_log))
                                if args.timing_log
                                else None
                            ),
                            rebuild_target_modules=args.rebuild_target_modules,
                        )
                print(f"  [日志] {log_path}")
            else:
                process_detection_file(
                    detection_file=file_path,
                    output_base=output_base,
                    target_call_graph_dir=target_call_graph_dir,
                    lib_call_graph_dir=lib_call_graph_dir,
                    target_signature_dir=target_signature_dir,
                    repo_functions_dir=repo_functions_dir,
                    max_path_depth=args.max_path_depth,
                    verbose_expand=args.verbose_expand,
                    verbose_func_limit=max(1, args.verbose_func_limit),
                    timing_log_path=(
                        os.path.abspath(os.path.expanduser(args.timing_log))
                        if args.timing_log
                        else None
                    ),
                    rebuild_target_modules=args.rebuild_target_modules,
                )
        except Exception as e:
            print(f"  ✗ 处理失败: {e}")


if __name__ == "__main__":
    main()