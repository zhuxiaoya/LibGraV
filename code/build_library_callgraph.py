#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
提取库函数调用图（tree-sitter）。

默认遍历签名库中每个库的**全部版本**（repo_functions/<lib>/fuzzy_*.hidx），
逐个版本 checkout 源码后构建调用图，而不是只分析检测结果里出现过的版本。

输入: 库源码根目录（LIBGRAV_LIB_SOURCE_ROOT，git clone）
      库签名目录（LIBGRAV_SIG_ROOT/repo_functions/fuzzy_*.hidx）
输出: <output-dir>/<lib>/<encoded_version>/call_relations.txt
"""

import os
import sys
import json
import ctypes
import hashlib
import re
import subprocess
import argparse
from pathlib import Path
from collections import defaultdict
from typing import Dict, List, Set, Tuple, Optional
from urllib.parse import unquote

from tree_sitter import Language, Parser

import libgrav_config as cfg


TREE_SITTER_SO = str(cfg.TREE_SITTER_SO)
DEFAULT_RESULT_DIR = str(cfg.DETECTION_RESULT_DIR)
DEFAULT_REPO_FUNCTIONS = str(cfg.SIG_REPO_FUNCTIONS)

DEFAULT_LIB_SOURCE_ROOT = str(cfg.LIB_SOURCE_ROOT)
DEFAULT_OUTPUT_DIR = str(cfg.CALLGRAPH_LIB_DIR)
CPP_EXTS = (".c", ".cc", ".cpp", ".cxx", ".c++")


def tag_to_hidx_basename(tag: Optional[str]) -> str:
    if tag is None: return "unknown"
    raw = str(tag).strip()
    if not raw: return "unknown"
    s = raw.replace("/", "__SLASH__").replace("\x00", "__NULL__")
    if len(s) > 200:
        h = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        s = s[:170] + "__sha__" + h
    return s


def restore_tag_from_filename(filename: Optional[str]) -> Optional[str]:
    """从 fuzzy_<basename>.hidx 的 basename 还原原始 git tag。

    与预处理阶段 tag_to_hidx_basename / sanitize_tag_for_filename 的编码保持一致。
    """
    if filename is None:
        return None
    s = str(filename)
    if s.startswith("fuzzy_"):
        s = s[6:]
    if s.endswith(".hidx"):
        s = s[:-5]
    if "__sha__" in s:
        s = s.rsplit("__sha__", 1)[0]
    if "__SLASH__" in s or "__NULL__" in s:
        return s.replace("__SLASH__", "/").replace("__NULL__", "\x00")
    if "%" in s:
        try:
            return unquote(s)
        except Exception:
            pass
    tag = s.replace("_SLASH_", "/")
    tag = tag.replace("_BSLASH_", "\\")
    tag = tag.replace("_COLON_", ":")
    tag = tag.replace("_STAR_", "*")
    tag = tag.replace("_QMARK_", "?")
    tag = tag.replace("_QUOTE_", '"')
    tag = tag.replace("_LT_", "<")
    tag = tag.replace("_GT_", ">")
    tag = tag.replace("_PIPE_", "|")
    tag = tag.replace("_SPACE_", " ")
    return tag


def collect_all_versions(repo_functions_dir: str,
                         only_libs: Optional[Set[str]] = None
                         ) -> List[Tuple[str, str, str]]:
    """遍历签名库中每个库的全部版本。

    返回 (lib, version_tag, hidx_path) 列表；version_tag 由 hidx 文件名还原，
    无 tag 的库其 hidx 名为 fuzzy_<repo>.hidx，此时 version_tag == lib（表示 HEAD）。
    """
    root = Path(repo_functions_dir)
    if not root.is_dir():
        return []
    out: List[Tuple[str, str, str]] = []
    for lib_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        lib = lib_dir.name
        if only_libs and lib not in only_libs:
            continue
        for hidx in sorted(lib_dir.glob("fuzzy_*.hidx")):
            version = restore_tag_from_filename(hidx.name) or lib
            out.append((lib, version, str(hidx)))
    return out


def build_parser() -> Parser:
    try:
        language = Language(TREE_SITTER_SO, "cpp")
    except TypeError:
        lib = ctypes.CDLL(TREE_SITTER_SO)
        lib.tree_sitter_cpp.restype = ctypes.c_void_p
        language = Language(lib.tree_sitter_cpp())
    parser = Parser()
    try:
        parser.set_language(language)
    except (AttributeError, TypeError):
        parser.language = language
    return parser


def parse_hidx(hidx_path: str) -> List[Tuple[str, str, str]]:
    entries = []
    with open(hidx_path, "r", encoding="utf-8", errors="ignore") as f:
        lines = [x.strip() for x in f if x.strip()]
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) < 3: continue
        h, fp = parts[0].strip(), parts[1].strip()
        fn = parts[2].split("@", 1)[0].strip()
        if not h or not fn or not fp: continue
        if not fp.startswith("/"): fp = "/" + fp
        entries.append((h, fn, fp))
    return entries


def read_source(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as f:
            return f.read()
    except Exception:
        return None


def node_text(source: bytes, node) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")


def iter_nodes(root):
    stack = [root]
    while stack:
        cur = stack.pop(); yield cur
        for ch in reversed(cur.children): stack.append(ch)


def extract_func_name(source: bytes, decl_node) -> Optional[str]:
    txt = node_text(source, decl_node)
    m = re.findall(r"([A-Za-z_]\w*)\s*\(", txt)
    if m: return m[-1]
    if "::" in txt:
        tail = txt.split("::")[-1]
        m = re.match(r"\s*([A-Za-z_]\w*)", tail)
        if m: return m.group(1)
    return None


def extract_called_name(source: bytes, call_node) -> Optional[str]:
    try:
        fn_node = call_node.child_by_field_name("function")
    except Exception:
        fn_node = None
    if fn_node is None and call_node.named_child_count > 0:
        fn_node = call_node.named_children[0]
    if fn_node is None: return None

    if fn_node.type in ("identifier", "field_identifier"):
        return node_text(source, fn_node).strip()

    if fn_node.type in ("qualified_identifier", "scoped_identifier"):
        txt = node_text(source, fn_node).strip()
        if "::" in txt: return txt.split("::")[-1]
        return txt

    txt = node_text(source, fn_node).strip()
    if not txt: return None
    txt = txt.replace("->", ".")
    if "." in txt: txt = txt.split(".")[-1]
    if "::" in txt: txt = txt.split("::")[-1]
    txt = txt.strip("() *&")
    return txt or None


def build_call_graph(parser, source_root, sig_entries):
    by_file_name = defaultdict(list)
    by_name = defaultdict(list)
    node_to_file = {}

    for h, fn, fp in sig_entries:
        key = f"{h}|{fn}"
        by_file_name[(fp, fn)].append(key)
        by_name[fn].append(key)
        node_to_file[key] = fp

    file_to_defs = defaultdict(list)
    for h, fn, fp in sig_entries:
        file_to_defs[fp].append((h, fn))

    edges = defaultdict(set)
    stats = {"parsed": 0, "missing": 0, "resolved": 0, "ambiguous": 0}

    for rel_path, defs in file_to_defs.items():
        abs_path = os.path.join(source_root, rel_path.lstrip("/"))
        if not abs_path.endswith(CPP_EXTS): continue
        src = read_source(abs_path)
        if src is None:
            stats["missing"] += 1; continue
        stats["parsed"] += 1
        tree = parser.parse(src)
        root = tree.root_node

        caller_ids_by_name = defaultdict(list)
        for h, n in defs:
            caller_ids_by_name[n].append(f"{h}|{n}")

        for node in iter_nodes(root):
            if node.type != "function_definition": continue
            decl = node.child_by_field_name("declarator")
            body = node.child_by_field_name("body")
            if decl is None or body is None: continue
            caller_name = extract_func_name(src, decl)
            if not caller_name: continue
            callers = caller_ids_by_name.get(caller_name, [])
            if not callers: continue

            for sub in iter_nodes(body):
                if sub.type != "call_expression": continue
                callee_name = extract_called_name(src, sub)
                if not callee_name: continue

                local = by_file_name.get((rel_path, callee_name), [])
                if local:
                    callee_nodes = local
                else:
                    global_hits = by_name.get(callee_name, [])
                    if len(global_hits) == 1:
                        callee_nodes = global_hits
                    elif len(global_hits) > 1:
                        stats["ambiguous"] += 1; continue
                    else:
                        continue

                for c in callers:
                    for d in callee_nodes:
                        edges[c].add(d); stats["resolved"] += 1

    return edges, node_to_file, stats


def write_call_relations(out_path, edges, node_to_file):
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        for node in sorted(node_to_file.keys()):
            callees = sorted(edges.get(node, set()))
            if not callees: continue
            fp = node_to_file.get(node, "")
            f.write(f"{node}：{len(callees)}，{'，'.join(callees)}，{fp}\n")


def collect_lib_versions(result_dir: str) -> List[Tuple[str, str]]:
    pairs = set()
    for fn in sorted(os.listdir(result_dir)):
        if not fn.endswith("_func_detail.json"): continue
        with open(os.path.join(result_dir, fn)) as f:
            data = json.load(f)
        for items in data.values():
            if not isinstance(items, list): continue
            for item in items:
                if not isinstance(item, dict): continue
                lib = item.get("lib", "")
                ver = item.get("primary_predicted_version") or item.get("version", "")
                if lib and ver: pairs.add((lib, ver))
    return sorted(pairs)


def main():
    ap = argparse.ArgumentParser(
        description="LibGraV 库函数调用图提取（默认遍历每个库的全部版本）"
    )
    ap.add_argument("--repo-functions-dir", default=DEFAULT_REPO_FUNCTIONS,
                    help="库版本签名目录（含 <lib>/fuzzy_*.hidx）")
    ap.add_argument("--lib-source-root", default=DEFAULT_LIB_SOURCE_ROOT,
                    help="库源码 git clone 根目录")
    ap.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR,
                    help="调用图输出目录")
    ap.add_argument("--library", action="append", default=None,
                    help="仅处理指定库（可重复）；默认处理全部库")
    ap.add_argument("--from-detection", action="store_true",
                    help="仅处理检测结果中出现的版本（兼容旧的按需模式）")
    ap.add_argument("--result-dir", default=DEFAULT_RESULT_DIR,
                    help="配合 --from-detection 使用的检测结果目录")
    ap.add_argument("--force", action="store_true", help="覆盖已存在的输出")
    args = ap.parse_args()

    if args.from_detection:
        pairs = [(lib, ver, os.path.join(args.repo_functions_dir, lib,
                                         f"fuzzy_{tag_to_hidx_basename(ver)}.hidx"))
                 for lib, ver in collect_lib_versions(args.result_dir)]
        pairs = [(lib, ver, hidx) for lib, ver, hidx in pairs
                 if os.path.isfile(hidx)]
    else:
        only = set(args.library) if args.library else None
        pairs = collect_all_versions(args.repo_functions_dir, only)

    if not pairs:
        print("未解析到任何库版本")
        return

    parser = build_parser()
    print(f"待处理: {len(pairs)} 个库版本")

    for lib, version, hidx in pairs:
        ver_dir = tag_to_hidx_basename(version)
        out_rel = os.path.join(args.output_dir, lib, ver_dir, "call_relations.txt")
        if not args.force and os.path.isfile(out_rel):
            print(f"[跳过] {lib}@{version} (已存在)")
            continue

        sig = parse_hidx(hidx)
        if not sig:
            print(f"[跳过] {lib}@{version} (空签名)")
            continue

        # git checkout（version == lib 时表示无tag，使用当前HEAD）
        repo_path = os.path.join(args.lib_source_root, lib)
        is_git = os.path.isdir(os.path.join(repo_path, ".git"))
        version_is_tag = version != lib
        if is_git and version_is_tag:
            try:
                subprocess.run(["git", "-C", repo_path, "checkout", "-f", version],
                               capture_output=True, text=True, timeout=120, check=True)
            except subprocess.CalledProcessError:
                print(f"[跳过] {lib}@{version} (git checkout 失败)"); continue

        edges, n2f, stats = build_call_graph(parser, repo_path, sig)
        write_call_relations(out_rel, edges, n2f)

        # 恢复 HEAD
        if is_git and version_is_tag:
            subprocess.run(["git", "-C", repo_path, "checkout", "-f", "HEAD"],
                           capture_output=True, text=True, timeout=60)

        print(f"[完成] {lib}@{version}: {len(n2f)} funcs, "
              f"{sum(len(v) for v in edges.values())} edges")


if __name__ == "__main__":
    main()
