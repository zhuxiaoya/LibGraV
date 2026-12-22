#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
提取目标程序函数调用图（tree-sitter, 哈希+函数名联合键）。

输入: 目标签名目录（LIBGRAV_RESULT_ROOT/target_program_signature）
      目标源码根目录（LIBGRAV_TARGET_SOURCE_ROOT）
输出: <output-dir>/<target>/call_relations.txt
"""

import os
import sys
import json
import ctypes
import re
import argparse
from collections import defaultdict
from typing import Dict, List, Set, Optional

from tree_sitter import Language, Parser

import libgrav_config as cfg

TREE_SITTER_SO = str(cfg.TREE_SITTER_SO)
DEFAULT_TARGET_HIDX_DIR = str(cfg.TARGET_SIGNATURE_DIR)
DEFAULT_TARGET_SOURCE_ROOT = str(cfg.TARGET_SOURCE_ROOT)
DEFAULT_OUTPUT_DIR = str(cfg.CALLGRAPH_TARGET_DIR)
CPP_EXTS = (".c", ".cc", ".cpp", ".cxx", ".c++")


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


def parse_hidx(hidx_path: str) -> List[tuple]:
    entries = []
    with open(hidx_path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"): continue
            parts = line.split("\t")
            if len(parts) < 3: continue
            h, fn, fp = parts[0].strip(), parts[1].strip(), parts[2].strip()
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
        cur = stack.pop()
        yield cur
        for ch in reversed(cur.children):
            stack.append(ch)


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


def build_call_graph(parser, source_root, target_name, sig_entries):
    # 建立函数名 → 节点 ID 索引
    by_file_name = defaultdict(list)  # (file, name) → [node_ids]
    by_name = defaultdict(list)       # name → [node_ids]
    node_to_file = {}

    for h, fn, fp in sig_entries:
        key = f"{h}|{fn}"
        by_file_name[(fp, fn)].append(key)
        by_name[fn].append(key)
        node_to_file[key] = fp

    # 收集每个文件中有哪些哈希函数
    file_to_defs = defaultdict(list)
    for h, fn, fp in sig_entries:
        file_to_defs[fp].append((h, fn))

    edges = defaultdict(set)
    stats = {"parsed": 0, "missing": 0, "resolved": 0, "ambiguous": 0}

    for rel_path, defs in file_to_defs.items():
        abs_path = os.path.join(source_root, target_name, rel_path.lstrip("/"))
        if not abs_path.endswith(CPP_EXTS): continue
        src = read_source(abs_path)
        if src is None:
            stats["missing"] += 1
            continue
        stats["parsed"] += 1
        tree = parser.parse(src)
        root = tree.root_node

        # 本文件中函数名 → 节点 ID 列表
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

                # 优先同文件查找, 其次全局唯一匹配
                local = by_file_name.get((rel_path, callee_name), [])
                if local:
                    callee_nodes = local
                else:
                    global_hits = by_name.get(callee_name, [])
                    if len(global_hits) == 1:
                        callee_nodes = global_hits
                    elif len(global_hits) > 1:
                        stats["ambiguous"] += 1
                        continue
                    else:
                        continue

                for c in callers:
                    for d in callee_nodes:
                        edges[c].add(d)
                        stats["resolved"] += 1

    return edges, node_to_file, stats


def write_call_relations(out_path, edges, node_to_file):
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        for node in sorted(node_to_file.keys()):
            callees = sorted(edges.get(node, set()))
            if not callees: continue
            fp = node_to_file.get(node, "")
            line = f"{node}：{len(callees)}，{'，'.join(callees)}，{fp}"
            f.write(line + "\n")


def main():
    ap = argparse.ArgumentParser(description="目标程序调用图提取")
    ap.add_argument("--target-hidx", default=None, help="单个目标签名 hidx")
    ap.add_argument("--target-hidx-dir", default=DEFAULT_TARGET_HIDX_DIR)
    ap.add_argument("--target-source-root", default=DEFAULT_TARGET_SOURCE_ROOT)
    ap.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    if args.target_hidx:
        hidx_files = [os.path.abspath(args.target_hidx)]
    else:
        d = os.path.abspath(args.target_hidx_dir)
        hidx_files = [os.path.join(d, x) for x in sorted(os.listdir(d)) if x.endswith(".hidx")]

    if not hidx_files:
        print("未找到 .hidx 文件")
        return

    parser = build_parser()

    for hidx_path in hidx_files:
        target = os.path.basename(hidx_path)[:-len(".hidx")]
        out_rel = os.path.join(args.output_dir, target, "call_relations.txt")

        if not args.force and os.path.isfile(out_rel):
            print(f"[跳过] {target} (已存在)")
            continue

        sig = parse_hidx(hidx_path)
        if not sig:
            print(f"[跳过] {target} (空签名)")
            continue

        edges, n2f, stats = build_call_graph(parser, args.target_source_root, target, sig)
        write_call_relations(out_rel, edges, n2f)
        print(f"[完成] {target}: {len(n2f)} 函数, {sum(len(v) for v in edges.values())} 边, "
              f"parsed={stats['parsed']} resolved={stats['resolved']}")


if __name__ == "__main__":
    main()
