#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LibGraV 全局路径配置。

所有路径均可通过环境变量覆盖，默认值为相对项目根目录的 ``data/`` 与
``output/`` 子目录，因此代码中不含任何机器相关的绝对路径。

环境变量一览
------------
LIBGRAV_ROOT                 项目根目录（默认: 当前工作目录）
LIBGRAV_LIB_SOURCE_ROOT      库源码克隆根目录（默认: <root>/data/repos）
LIBGRAV_TARGET_SOURCE_ROOT   目标程序源码根目录（默认: <root>/data/targets）
LIBGRAV_SIG_ROOT             签名数据库根目录（默认: <root>/data/signatures）
LIBGRAV_RESULT_ROOT          输出根目录（默认: <root>/output）
LIBGRAV_OSS_URL_LIST         库列表文件，每行一个 GitHub URL
                             （默认: <root>/cve_oss_c_cpp_github_only.txt）
LIBGRAV_TREE_SITTER_SO       tree-sitter 的 my-languages.so 路径
                             （默认: <root>/vendor/my-languages.so）
LIBGRAV_LOCAL_MODEL_DIR      本地 LLM 目录（可选，留空则按模型名从 Hub 加载）
CTAGS_PATH                   ctags 可执行文件（默认: ctags，走 PATH）
"""

from __future__ import annotations

import os
from pathlib import Path


def _path(env: str, default: Path) -> Path:
    return Path(os.environ.get(env, str(default))).expanduser().resolve()


# 项目根目录
PROJECT_ROOT = _path("LIBGRAV_ROOT", Path(os.getcwd()))

# ── 输入与工作目录 ──
LIB_SOURCE_ROOT = _path("LIBGRAV_LIB_SOURCE_ROOT", PROJECT_ROOT / "data" / "repos")
TARGET_SOURCE_ROOT = _path("LIBGRAV_TARGET_SOURCE_ROOT", PROJECT_ROOT / "data" / "targets")
SIG_ROOT = _path("LIBGRAV_SIG_ROOT", PROJECT_ROOT / "data" / "signatures")
RESULT_ROOT = _path("LIBGRAV_RESULT_ROOT", PROJECT_ROOT / "output")

OSS_URL_LIST = _path(
    "LIBGRAV_OSS_URL_LIST", PROJECT_ROOT / "cve_oss_c_cpp_github_only.txt"
)
TREE_SITTER_SO = _path(
    "LIBGRAV_TREE_SITTER_SO", PROJECT_ROOT / "vendor" / "my-languages.so"
)

# ── 签名数据库子目录 ──
SIG_REPO_FUNCTIONS = SIG_ROOT / "repo_functions"
SIG_FUNCDATE = SIG_ROOT / "funcDate"
SIG_COMPONENT_DB = SIG_ROOT / "componentDB"
SIG_META = SIG_ROOT / "metaInfos"
SIG_VERIDX = SIG_ROOT / "verIDX"
SIG_INITIAL = SIG_ROOT / "initialSigs"
SIG_REPO_DATE = SIG_ROOT / "repo_date"
SIG_MAPPING = SIG_ROOT / "repo_mapping"

# ── 结果子目录 ──
TARGET_SIGNATURE_DIR = RESULT_ROOT / "target_program_signature"
CALLGRAPH_TARGET_DIR = RESULT_ROOT / "call_graph_target"
CALLGRAPH_LIB_DIR = RESULT_ROOT / "call_graph_lib"
DETECTION_RESULT_DIR = RESULT_ROOT  # 检测结果直接写入结果根目录
MODULE_VERIFICATION_DIR = RESULT_ROOT / "module_verification"

# ── 外部工具与模型 ──
CTAGS_PATH = os.environ.get("CTAGS_PATH", "ctags")
LOCAL_MODEL_DIR = os.environ.get("LIBGRAV_LOCAL_MODEL_DIR", "")
LOCAL_MODEL_NAME = os.environ.get("LIBGRAV_LOCAL_MODEL_NAME", "Qwen/Qwen2.5-7B-Instruct")

# 需要预先创建的目录
_DIRS = [
    LIB_SOURCE_ROOT,
    SIG_ROOT,
    SIG_REPO_FUNCTIONS,
    SIG_FUNCDATE,
    SIG_COMPONENT_DB,
    SIG_META,
    SIG_VERIDX,
    SIG_INITIAL,
    SIG_REPO_DATE,
    SIG_MAPPING,
    RESULT_ROOT,
    TARGET_SIGNATURE_DIR,
    CALLGRAPH_TARGET_DIR,
    CALLGRAPH_LIB_DIR,
]


def ensure_dirs() -> None:
    """按需创建输出/工作目录（不在 import 时产生副作用）。"""
    for d in _DIRS:
        d.mkdir(parents=True, exist_ok=True)


def as_str(p: Path) -> str:
    return str(p)
