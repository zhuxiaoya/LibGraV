"""
Preprocessor.
Author:		Seunghoon Woo (seunghoonwoo@korea.ac.kr)
Modified: 	December 16, 2020.

与 build_signature_db.py 对齐：
- fuzzy_*.hidx 文件名：与 tag_to_hidx_basename / restore_tag_from_filename 一致；读盘时直接使用 listdir 得到的文件名，避免编码不一致。
- funcInfo：name@start@end@tag@nloc@cc@hv[@blame_author_time]；写入 _sig 的特征串为
  name@nloc@cc@hv@func_author_time（无 blame 字段时第五段为 NA）；_funcdate 取各版本行中该时间
  的最早值（ISO 字典序），不再使用 repo_date/tag 日期。
- saveMetaInfos：全局原始库 = 有明确路径归属时按路径（vendor/内嵌 → 真主库；单库原生路径），否则按时间最早；
  first_appearance 含 time_based_library、origin_method、path_sample。
- function_filtering：克隆过滤以 functionOrigins 中的原始库为准（已路径优先）；无记录时再按本库路径回退。
"""

import os
import sys
import re
import shutil
import json
import math
import time
import hashlib
from collections import defaultdict
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import unquote
import gc

"""GLOBALS"""
import libgrav_config as cfg

currentPath = str(cfg.SIG_ROOT)
separator = "#@#"
sep_len = len(separator)
# So far, do not change #

theta = 0.1  # Default value (0.1)
theta1 = 0.5
theta2 = 0.2  # Common function threshold: filter top 20% by df (high df = common = removed)
PATH_LIB_JACCARD_THRESHOLD = 0.5
_VENDOR_DIR_TOKENS = frozenset(
    {
        "thirdparty",
        "vendor",
        "external",
        "deps",
        "dependencies",
        "3rdparty",
        "third_party",
        "ext",
        "contrib",
        "lib",
        "libs",
        "libraries",
    }
)
resultPath = str(cfg.SIG_REPO_FUNCTIONS) + "/"  # Default path
verIDXpath = str(cfg.SIG_VERIDX) + "/"  # Default path
initialDBPath = str(cfg.SIG_INITIAL) + "/"  # Default path
finalDBPath = str(cfg.SIG_COMPONENT_DB) + "/"  # Default path
metaPath = str(cfg.SIG_META) + "/"  # Default path
weightPath = metaPath + "/weights/"
funcDatePath = str(cfg.SIG_FUNCDATE) + "/"  # Default path

# Generate directories (在 main() 中按需创建，避免 import 副作用)
shouldMake = [currentPath, verIDXpath, initialDBPath, finalDBPath, metaPath, funcDatePath, weightPath]

funcDateDict = {}

def normalize_date(date_str: str) -> str:
    """
    将输入的日期字符串统一转换为 YYYY-MM-DD 格式。
    支持：
      - ISO 8601 格式（如 "2024-01-01" 或 "2024-01-01T12:34:56+00:00"）
      - Unix 时间戳（10 位数字，秒）
      - 已为 "YYYY-MM-DD" 的不变
    无效或空值返回 "NODATE"。
    """
    if date_str is None:
        return "NODATE"
    s = str(date_str).strip()
    if s == "" or s.upper() in ("NA", "NODATE"):
        return "NODATE"

    # 若已经是 YYYY-MM-DD 格式（前10位），直接返回
    if len(s) >= 10 and s[4] == '-' and s[7] == '-':
        return s[:10]

    # 尝试 Unix 时间戳（10位纯数字）
    if s.isdigit() and len(s) == 10:
        try:
            from datetime import datetime, timezone
            dt = datetime.fromtimestamp(int(s), tz=timezone.utc)
            return dt.strftime("%Y-%m-%d")
        except (ValueError, OSError):
            pass

    return s


def _try_int(value):
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None


def _try_float(value):
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_hidx_func_info(func_info):
    """Parse hidx funcInfo: name@start@end@tag@nloc@cc@hv[@author].

    name 可含 '@'（如 operator () 的绝对路径里含 owner@@repo），故从右向左取固定尾部字段。
    """
    items = str(func_info or "").split("@")
    if len(items) < 7:
        return None

    def _parse_tail(tail_len):
        if len(items) < tail_len:
            return None
        tail = items[-tail_len:]
        if tail_len == 7:
            start, end, tag, nloc, cc, hv, author = tail
        else:
            start, end, tag, nloc, cc, hv = tail
            author = "NA"
        if _try_int(start) is None or _try_int(end) is None:
            return None
        if _try_int(nloc) is None or _try_int(cc) is None:
            return None
        if _try_float(hv) is None:
            return None
        name = "@".join(items[:-tail_len])
        if not name:
            return None
        return {
            "name": name,
            "start": start,
            "end": end,
            "tag": tag,
            "nloc": str(_try_int(nloc)),
            "cc": str(_try_int(cc)),
            "hv": str(_try_float(hv)),
            "author": author,
        }

    parsed = _parse_tail(7)
    if parsed is None:
        parsed = _parse_tail(6)
    return parsed


def parse_sig_feature_string(feature_str):
    """Parse stored feature: name@nloc@cc@hv[@author]."""
    items = str(feature_str or "").split("@")
    if len(items) < 4:
        return None

    def _parse_tail(tail_len):
        if len(items) < tail_len:
            return None
        tail = items[-tail_len:]
        if tail_len == 4:
            nloc, cc, hv, author = tail
        else:
            nloc, cc, hv = tail
            author = "NA"
        if _try_int(nloc) is None or _try_int(cc) is None:
            return None
        if _try_float(hv) is None:
            return None
        name = "@".join(items[:-tail_len])
        if not name:
            return None
        return {
            "name": name,
            "nloc": _try_int(nloc),
            "cc": _try_int(cc),
            "hv": _try_float(hv),
            "author": author,
        }

    parsed = _parse_tail(4) if len(items) >= 5 else None
    if parsed is None:
        parsed = _parse_tail(3)
    return parsed


def compute_mi_from_feature(feature_str):
    parsed = parse_sig_feature_string(feature_str)
    if parsed is None:
        return None
    loc = max(float(parsed["nloc"]), 0.1)
    cc = parsed["cc"]
    hv = max(float(parsed["hv"]), 0.1)
    return 171 - 5.2 * math.log(hv) - 0.23 * cc - 16.2 * math.log(loc)


def _func_name_from_sig_entry(func):
    feats = func.get("features") or []
    if not feats:
        return ""
    parsed = parse_sig_feature_string(feats[0])
    if parsed:
        return parsed["name"]
    parts = str(feats[0]).split("@")
    return parts[0] if parts else ""


def repo_short_name(repo_name: str) -> str:
    base = repo_name.split("@@")[-1] if "@@" in repo_name else repo_name
    return re.sub(r"[^a-zA-Z0-9]", "", base).lower()


def build_repo_short_index(repo_names: List[str]) -> Dict[str, str]:
    index: Dict[str, str] = {}
    for name in sorted(repo_names, key=len, reverse=True):
        short = repo_short_name(name)
        if len(short) < 2:
            continue
        if short not in index:
            index[short] = name
    return index


def _path_parts_normalized(file_path: str) -> List[str]:
    path = str(file_path).replace("\\", "/").strip().lower()
    return [re.sub(r"[^a-zA-Z0-9]", "", p).lower() for p in path.split("/") if p]


def _jaccard_binary(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    sa, sb = set(a), set(b)
    union = sa | sb
    return len(sa & sb) / len(union) if union else 0.0


def _best_path_lib_by_jaccard(
    parts: List[str],
    short_to_repo: Dict[str, str],
) -> Tuple[Optional[str], int]:
    best_repo: Optional[str] = None
    best_idx = -1
    for short, full in short_to_repo.items():
        if len(short) < 4:
            continue
        last_hit = -1
        for i, part in enumerate(parts):
            if short in part or part == short:
                if _jaccard_binary(part, short) >= PATH_LIB_JACCARD_THRESHOLD:
                    last_hit = i
        if last_hit >= 0 and last_hit >= best_idx:
            best_idx = last_hit
            best_repo = full
    return best_repo, best_idx


def infer_path_owner_library(
    file_path: str,
    current_repo: str,
    short_to_repo: Dict[str, str],
) -> str:
    parts = _path_parts_normalized(file_path)
    if not parts:
        return current_repo

    current_short = repo_short_name(current_repo)

    best_repo, best_idx = _best_path_lib_by_jaccard(parts, short_to_repo)
    if best_repo and best_repo != current_repo:
        return best_repo

    return current_repo


def load_repo_hash_file_paths(repo_name: str) -> Dict[str, Set[str]]:
    out: Dict[str, Set[str]] = defaultdict(set)
    repo_dir = os.path.join(resultPath, repo_name)
    if not os.path.isdir(repo_dir):
        return dict(out)
    for fname in os.listdir(repo_dir):
        if not fname.startswith("fuzzy_") or not fname.endswith(".hidx"):
            continue
        hidx_path = os.path.join(repo_dir, fname)
        try:
            with open(hidx_path, "r", encoding="UTF-8", errors="ignore") as fp:
                for raw in fp:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    cols = line.split("\t")
                    if len(cols) < 3:
                        continue
                    h, fpth = cols[0].strip(), cols[1].strip()
                    if h and fpth:
                        out[h].add(fpth)
        except OSError:
            continue
    return dict(out)


def resolve_effective_origin_library(
    func_hash: str,
    repo_name: str,
    time_origin_map: Dict[str, str],
    hash_paths: Dict[str, Set[str]],
    short_to_repo: Dict[str, str],
) -> Tuple[str, str, str, str, str]:
    """返回 effective_origin, time_origin, path_inferred, sample_path, origin_source。"""
    time_origin = time_origin_map.get(func_hash, "")
    paths = hash_paths.get(func_hash) or set()
    sample_path = sorted(paths)[0] if paths else ""

    path_owner = repo_name
    if paths:
        owners = [
            infer_path_owner_library(fp, repo_name, short_to_repo) for fp in paths
        ]
        path_owner = owners[0]
        for fp, owner in zip(paths, owners):
            if owner != repo_name:
                path_owner = owner
                sample_path = fp
                break

    if path_owner and path_owner != repo_name:
        return path_owner, time_origin, path_owner, sample_path, "path"

    if path_owner == repo_name and paths:
        return repo_name, time_origin, path_owner, sample_path, "native"

    if time_origin:
        return time_origin, time_origin, "", sample_path, "time"

    return "", time_origin, "", sample_path, "unknown"


def _earliest_date_for_library(
    owner_lib: str,
    timeline: List[dict],
    fallback_date: str,
) -> str:
    dates = [
        str(e.get("date", "")).strip()
        for e in timeline
        if e.get("library") == owner_lib and str(e.get("date", "")).strip() not in ("", "NODATE")
    ]
    if dates:
        return min(dates)
    return fallback_date or "NODATE"


def _earliest_library_by_time(
    candidate_libs: Set[str],
    timeline: List[dict],
    fallback_lib: str,
) -> str:
    best_lib = fallback_lib
    best_date: Optional[str] = None
    for e in timeline:
        lib = e.get("library")
        if lib not in candidate_libs:
            continue
        d = str(e.get("date", "")).strip()
        if not d or d == "NODATE":
            continue
        if best_date is None or d < best_date:
            best_date = d
            best_lib = lib
    return best_lib or fallback_lib


def resolve_global_origin_library(
    func_hash: str,
    appearing_libs: List[str],
    repo_paths_cache: Dict[str, Dict[str, Set[str]]],
    short_to_repo: Dict[str, str],
    time_origin_lib: str,
    time_origin_date: str,
    library_timeline: List[dict],
) -> Tuple[str, str, str, str]:
    """
    全局原始库：跨库扫描 hidx 路径。
    关键原则：
    - 通过路径段（包括文件名）与库短名的匹配推断函数归属；
    - 如果库 L 的路径段中包含其他库 M 的短名 → L 引用了 M 的代码，L 不是原始库；
    - 如果库 L 的路径段中不包含任何其他库的短名 → L 可能是原始库（原生路径）；
    - 仅一个库表现为路径原生 → 该库为原始库；
    - 多库均原生 → 这些库里按时间最早；
    - 无任何路径信息 → 回退时间原始库。
    返回 (owner_lib, owner_date, origin_method, sample_path)。
    """
    path_target_votes: Dict[str, int] = defaultdict(int)
    native_libs: Set[str] = set()
    sample_path = ""
    has_any_path = False
    has_foreign_path = False

    for lib in appearing_libs:
        paths = repo_paths_cache.get(lib, {}).get(func_hash) or set()
        if not paths:
            continue
        has_any_path = True
        foreign_owner: Optional[str] = None
        for fp in sorted(paths):
            owner = infer_path_owner_library(fp, lib, short_to_repo)
            if owner != lib:
                foreign_owner = owner
                if not sample_path:
                    sample_path = fp
                break
        if foreign_owner:
            path_target_votes[foreign_owner] += 1
            has_foreign_path = True
        else:
            native_libs.add(lib)

    if native_libs:
        if len(native_libs) == 1:
            owner_lib = next(iter(native_libs))
            owner_date = _earliest_date_for_library(
                owner_lib, library_timeline, time_origin_date
            )
            if has_foreign_path:
                return owner_lib, owner_date, "path_native_override_foreign", sample_path
            else:
                return owner_lib, owner_date, "path_native", sample_path
        else:
            owner_lib = _earliest_library_by_time(
                native_libs, library_timeline, time_origin_lib
            )
            owner_date = _earliest_date_for_library(
                owner_lib, library_timeline, time_origin_date
            )
            if has_foreign_path:
                return owner_lib, owner_date, "path_native_multi_time_override_foreign", sample_path
            else:
                return owner_lib, owner_date, "path_native_multi_time", sample_path

    if has_foreign_path:
        if path_target_votes:
            owner_lib = max(
                path_target_votes.items(),
                key=lambda x: (x[1], len(repo_short_name(x[0]))),
            )[0]
            owner_date = _earliest_date_for_library(
                owner_lib, library_timeline, time_origin_date
            )
            return owner_lib, owner_date, "path_inferred", sample_path
        else:
            lib = time_origin_lib if time_origin_lib and time_origin_lib != "UNKNOWN" else (
                appearing_libs[0] if appearing_libs else "UNKNOWN"
            )
            return lib, time_origin_date or "NODATE", "time_ambiguous_path", sample_path

    lib = time_origin_lib if time_origin_lib and time_origin_lib != "UNKNOWN" else (
        appearing_libs[0] if appearing_libs else "UNKNOWN"
    )
    return lib, time_origin_date or "NODATE", "time", ""


def tag_to_hidx_basename(tag):
    """
    与 build_signature_db.py 一致：用于 fuzzy_<basename>.hidx；仅 '/'→__SLASH__、NUL 处理及超长截断。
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


def restore_tag_from_filename(filename):
    """
    从 fuzzy_<basename>.hidx 的 basename（可不含 fuzzy_ 前缀）还原原始 tag；与 build_signature_db.py 一致。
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


def redundancyElimination():
    repo_list = [repo for repo in os.listdir(resultPath) if os.path.isdir(os.path.join(resultPath, repo))]
    total_repos = len(repo_list)
    print(f"[+] Starting redundancy elimination for {total_repos} repositories...")

    for idx, repoName in enumerate(repo_list, 1):
        print(f"[{idx}/{total_repos}] Processing repository: {repoName}")

        funcDateDict = {}
        tempDateDict = {}

        ver_entries = []
        repo_fun_dir = os.path.join(resultPath, repoName)
        for eachVersion in os.listdir(repo_fun_dir):
            if not eachVersion.startswith("fuzzy_") or not eachVersion.endswith(".hidx"):
                continue
            core = eachVersion[len("fuzzy_"): -len(".hidx")]
            versionName = restore_tag_from_filename(core)
            if not versionName or str(versionName).strip() == "":
                continue
            ver_entries.append((versionName, eachVersion))
        ver_entries.sort(key=lambda x: x[0])
        verTempLst = [vn for vn, _ in ver_entries]
        ver_file_by_name = dict(ver_entries)

        signature = {}
        verDict = {}

        try:
            ver_idx = 0
            for versionName in verTempLst:
                hidx_path = os.path.join(repo_fun_dir, ver_file_by_name[versionName])
                with open(hidx_path, "r", encoding="UTF-8") as fp:
                    verDict[versionName] = ver_idx
                    ver_idx += 1
                    body = "".join(fp.readlines()).strip()
                    for eachLine in body.split("\n")[1:]:
                        if eachLine == "" or eachLine == " ":
                            continue

                        hashval = eachLine.split("\t")[0]
                        funcInfo = eachLine.split("\t")[-1]

                        # ============================================================
                        # 修改：使用与 Processor.py 相同的 parse_hidx_func_info 逻辑
                        # 从右向左解析，支持函数名中含 @ 的情况
                        # ============================================================
                        parsed = parse_hidx_func_info(funcInfo)
                        if parsed is None:
                            continue

                        funcName = parsed["name"]
                        nloc = parsed["nloc"]
                        cc = parsed["cc"]
                        hv = parsed["hv"]
                        raw_author = parsed["author"].strip() if parsed["author"] else "NA"

                        # 使用 normalize_date 统一日期格式（与 Processor.py 一致）
                        func_author = normalize_date(raw_author)

                        featureStr = f"{funcName}@{nloc}@{cc}@{hv}@{func_author}"

                        if hashval not in signature:
                            signature[hashval] = {"vers": [], "features": []}
                            tempDateDict[hashval] = []
                            # 由于相同哈希值对应相同特征，只需存储一次
                            signature[hashval]["features"].append(featureStr)

                        signature[hashval]["vers"].append(str(ver_idx - 1))
                        # 函数时间来自上游 git blame（funcInfo 第 8 段），多版本取最早日期
                        if func_author and func_author != "NODATE":
                            tempDateDict[hashval].append(func_author)

        except Exception as e:
            print("Parsing error: ", e)
            continue

        # 存储函数诞生日期（跨版本取最早日期）
        for hashval in tempDateDict:
            dates = [d for d in tempDateDict[hashval] if d and d != "NODATE"]
            funcDateDict[hashval] = min(dates) if dates else "NODATE"

        fdate = open(funcDatePath + repoName + "_funcdate", 'w')
        for hashval in funcDateDict:
            fdate.write(hashval + '\t' + funcDateDict[hashval] + '\n')
        fdate.close()

        # 存储版本索引
        fidx = open(verIDXpath + repoName + "_idx", 'w')
        saveJson = []
        for verName in verTempLst:
            temp = {}
            temp["ver"] = verName
            temp["idx"] = str(verDict[verName])
            saveJson.append(temp)
        fidx.write(json.dumps(saveJson))
        fidx.close()

        # 存储初始签名
        f = open(initialDBPath + repoName + "_sig", 'w')
        saveJson = []
        for h, sig in signature.items():
            unique_features = [sig["features"][0]] if sig["features"] else []
            saveJson.append({
                "hash": h,
                "vers": sig["vers"],
                "features": unique_features
            })
        f.write(json.dumps(saveJson))
        f.close()

        print(f"    [+] Completed: {len(signature)} unique functions, {len(verTempLst)} versions")

    print(f"[+] Redundancy elimination completed for all {total_repos} repositories")


def saveMetaInfos():
    aveFuncJson = {}
    allFuncJson = {}
    uniqueJson = []
    unique = {}
    # 新增：函数原始库信息记录
    functionOriginJson = []  # 记录每个函数的原始库信息
    functionLibraryCount = {}  # 记录函数出现的库数量

    fave = open(metaPath + "aveFuncs", 'w')
    fall = open(metaPath + "allFuncs", 'w')
    funi = open(metaPath + "uniqueFuncs", 'w')
    # 新增：函数原始库信息输出文件
    forigin = open(metaPath + "functionOrigins", 'w')
    flibcount = open(metaPath + "functionLibraryCounts", 'w')

    # 新增：用于记录函数最早出现的信息
    functionFirstAppearance = {}  # 记录函数首次出现的库和时间
    libraryFunctionTimes = {}  # 记录每个库中函数的创建时间

    # 第一步：收集所有函数的首次出现信息
    print("[+] Collecting function first appearance information...")
    for OSS in os.listdir(initialDBPath):
        repoName = OSS.replace("_sig", "")

        # 读取函数日期信息
        funcDateFile = funcDatePath + repoName + "_funcdate"
        if os.path.isfile(funcDateFile):
            with open(funcDateFile, 'r', encoding="UTF-8") as fp:
                for line in fp:
                    if line.strip():
                        parts = line.split('\t')
                        if len(parts) >= 2:
                            hashval = parts[0]
                            dateStr = parts[1].strip()

                            if dateStr != "NODATE":
                                # 记录函数在库中的出现时间
                                if hashval not in libraryFunctionTimes:
                                    libraryFunctionTimes[hashval] = []
                                libraryFunctionTimes[hashval].append({
                                    'library': repoName,
                                    'date': dateStr
                                })

                                # 更新函数首次出现信息
                                if hashval not in functionFirstAppearance:
                                    functionFirstAppearance[hashval] = {
                                        'library': repoName,
                                        'date': dateStr
                                    }
                                else:
                                    # 比较日期，保留最早的
                                    current_date = functionFirstAppearance[hashval]['date']
                                    if dateStr < current_date:
                                        functionFirstAppearance[hashval] = {
                                            'library': repoName,
                                            'date': dateStr
                                        }

    # 第二步：处理每个仓库的元信息
    for OSS in os.listdir(initialDBPath):
        weightJson = {}
        repoName = OSS.replace("_sig", "")
        totFuncs = 0
        try:
            totVers = len(os.listdir(resultPath + repoName))
        except Exception as e:
            print("Error at saveMetaInfos: ", repoName, e)
            continue

        if totVers == 0:
            continue

        fwei = open(weightPath + "/" + repoName + "_weights", 'w')

        with open(initialDBPath + OSS, 'r', encoding="UTF-8") as fs:
            jsonStr = json.load(fs)
            totFuncs = len(jsonStr)

            for eachJson in jsonStr:
                hashval = eachJson['hash']
                verlst = eachJson['vers']

                if hashval not in unique:
                    unique[hashval] = []

                unique[hashval].append(repoName)
                weightJson[hashval] = math.log(float(totVers) / float(len(verlst)))

                # 新增：记录函数库数量
                if hashval not in functionLibraryCount:
                    functionLibraryCount[hashval] = 0
                functionLibraryCount[hashval] += 1

        aveFuncJson[repoName] = int(totFuncs / totVers)
        allFuncJson[repoName] = int(totFuncs)

        fwei.write(json.dumps(weightJson))
        fwei.close()

    # 第三步：构建函数原始库信息（全局路径优先，否则时间）
    all_repo_names = [
        OSS.replace("_sig", "") for OSS in os.listdir(initialDBPath) if OSS.endswith("_sig")
    ]
    short_to_repo_global = build_repo_short_index(all_repo_names)
    print("[+] Loading per-repo hidx paths for global origin (path-first, else time)...")
    repo_paths_cache: Dict[str, Dict[str, Set[str]]] = {}
    for rn in all_repo_names:
        repo_paths_cache[rn] = load_repo_hash_file_paths(rn)

    print("[+] Building function origin information...")
    path_origin_count = 0
    time_origin_count = 0
    for funcHash in unique:
        # 基本唯一函数信息
        temp = {}
        temp["hash"] = funcHash
        temp["OSS"] = unique[funcHash]
        uniqueJson.append(temp)

        # 新增：函数原始库详细信息
        originInfo = {}
        originInfo["hash"] = funcHash
        originInfo["appearing_libraries"] = unique[funcHash]
        originInfo["library_count"] = len(unique[funcHash])

        if funcHash in functionFirstAppearance:
            time_lib = functionFirstAppearance[funcHash]["library"]
            time_date = functionFirstAppearance[funcHash]["date"]
        else:
            time_lib = "UNKNOWN"
            time_date = "NODATE"

        timeline = libraryFunctionTimes.get(funcHash, [])
        owner_lib, owner_date, origin_method, path_sample = resolve_global_origin_library(
            funcHash,
            unique[funcHash],
            repo_paths_cache,
            short_to_repo_global,
            time_lib,
            time_date,
            timeline,
        )
        if origin_method.startswith("path"):
            path_origin_count += 1
        else:
            time_origin_count += 1

        originInfo["first_appearance"] = {
            "library": owner_lib,
            "date": owner_date,
            "time_based_library": time_lib,
            "origin_method": origin_method,
        }
        if path_sample:
            originInfo["path_sample"] = path_sample

        # 添加详细的库时间信息
        if funcHash in libraryFunctionTimes:
            originInfo["library_timeline"] = sorted(
                libraryFunctionTimes[funcHash],
                key=lambda x: x['date']
            )
        else:
            originInfo["library_timeline"] = []

        # 计算函数传播统计
        originInfo["propagation_analysis"] = {
            "total_libraries": len(unique[funcHash]),
            "is_unique": len(unique[funcHash]) == 1,
            "is_widely_used": len(unique[funcHash]) > 10,  # 超过10个库使用算广泛使用
            "first_library": originInfo["first_appearance"]["library"],
            "appearance_date": originInfo["first_appearance"]["date"]
        }

        functionOriginJson.append(originInfo)

    # 第四步：输出所有文件
    print("[+] Writing meta information files...")

    # 基本统计文件
    fave.write(json.dumps(aveFuncJson))
    fall.write(json.dumps(allFuncJson))
    funi.write(json.dumps(uniqueJson))

    # 新增：函数原始库信息文件
    forigin.write(json.dumps(functionOriginJson, indent=2))

    # 新增：函数库数量统计文件
    flibcount.write(json.dumps(functionLibraryCount))

    fave.close()
    fall.close()
    funi.close()
    forigin.close()
    flibcount.close()

    print("[+] Meta information saved successfully!")
    print(f"  - Average functions per version: {len(aveFuncJson)} repositories")
    print(f"  - Total functions recorded: {len(allFuncJson)} repositories")
    print(f"  - Unique functions analyzed: {len(uniqueJson)} functions")
    print(f"  - Function origin information: {len(functionOriginJson)} entries")
    print(f"  - Global origin library: path-based={path_origin_count}, time-based={time_origin_count}")
    print(f"  - Library count statistics: {len(functionLibraryCount)} functions")

def _repo_name_from_sig_file(repo_file: str) -> str:
    if repo_file.endswith("_sig"):
        return repo_file[:-4]
    return repo_file


def _valid_json_file(path: str) -> bool:
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        return False
    try:
        with open(path, "r", encoding="utf-8") as f:
            json.load(f)
        return True
    except Exception:
        return False


def is_repo_filtering_done(repo_name: str) -> bool:
    """
    判断某个 repo 是否已经完整完成 function_filtering。
    用于断点续跑。只检查文件存在不够，还要保证 JSON 可读取。
    """
    final_sig_path = os.path.join(finalDBPath, repo_name + "_sig")
    stats_path = os.path.join(metaPath, "filter_stats", repo_name + "_filtering_stats.json")

    clone_tsv = os.path.join(metaPath, "filter_stats", repo_name + "_clone_removed.tsv")
    support_tsv = os.path.join(metaPath, "filter_stats", repo_name + "_support_removed.tsv")
    common_tsv = os.path.join(metaPath, "filter_stats", repo_name + "_common_removed.tsv")

    if not _valid_json_file(final_sig_path):
        return False
    if not _valid_json_file(stats_path):
        return False

    for p in [clone_tsv, support_tsv, common_tsv]:
        if not os.path.isfile(p) or os.path.getsize(p) == 0:
            return False

    return True


def iter_json_array(path: str):
    """
    流式读取 JSON array。
    如果安装了 ijson，则不会一次性把整个 JSON array 加载进内存。
    如果没有 ijson，则退回 json.load。
    """
    try:
        import ijson
        with open(path, "rb") as f:
            for item in ijson.items(f, "item"):
                yield item
    except ImportError:
        print(
            f"[WARN] ijson is not installed. Fallback to json.load for: {path}. "
            f"Large files may cause OOM.",
            flush=True,
        )
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for item in data:
            yield item


def atomic_write_json(path: str, obj, indent=None):
    """
    原子写 JSON：先写 tmp，成功后 os.replace。
    防止程序中断留下半截正式文件。
    """
    tmp_path = path + f".tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=indent)
    os.replace(tmp_path, path)


def atomic_write_sig_from_pairs(path: str, kept_pairs):
    """
    将 kept_pairs 中的 func 写成 JSON array。
    避免再额外构造 final_functions = [...]，减少一次内存复制。
    kept_pairs: [(func, df_val), ...]
    """
    tmp_path = path + f".tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write("[")
        first = True
        for func, _ in kept_pairs:
            if not first:
                f.write(",")
            json.dump(func, f, ensure_ascii=False, separators=(",", ":"))
            first = False
        f.write("]")
    os.replace(tmp_path, path)


def open_tmp_tsv(path: str, header_line: str):
    """
    打开临时 TSV 文件，返回 tmp_path 和 fp。
    最后需要 os.replace(tmp_path, path)。
    """
    tmp_path = path + f".tmp.{os.getpid()}"
    fp = open(tmp_path, "w", encoding="utf-8")
    fp.write(header_line + "\n")
    return tmp_path, fp


def load_origin_indexes_minimal(origin_file: str):
    """
    加载 functionOrigins，但只保存 function_filtering 真正需要的字段。
    不再保存完整 origins_by_hash，降低内存占用。
    """
    origin_map: Dict[str, str] = {}
    time_origin_map: Dict[str, str] = {}
    origin_method_map: Dict[str, str] = {}
    path_sample_map: Dict[str, str] = {}
    appearing_libs_map: Dict[str, str] = {}

    count = 0

    for item in iter_json_array(origin_file):
        count += 1

        func_hash = item.get("hash", "")
        if not func_hash:
            continue

        first_appearance = item.get("first_appearance", {})
        original_lib = str(first_appearance.get("library", "UNKNOWN")).strip()
        time_lib = str(first_appearance.get("time_based_library", original_lib)).strip()
        method = str(first_appearance.get("origin_method", "time")).strip()

        if original_lib and original_lib != "UNKNOWN":
            origin_map[func_hash] = original_lib

        if time_lib and time_lib != "UNKNOWN":
            time_origin_map[func_hash] = time_lib
        elif original_lib and original_lib != "UNKNOWN":
            time_origin_map[func_hash] = original_lib

        if method:
            origin_method_map[func_hash] = method

        path_sample = str(item.get("path_sample", "")).strip()
        if path_sample:
            path_sample_map[func_hash] = path_sample

        libs = item.get("appearing_libraries") or []
        if libs:
            appearing_libs_map[func_hash] = ";".join(str(x) for x in libs)

    return origin_map, time_origin_map, origin_method_map, path_sample_map, appearing_libs_map, count

def function_filtering(resume: bool = True):
    print("[+] Loading function origin mapping (path-first in saveMetaInfos, else time)...", flush=True)
    print(
        "[+] Clone filter: keep func iff global origin library == current repo; "
        "TSV: metaInfos/filter_stats/{repo}_clone_removed.tsv",
        flush=True,
    )

    origin_file = os.path.join(metaPath, "functionOrigins")
    if not os.path.isfile(origin_file):
        raise FileNotFoundError(
            f"Missing {origin_file}. Please run saveMetaInfos() first."
        )

    t0 = time.time()
    (
        origin_map,
        time_origin_map,
        origin_method_map,
        path_sample_map,
        appearing_libs_map,
        origin_count,
    ) = load_origin_indexes_minimal(origin_file)

    print(
        f"[+] Loaded functionOrigins entries={origin_count}, "
        f"origin_map={len(origin_map)}, time={time.time() - t0:.2f}s",
        flush=True,
    )

    all_repo_names = [
        _repo_name_from_sig_file(f)
        for f in os.listdir(initialDBPath)
        if f.endswith("_sig")
    ]
    short_to_repo = build_repo_short_index(all_repo_names)
    print(f"[+] Path index: {len(short_to_repo)} library short names for path matching", flush=True)

    filter_stats_dir = os.path.join(metaPath, "filter_stats")
    os.makedirs(filter_stats_dir, exist_ok=True)

    # functionLibraryCounts 只读取一次，避免每个 repo 重复 json.load
    df_file_path = os.path.join(metaPath, "functionLibraryCounts")
    if not os.path.isfile(df_file_path):
        raise FileNotFoundError(
            f"Missing {df_file_path}. Please run saveMetaInfos() first."
        )

    print("[+] Loading functionLibraryCounts once...", flush=True)
    t0 = time.time()
    with open(df_file_path, "r", encoding="utf-8") as f:
        document_frequency = json.load(f)
    print(
        f"[+] Loaded functionLibraryCounts: {len(document_frequency)}, "
        f"time={time.time() - t0:.2f}s",
        flush=True,
    )

    def _tsv_cell(x):
        return str(x).replace("\t", " ").replace("\r", " ").replace("\n", " ")

    CLONE_TSV_HEADER = (
        "hash\tfunction_name\tcurrent_repository\ttime_origin_library\t"
        "path_inferred_library\teffective_origin_library\tsample_path\torigin_source"
    )
    SUPPORT_TSV_HEADER = "hash\tfunction_name\trepository\tmi"
    COMMON_TSV_HEADER = "hash\tfunction_name\tlibrary_count\tappearing_libraries"

    repo_files = sorted([
        f for f in os.listdir(initialDBPath)
        if f.endswith("_sig")
    ])

    total_repos = len(repo_files)
    print(f"[+] Start filtering repositories: {total_repos}, resume={resume}", flush=True)

    for repo_idx, repo_file in enumerate(repo_files, 1):
        repo_name = _repo_name_from_sig_file(repo_file)

        if resume and is_repo_filtering_done(repo_name):
            print(f"[{repo_idx}/{total_repos}] [SKIP] {repo_name} already filtered.", flush=True)
            continue

        repo_start = time.time()
        print(f"[{repo_idx}/{total_repos}] process---------------- {repo_name}", flush=True)

        initial_sig_path = os.path.join(initialDBPath, repo_file)

        clone_tsv_path = os.path.join(filter_stats_dir, repo_name + "_clone_removed.tsv")
        support_tsv_path = os.path.join(filter_stats_dir, repo_name + "_support_removed.tsv")
        common_tsv_path = os.path.join(filter_stats_dir, repo_name + "_common_removed.tsv")

        clone_tmp, clone_fp = open_tmp_tsv(clone_tsv_path, CLONE_TSV_HEADER)
        support_tmp, support_fp = open_tmp_tsv(support_tsv_path, SUPPORT_TSV_HEADER)
        common_tmp, common_fp = open_tmp_tsv(common_tsv_path, COMMON_TSV_HEADER)

        repo_success = False

        try:
            # 重要：懒加载 hidx 路径。
            # 只有 functionOrigins 中找不到该 hash 时，才扫描当前 repo 的 .hidx。
            hash_paths = None

            raw_func_count = 0
            functions_with_mi = []

            clone_removed_count = 0
            path_corrected_vs_time_count = 0
            filter_fallback_count = 0
            time_only_count = 0
            path_only_count = 0
            both_agree_count = 0
            both_disagree_count = 0

            # 2.1 克隆过滤 + 直接计算 MI
            # 不再先构造 functions / original_functions 两个大列表，减少内存占用。
            for func in iter_json_array(initial_sig_path):
                raw_func_count += 1
                func_hash = func.get("hash", "unknown")

                effective = origin_map.get(func_hash, "")
                time_orig = time_origin_map.get(func_hash, "")
                origin_src = origin_method_map.get(func_hash, "time")
                path_inf = ""
                sample_path = path_sample_map.get(func_hash, "")

                if not effective:
                    if hash_paths is None:
                        print(f"  [{repo_name}] loading hidx paths for fallback...", flush=True)
                        t_hidx = time.time()
                        hash_paths = load_repo_hash_file_paths(repo_name)
                        print(
                            f"  [{repo_name}] hidx paths loaded: {len(hash_paths)} hashes, "
                            f"time={time.time() - t_hidx:.2f}s",
                            flush=True,
                        )

                    effective, time_orig, path_inf, sample_path, origin_src = (
                        resolve_effective_origin_library(
                            func_hash,
                            repo_name,
                            time_origin_map,
                            hash_paths,
                            short_to_repo,
                        )
                    )
                    filter_fallback_count += 1

                elif origin_src.startswith("path") and time_orig and effective != time_orig:
                    path_corrected_vs_time_count += 1
                    path_inf = effective

                # 无法判断原始库：保守保留
                is_original = False
                if not effective:
                    is_original = True
                elif effective == repo_name:
                    is_original = True

                if not is_original:
                    if time_orig and path_inf:
                        if time_orig == path_inf:
                            both_agree_count += 1
                        else:
                            both_disagree_count += 1
                    elif time_orig and not path_inf:
                        time_only_count += 1
                    elif path_inf and not time_orig:
                        path_only_count += 1

                    clone_fp.write(
                        "\t".join(
                            [
                                _tsv_cell(func_hash),
                                _tsv_cell(_func_name_from_sig_entry(func)),
                                _tsv_cell(repo_name),
                                _tsv_cell(time_orig),
                                _tsv_cell(path_inf or effective),
                                _tsv_cell(effective),
                                _tsv_cell(sample_path),
                                _tsv_cell(origin_src),
                            ]
                        )
                        + "\n"
                    )
                    clone_removed_count += 1
                    continue

                # 对非克隆函数计算 MI。
                # 和你原逻辑保持一致：没有 features 或 MI 无法计算的函数不进入后续 final。
                feats = func.get("features", [])
                if not feats:
                    continue

                mi = compute_mi_from_feature(feats[0])
                if mi is None:
                    continue

                functions_with_mi.append((func, mi))

            non_clone_valid_feature_count = len(functions_with_mi)

            # 2.2 支持函数过滤：保持你原来的 top 50% MI 过滤策略
            functions_with_mi.sort(key=lambda x: x[1], reverse=True)

            total_count = len(functions_with_mi)
            cutoff_index = int(total_count * theta1)

            support_removed_count = cutoff_index

            for func, mi_val in functions_with_mi[:cutoff_index]:
                support_fp.write(
                    "\t".join(
                        [
                            _tsv_cell(func.get("hash", "")),
                            _tsv_cell(_func_name_from_sig_entry(func)),
                            _tsv_cell(repo_name),
                            _tsv_cell(f"{float(mi_val):.6f}"),
                        ]
                    )
                    + "\n"
                )

            # 不额外构造 non_support_functions，直接从切片构造 df pairs
            funcs_with_df = []
            for func, _mi in functions_with_mi[cutoff_index:]:
                func_hash = func.get("hash", "unknown")
                try:
                    df_val = int(document_frequency.get(func_hash, 1))
                except Exception:
                    df_val = 1
                funcs_with_df.append((func, df_val))

            # functions_with_mi 后面不再使用，释放引用
            del functions_with_mi
            gc.collect()

            # 2.3 常见函数过滤：保持你原来的每库 top 20% df 过滤策略
            funcs_with_df.sort(key=lambda x: x[1])

            total_count = len(funcs_with_df)
            keep_count = int(total_count * (1.0 - theta2))

            kept_pairs = funcs_with_df[:keep_count]
            removed_pairs = funcs_with_df[keep_count:]

            common_removed_count = len(removed_pairs)

            for func, df_val in removed_pairs:
                func_hash = func.get("hash", "unknown")
                libs_joined = appearing_libs_map.get(func_hash, "")
                common_fp.write(
                    "\t".join(
                        [
                            _tsv_cell(func_hash),
                            _tsv_cell(_func_name_from_sig_entry(func)),
                            _tsv_cell(int(df_val)),
                            _tsv_cell(libs_joined),
                        ]
                    )
                    + "\n"
                )

            final_count = len(kept_pairs)

            print(
                f"  [{repo_name}] 原始函数: {raw_func_count}, "
                f"非克隆且可计算MI函数: {non_clone_valid_feature_count}, "
                f"路径vs时间一致: {both_agree_count}, 不一致: {both_disagree_count}, "
                f"仅时间: {time_only_count}, 仅路径: {path_only_count}, "
                f"路径纠正时间: {path_corrected_vs_time_count}, "
                f"无全局记录路径回退: {filter_fallback_count}, "
                f"支持函数过滤: {support_removed_count}, "
                f"常见函数过滤: {common_removed_count}, "
                f"最终保留: {final_count}",
                flush=True,
            )

            stats_payload = {
                "repository": repo_name,
                "theta1_support_cut": theta1,
                "theta2_common_cut": theta2,
                "clone_filter_mode": "global_origin_from_functionOrigins",
                "resume_enabled": resume,
                "raw_function_count": raw_func_count,
                "non_clone_valid_feature_count": non_clone_valid_feature_count,
                "time_vs_path_agree_count": both_agree_count,
                "time_vs_path_disagree_count": both_disagree_count,
                "time_only_count": time_only_count,
                "path_only_count": path_only_count,
                "path_corrected_vs_time_count": path_corrected_vs_time_count,
                "filter_path_fallback_count": filter_fallback_count,
                "clone_removed_count": clone_removed_count,
                "support_removed_count": support_removed_count,
                "common_removed_count": common_removed_count,
                "final_kept_count": final_count,
                "clone_removed_tsv": f"{repo_name}_clone_removed.tsv",
                "support_removed_tsv": f"{repo_name}_support_removed.tsv",
                "common_removed_tsv": f"{repo_name}_common_removed.tsv",
                "elapsed_seconds": round(time.time() - repo_start, 3),
            }

            # 关闭 TSV 临时文件
            clone_fp.close()
            support_fp.close()
            common_fp.close()

            # 先写最终 sig 和 stats 的临时文件，再原子替换
            final_sig_path = os.path.join(finalDBPath, repo_name + "_sig")
            stats_path = os.path.join(filter_stats_dir, repo_name + "_filtering_stats.json")

            atomic_write_sig_from_pairs(final_sig_path, kept_pairs)
            atomic_write_json(stats_path, stats_payload, indent=2)

            # 最后替换 TSV。只有全部成功后，才认为该 repo 完成。
            os.replace(clone_tmp, clone_tsv_path)
            os.replace(support_tmp, support_tsv_path)
            os.replace(common_tmp, common_tsv_path)

            repo_success = True

            # 释放大对象
            del funcs_with_df
            del kept_pairs
            del removed_pairs
            gc.collect()

            print(
                f"  [{repo_name}] done, time={time.time() - repo_start:.2f}s",
                flush=True,
            )

        except Exception as e:
            print(f"[ERROR] Failed while filtering repo={repo_name}: {e}", flush=True)
            raise

        finally:
            for fp in [clone_fp, support_fp, common_fp]:
                try:
                    if not fp.closed:
                        fp.close()
                except Exception:
                    pass

            # 如果失败，保留 tmp 文件也没关系；下次 resume 不会误判完成。
            if not repo_success:
                print(
                    f"[WARN] repo={repo_name} not completed. "
                    f"Temporary files are kept and will be overwritten next run.",
                    flush=True,
                )

            gc.collect()

    print("[+] function_filtering completed.", flush=True)




def readVerDate(verDateDict, repoName):
    verDateDict[repoName] = {}

    if os.path.isfile(funcDatePath + repoName + "_funcdate"):
        with open(funcDatePath + repoName + "_funcdate", 'r', encoding="UTF-8") as fp:
            body = ''.join(fp.readlines()).strip()
            for eachLine in body.split('\n'):
                if eachLine.split('\t').__len__() < 2:
                    continue
                try:
                    hashval = eachLine.split('\t')[0]
                    date = eachLine.split('\t')[1]
                    verDateDict[repoName][hashval] = date
                except:
                    print("Error: ", repoName, eachLine)
                    continue
    return verDateDict


def getAveFuncs():
    aveFuncs = {}
    with open(metaPath + "aveFuncs", 'r', encoding="UTF-8") as fp:
        aveFuncs = json.load(fp)
    return aveFuncs







def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="LibGraV signature preprocessing: clone/support/common filtering, "
                    "producing componentDB and metaInfos"
    )
    ap.add_argument(
        "--stage",
        choices=["all", "redundancy", "meta", "filter"],
        default="all",
        help="which sub-stage to run: all (default) = redundancy -> meta -> filter; "
             "redundancy = build initialSigs/verIDX/funcDate; meta = build metaInfos; "
             "filter = build componentDB",
    )
    ap.add_argument(
        "--no-resume",
        action="store_true",
        help="disable resume when filtering (recompute all componentDB signatures)",
    )
    args = ap.parse_args(argv)

    for eachRepo in shouldMake:
        os.makedirs(eachRepo, exist_ok=True)

    # Stage 1: redundancy elimination -> initialSigs / verIDX / funcDate
    if args.stage in ("all", "redundancy"):
        print("[+] Starting redundancy elimination...")
        redundancyElimination()

    # Stage 2: meta information -> metaInfos (functionOrigins / functionLibraryCounts / ...)
    if args.stage in ("all", "meta"):
        print("[+] Saving meta information...")
        saveMetaInfos()

    # Stage 3: function filtering -> componentDB
    if args.stage in ("all", "filter"):
        print("[+] Filtering functions...")
        function_filtering(resume=not args.no_resume)



""" EXECUTE """
if __name__ == "__main__":
    timeStart = time.time()
    main()
    timeEnd = time.time()
    with open("time.txt", "w") as f:
        f.write(str(timeEnd - timeStart))  
