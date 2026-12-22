"""
Dataset Collection Tool (modified for CENTRIS with TLSH).
Changes made:
1. Use `git blame --line-porcelain` to obtain function birth time / author time.
2. Only consider tags reachable from the default branch (main/master), i.e. mainline tags.
3. Use consecutive-version diff to accelerate parsing:
   - first version: full parse
   - later versions: only re-parse changed C/C++ files, reuse unchanged file results
4. Generate TLSH hash for each function (normalized content) instead of MD5
5. Persist author time in the generated hidx records so that the preprocessor can use
   function-level birth time instead of the earliest tag date.
"""

import os
import subprocess
import re
import time
import hashlib
import json
from typing import Dict, List, Optional, Tuple
import tlsh
import lizard
from tree_sitter import Language, Parser
from extract_ops_by_tree_sitter import *

"""GLOBALS"""
import libgrav_config as cfg

currentPath = str(cfg.SIG_ROOT)
gitCloneURLS = str(cfg.OSS_URL_LIST)
clonePath = str(cfg.LIB_SOURCE_ROOT) + "/"
tagDatePath = str(cfg.SIG_REPO_DATE) + "/"
resultPath = str(cfg.SIG_REPO_FUNCTIONS) + "/"
ctagsPath = cfg.CTAGS_PATH
mappingPath = str(cfg.SIG_MAPPING) + "/"

SOURCE_SUFFIXES = (".c", ".cc", ".cpp", ".c++", ".cxx")

# tree-sitter 解析器按需初始化（避免 import 时依赖 my-languages.so）
parser = None


def _ensure_parser() -> Parser:
    global parser
    if parser is None:
        cpp_language = Language(str(cfg.TREE_SITTER_SO), 'cpp')
        parser = Parser()
        parser.set_language(cpp_language)
    return parser


def run_cmd(cmd: List[str], cwd: Optional[str] = None, check: bool = True) -> str:
    proc = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if check and proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr)
    return proc.stdout

def sanitize_tag_for_filename(tag: Optional[str]) -> Optional[str]:
    if tag is None:
        return None
    tag = tag.replace('/', '_SLASH_')
    tag = tag.replace('\\', '_BSLASH_')
    tag = tag.replace(':', '_COLON_')
    tag = tag.replace('*', '_STAR_')
    tag = tag.replace('?', '_QMARK_')
    tag = tag.replace('"', '_QUOTE_')
    tag = tag.replace('<', '_LT_')
    tag = tag.replace('>', '_GT_')
    tag = tag.replace('|', '_PIPE_')
    return tag.replace('\n', '').replace('\r', '').strip()


def removeComment(string: str) -> str:
    c_regex = re.compile(
        r'(?P<comment>//.*?$|[{}]+)|(?P<multilinecomment>/\*.*?\*/)|(?P<noncomment>\'(\\.|[^\\\'])*\'|"(\\.|[^\\"])*"|.[^/\'"]*)',
        re.DOTALL | re.MULTILINE)
    return ''.join([c.group('noncomment') for c in c_regex.finditer(string) if c.group('noncomment')])

def normalize(string: str) -> str:
    return ''.join(string.replace('\n', '').replace('\r', '').replace('\t', '').replace('{', '').replace('}', '').split(' ')).lower()

def computeTlsh(string: str) -> str:
    """
    Generate TLSH hash for normalized function content
    Returns empty string for invalid/short strings
    """
    # if not string or len(string) < 50:  # TLSH requires minimum length
    #     return ""
    if not string:  # TLSH requires minimum length
        return ""
    try:
        string_bytes = str.encode(string)
        hs = tlsh.forcehash(string_bytes)
        return hs
    except Exception:
        return ""

def detect_default_branch(repo_path: str) -> str:
    candidates = []
    try:
        ref = run_cmd(["git", "symbolic-ref", "refs/remotes/origin/HEAD"], cwd=repo_path).strip()
        if ref:
            candidates.append(ref.replace("refs/remotes/origin/", ""))
    except Exception:
        pass

    try:
        head_branch = run_cmd(["git", "branch", "--show-current"], cwd=repo_path).strip()
        if head_branch:
            candidates.append(head_branch)
    except Exception:
        pass

    candidates.extend(["main", "master"])
    for branch in candidates:
        if not branch:
            continue
        rc = subprocess.run(["git", "rev-parse", "--verify", branch], cwd=repo_path, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if rc.returncode == 0:
            return branch
    return "HEAD"

def get_mainline_tags(repo_path: str) -> List[str]:
    branch = detect_default_branch(repo_path)
    tags = run_cmd([
        "git", "for-each-ref",
        "--sort=creatordate",
        "--format=%(refname:short)",
        f"--merged={branch}",
        "refs/tags",
    ], cwd=repo_path).splitlines()
    return [t.strip() for t in tags if t.strip()]

def save_tag_dates(repo_path: str, repo_name: str, tags: List[str]) -> None:
    out_path = os.path.join(tagDatePath, repo_name)
    with open(out_path, 'w', encoding='utf-8') as f:
        for tag in tags:
            try:
                date = run_cmd(["git", "log", "-1", "--format=%ai", tag], cwd=repo_path).strip()
            except Exception:
                date = "NODATE"
            f.write(f"{date} (tag: {tag})\n")

def get_commit_for_ref(repo_path: str, ref: str) -> str:
    return run_cmd(["git", "rev-parse", ref], cwd=repo_path).strip()

def list_source_files(repo_path: str) -> List[str]:
    result: List[str] = []
    for root, _, files in os.walk(repo_path):
        if "/.git" in root or root.endswith('/.git'):
            continue
        for file in files:
            if file.endswith(SOURCE_SUFFIXES):
                result.append(os.path.relpath(os.path.join(root, file), repo_path))
    return sorted(result)

def get_changed_files_between(repo_path: str, old_ref: str, new_ref: str) -> Tuple[set, set]:
    """
    Return (paths_to_reparse_in_new_tree, old_paths_to_remove).
    Only C/C++ files are considered.
    """
    changed_new_paths = set()
    old_paths_to_remove = set()

    diff_output = run_cmd([
        "git", "diff", "--name-status", "-M", old_ref, new_ref, "--"
    ], cwd=repo_path)

    for line in diff_output.splitlines():
        if not line.strip():
            continue
        parts = line.split('\t')
        status = parts[0]
        code = status[0]

        if code == 'R' and len(parts) >= 3:
            old_path, new_path = parts[1], parts[2]
            if old_path.endswith(SOURCE_SUFFIXES):
                old_paths_to_remove.add(old_path)
            if new_path.endswith(SOURCE_SUFFIXES):
                changed_new_paths.add(new_path)
        elif code == 'D' and len(parts) >= 2:
            old_path = parts[1]
            if old_path.endswith(SOURCE_SUFFIXES):
                old_paths_to_remove.add(old_path)
        elif len(parts) >= 2:
            path = parts[1]
            if path.endswith(SOURCE_SUFFIXES):
                changed_new_paths.add(path)
    return changed_new_paths, old_paths_to_remove

def get_function_birth_time(repo_path: str, rel_path: str, start_line: int, end_line: int) -> str:
    """
    Use git blame to obtain the earliest author-time among the lines of the function.
    This approximates the create time of the current function content.
    """
    try:
        output = run_cmd([
            "git", "blame", "--line-porcelain",
            f"-L{start_line},{end_line}", "--", rel_path
        ], cwd=repo_path)
        times = []
        for line in output.splitlines():
            if line.startswith("author-time "):
                ts = line.split()[1]
                if ts.isdigit():
                    times.append(int(ts))
        if not times:
            return "NODATE"
        return str(min(times))
    except Exception:
        return "NODATE"

def parse_source_file(repo_path: str, rel_path: str, tag: Optional[str]) -> Tuple[List[dict], int, int]:
    file_path = os.path.join(repo_path, rel_path)
    file_records: List[dict] = []

    function_list = run_cmd([
        ctagsPath, '-f', '-', '--kinds-C=*', '--fields=neKSt', file_path
    ], cwd=repo_path)

    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        lines = f.readlines()

    all_funcs = function_list.split('\n')
    func_pat = re.compile(r'(function)')
    number = re.compile(r'(\d+)')
    body_re = re.compile(r'{([\S\s]*)}')

    file_line_cnt = len(lines)

    for item in all_funcs:
        elem_list = re.sub(r'[\t\s ]{2,}', '', item).split('\t')
        if item == '' or len(elem_list) < 8 or not func_pat.fullmatch(elem_list[3]):
            continue

        try:
            func_name = elem_list[0]
            func_start_line = int(number.search(elem_list[4]).group(0))
            func_end_line = int(number.search(elem_list[7]).group(0))
        except Exception:
            continue

        tmp_string = ''.join(lines[func_start_line - 1: func_end_line])
        func_body = body_re.search(tmp_string).group(1) if body_re.search(tmp_string) else " "

        try:
            res = lizard.analyze_file.analyze_source_code(rel_path, tmp_string)
            if not res.function_list:
                continue
            func_res = res.function_list[0]
            nloc = func_res.nloc
            cc = func_res.cyclomatic_complexity
        except Exception:
            nloc = 0
            cc = 0

        code_bytes = bytes(tmp_string, "utf8")
        tree = _ensure_parser().parse(code_bytes)
        root_node = tree.root_node
        result = analyze_operators_and_operands(root_node, code_bytes)

        hv = 0.0
        n1 = result['unique_operator_count']
        n2 = result['unique_operand_count']
        N1 = result['operator_count']
        N2 = result['operand_count']
        if n1 > 0 and n2 > 0:
            program_length = N1 + N2
            vocabulary_size = n1 + n2
            hv = program_length * (__import__('math').log2(vocabulary_size) if vocabulary_size else 0)

        # CENTRIS normalization and TLSH hashing
        func_body = normalize(removeComment(func_body))
        func_hash = computeTlsh(func_body)
        
        # Handle TLSH specific format
        if len(func_hash) == 72 and func_hash.startswith("T1"):
            func_hash = func_hash[2:]  # Remove "T1" prefix
        elif func_hash == "TNULL" or func_hash == "" or func_hash == "NULL":
            continue  # Skip invalid TLSH hashes

        author_time = get_function_birth_time(repo_path, rel_path, func_start_line, func_end_line)
        func_info = f"{func_name}@{func_start_line}@{func_end_line}@{tag}@{nloc}@{cc}@{hv}@{author_time}"
        file_records.append({
            "hash": func_hash,
            "path": "/" + rel_path.replace('\\\\', '/'),
            "func_info": func_info,
        })

    return file_records, 1, file_line_cnt

def aggregate_from_file_index(file_index: Dict[str, List[dict]]) -> Tuple[Dict[str, List[str]], int, int, int, Dict[str, str]]:
    res_dict: Dict[str, List[str]] = {}
    mapping: Dict[str, str] = {}
    file_cnt = len(file_index)
    func_cnt = 0
    line_cnt = 0  # line count is accumulated in parsing stage; here kept as 0 if not tracked further.

    for rel_path, records in file_index.items():
        for record in records:
            func_cnt += 1
            func_hash = record["hash"]
            if func_hash not in res_dict:
                res_dict[func_hash] = []
            res_dict[func_hash].append(record["path"])
            mapping[func_hash] = record["func_info"]
    return res_dict, file_cnt, func_cnt, line_cnt, mapping

def indexing(res_dict: Dict[str, List[str]], title: str, file_path: str, hashing_func_mapping: Dict[str, str]) -> None:
    with open(file_path, 'w', encoding='utf-8') as fres:
        fres.write(title + '\n')
        for hashval in res_dict:
            if hashval in ('', ' '):
                continue
            fres.write(hashval)
            for func_path in res_dict[hashval]:
                fres.write('\t' + func_path)
            if hashval in hashing_func_mapping and hashing_func_mapping[hashval] != "":
                fres.write('\t' + hashing_func_mapping[hashval])
            fres.write('\n')

def build_version_snapshot(repo_path: str, tag: Optional[str], prev_ref: Optional[str], current_ref: str,
                           prev_file_index: Optional[Dict[str, List[dict]]]) -> Tuple[Dict[str, List[dict]], int, int, int]:
    """
    Build a version snapshot using full parse for the first version and diff-based incremental
    re-parse for later consecutive versions.
    """
    if prev_file_index is None or prev_ref is None:
        file_index: Dict[str, List[dict]] = {}
        file_cnt = 0
        func_cnt = 0
        line_cnt = 0
        for rel_path in list_source_files(repo_path):
            try:
                records, fc, lc = parse_source_file(repo_path, rel_path, tag)
                file_index[rel_path] = records
                file_cnt += fc
                func_cnt += len(records)
                line_cnt += lc
            except Exception as e:
                print(f"    [-] Full parse failed for {rel_path}: {e}")
        return file_index, file_cnt, func_cnt, line_cnt

    file_index = {k: list(v) for k, v in prev_file_index.items()}
    changed_new_paths, old_paths_to_remove = get_changed_files_between(repo_path, prev_ref, current_ref)

    for old_path in old_paths_to_remove:
        file_index.pop(old_path, None)

    file_cnt = 0
    func_cnt = 0
    line_cnt = 0
    for rel_path in changed_new_paths:
        try:
            records, fc, lc = parse_source_file(repo_path, rel_path, tag)
            file_index[rel_path] = records
            file_cnt += fc
            func_cnt += len(records)
            line_cnt += lc
        except FileNotFoundError:
            file_index.pop(rel_path, None)
        except Exception as e:
            print(f"    [-] Incremental parse failed for {rel_path}: {e}")

    return file_index, file_cnt, func_cnt, line_cnt

def main(argv=None) -> None:
    import argparse
    global gitCloneURLS, clonePath
    ap = argparse.ArgumentParser(
        description="LibGraV 库签名数据库构建（遍历库列表，按 mainline tag 生成 TLSH 函数签名）"
    )
    ap.add_argument("--url-list", default=gitCloneURLS,
                    help="库列表文件，每行一个 GitHub URL（默认取 LIBGRAV_OSS_URL_LIST）")
    ap.add_argument("--lib-source-root", default=clonePath,
                    help="库源码克隆根目录（默认取 LIBGRAV_LIB_SOURCE_ROOT）")
    ap.add_argument("--library", action="append", default=None,
                    help="仅处理指定库（owner@@repo，可重复）")
    ap.add_argument("--limit", type=int, default=0,
                    help="仅处理前 N 个库（0 表示不限制）")
    args = ap.parse_args(argv)

    gitCloneURLS = args.url_list
    clonePath = args.lib_source_root

    cfg.ensure_dirs()
    with open(gitCloneURLS, 'r', encoding='utf-8') as fp:
        urls = [l.strip() for l in fp.readlines() if l.strip()]

    if args.library:
        wanted = set(args.library)
        urls = [u for u in urls
                if u.split('github.com/')[-1].replace('.git', '').replace('/', '@@') in wanted]
    if args.limit and args.limit > 0:
        urls = urls[:args.limit]

    for i, each_url in enumerate(urls):
        start_time = time.time()
        if "github.com" not in each_url:
            print("Invalid URL:", each_url)
            continue


        # repo_name = each_url.split("github.com/")[1].replace(".git", "").replace("/", "@@").split("@@")[-1]
        repo_name = each_url.split('github.com/')[1].replace('.git', '').replace('/', '@@')
        repo_path = os.path.join(clonePath, repo_name)
        print(f"[+] Processing {i} {repo_name}")
        if not os.path.isdir(repo_path):
            print(f'  [-] Repository path does not exist: {repo_path}')
            continue

        try:
            # if not os.path.isdir(repo_path):
            #     run_cmd(["git", "clone", "--quiet", each_url, repo_path], cwd=currentPath)
            #
            # os.makedirs(os.path.join(resultPath, repo_name), exist_ok=True)

            tags = get_mainline_tags(repo_path)
            save_tag_dates(repo_path, repo_name, tags)

            prev_ref = None
            prev_file_index = None

            if not tags:
                default_branch = detect_default_branch(repo_path)
                result_file_path = resultPath + repo_name + '/fuzzy_' + repo_name + '.hidx'
                if os.path.exists(result_file_path):
                    print(f"  [{repo_name}] default-branch snapshot already processed, skipping...")
                    continue

                print(f"  [{repo_name}] Processing default branch snapshot: {default_branch}")
                run_cmd(["git", "checkout", "-f", default_branch], cwd=repo_path)
                current_ref = get_commit_for_ref(repo_path, "HEAD")
                file_index, file_cnt, func_cnt, line_cnt = build_version_snapshot(repo_path, None, None, current_ref, None)
                res_dict, _, _, _, mapping = aggregate_from_file_index(file_index)
                title = '\t'.join([repo_name, str(len(file_index)), str(func_cnt), str(line_cnt)])
                os.makedirs(resultPath + repo_name, exist_ok=True)
                indexing(res_dict, title, result_file_path, mapping)
            else:
                for tag in tags:
                    safe_tag = sanitize_tag_for_filename(tag)
                    result_file_path = os.path.join(resultPath, repo_name, f"fuzzy_{safe_tag}.hidx")
                    if os.path.exists(result_file_path):
                        print(f"  [{repo_name}] Version {tag} has been processed, skipping...")
                        prev_ref = get_commit_for_ref(repo_path, tag)
                        # NOTE: for a skipped tag we do not reconstruct prev_file_index from disk.
                        # If you want true resume support with incremental parsing, persist file_index cache.
                        prev_file_index = None
                        continue

                    print(f"  [{repo_name}] Processing mainline version: {tag}")
                    run_cmd(["git", "checkout", "-f", tag], cwd=repo_path)
                    current_ref = get_commit_for_ref(repo_path, "HEAD")

                    file_index, inc_file_cnt, inc_func_cnt, inc_line_cnt = build_version_snapshot(
                        repo_path, tag, prev_ref, current_ref, prev_file_index
                    )
                    prev_file_index = file_index
                    prev_ref = current_ref

                    res_dict, file_cnt, func_cnt, _line_cnt_ignored, mapping = aggregate_from_file_index(file_index)
                    title = '\t'.join([repo_name, str(file_cnt), str(func_cnt), str(inc_line_cnt)])
                    os.makedirs(resultPath + repo_name, exist_ok=True)
                    indexing(res_dict, title, result_file_path, mapping)
                    print(f"    [+] Successfully processed version: {tag} (incremental files parsed: {inc_file_cnt})")

        except subprocess.CalledProcessError as e:
            print(f"[-] Git/parse error for {repo_name}: {e}; stderr={getattr(e, 'stderr', '')}")
        except Exception as e:
            print(f"[-] Unexpected failure for {repo_name}: {e}")

        end_time = time.time()
        print(f"{repo_name} finished in {end_time - start_time} seconds")
        with open(os.path.join(currentPath, "processor_time.txt"), "a", encoding='utf-8') as f:
            f.write(f"{repo_name} : {end_time - start_time}\n")

if __name__ == "__main__":
    main()