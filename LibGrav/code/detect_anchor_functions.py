"""
LibGraV anchor function detection.

Match target functions against the library componentDB by TLSH, identify the
anchor functions shared between a target and its candidate libraries, and
predict library versions.

Author:		Seunghoon Woo (seunghoonwoo@korea.ac.kr)
Modified: 	December 16, 2020.
"""

import os
import sys
# sys.path.insert(0, "../osscollector")
# import OSS_Collector
import subprocess
import re
import shutil
import json
import time
from collections import defaultdict

import tlsh
import hashlib

"""GLOBALS"""
import libgrav_config as cfg

currentPath = os.getcwd()

resultPath = str(cfg.DETECTION_RESULT_DIR) + "/"

third_party_path = str(cfg.SIG_ROOT)



verIDXpath = third_party_path+"/verIDX/"
initialDBPath = third_party_path+"/initialSigs/"
finalDBPath = third_party_path+"/componentDB/"
metaPath = third_party_path+"/metaInfos/"
aveFuncPath = metaPath + "aveFuncs"
weightPath = metaPath + "weights/"
funcDatePath = third_party_path+"/funcDate/"
ctagsPath = cfg.CTAGS_PATH
targetSigPath = str(cfg.TARGET_SIGNATURE_DIR)

VERSION_CANDIDATE_TOP_K = 3
VERSION_CANDIDATE_ALPHA = 0.8
VERSION_RANKING_OUTPUT_LIMIT = 20


search_space = 0
shouldMake = [resultPath]


# Generate TLSH

def computeTlsh(string):

    string = str.encode(string)
    hs = tlsh.forcehash(string)
    return hs

def compute_md5(string):
    """Compute MD5 hash of normalized function content"""
    return hashlib.md5(string.encode('utf-8')).hexdigest()

def removeComment(string):
    # Code for removing C/C++ style comments. (Imported from VUDDY and ReDeBug.)
    # ref: https://github.com/squizz617/vuddy
    c_regex = re.compile(
        r'(?P<comment>//.*?$|[{}]+)|(?P<multilinecomment>/\*.*?\*/)|(?P<noncomment>\'(\\.|[^\\\'])*\'|"(\\.|[^\\"])*"|.[^/\'"]*)',
        re.DOTALL | re.MULTILINE)
    return ''.join([c.group('noncomment') for c in c_regex.finditer(string) if c.group('noncomment')])


def normalize(string):
    # Code for normalizing the input string.
    # LF and TAB literals, curly braces, and spaces are removed,
    # and all characters are lowercased.
    # ref: https://github.com/squizz617/vuddy
    return ''.join(string.replace('\n', '').replace('\r', '').replace('\t', '').replace('{', '').replace('}', '').split(
        ' ')).lower()


def hashing(repoPath):
    # This function is for hashing C/C++ functions
    # Only consider ".c", ".cc", and ".cpp" files
    possible = (".c", ".cc", ".cpp", ".c++", ".cxx")

    fileCnt = 0
    funcCnt = 0
    lineCnt = 0

    resDict = {}
    hashToFuncName = {}  # 映射：哈希值 -> 函数名

    for path, dir, files in os.walk(repoPath):
        for file in files:
            filePath = os.path.join(path, file)

            if file.endswith(possible):
                try:
                    # Execute Ctgas command
                    functionList = subprocess.check_output(
                        ctagsPath + ' -f - --kinds-C=* --fields=neKSt "' + filePath + '"', stderr=subprocess.STDOUT,
                        shell=True).decode()

                    f = open(filePath, 'r', encoding="UTF-8")

                    # For parsing functions
                    lines = f.readlines()
                    allFuncs = str(functionList).split('\n')
                    func = re.compile(r'(function)')
                    number = re.compile(r'(\d+)')
                    funcSearch = re.compile(r'{([\S\s]*)}')
                    tmpString = ""
                    funcBody = ""

                    fileCnt += 1

                    for i in allFuncs:
                        elemList = re.sub(r'[\t\s ]{2,}', '', i)
                        elemList = elemList.split('\t')
                        funcBody = ""

                        if i != '' and len(elemList) >= 8 and func.fullmatch(elemList[3]):
                            funcName = elemList[0]  # 提取函数名
                            funcStartLine = int(number.search(elemList[4]).group(0))
                            funcEndLine = int(number.search(elemList[7]).group(0))

                            tmpString = ""
                            tmpString = tmpString.join(lines[funcStartLine - 1: funcEndLine])

                            if funcSearch.search(tmpString):
                                funcBody = funcBody + funcSearch.search(tmpString).group(1)
                            else:
                                funcBody = " "

                            funcBody = removeComment(funcBody)
                            funcBody = normalize(funcBody)

                            # funcHash = compute_md5(funcBody)
                            funcHash = computeTlsh(funcBody)
                            #
                            if len(funcHash) == 72 and funcHash.startswith("T1"):
                                funcHash = funcHash[2:]
                            elif funcHash == "TNULL" or funcHash == "" or funcHash == "NULL":
                                continue

                            storedPath = filePath.replace(repoPath, "")
                            if funcHash not in resDict:
                                resDict[funcHash] = []
                            resDict[funcHash].append(storedPath)

                            # 存储哈希值到函数名的映射
                            if funcHash not in hashToFuncName:
                                hashToFuncName[funcHash] = funcName

                            lineCnt += len(lines)
                            funcCnt += 1

                except subprocess.CalledProcessError as e:
                    print("Parser Error:", e)
                    continue
                except Exception as e:
                    print("Subprocess failed", e)
                    continue

    return resDict, fileCnt, funcCnt, lineCnt, hashToFuncName


def load_target_signature_from_hidx(input_repo):
    """
    从已存在的目标签名文件加载函数签名信息，避免重复提取。

    hidx 行格式:
      # 注释
      <hash> TAB <func_name> TAB <file_path>
    """
    hidx_path = os.path.join(targetSigPath, f"{input_repo}.hidx")
    if not os.path.exists(hidx_path):
        return None

    res_dict = {}
    hash_to_func_name = {}
    file_cnt_set = set()
    line_cnt = 0
    func_cnt = 0

    with open(hidx_path, "r", encoding="UTF-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            func_hash = parts[0].strip()
            func_name = parts[1].strip()
            file_path = parts[2].strip()
            if not func_hash or not func_name or not file_path:
                continue
            if not file_path.startswith("/"):
                file_path = "/" + file_path
            if func_hash not in res_dict:
                res_dict[func_hash] = []
            if file_path not in res_dict[func_hash]:
                res_dict[func_hash].append(file_path)
            if func_hash not in hash_to_func_name:
                hash_to_func_name[func_hash] = func_name
            file_cnt_set.add(file_path)
            func_cnt += 1

    return res_dict, len(file_cnt_set), func_cnt, line_cnt, hash_to_func_name


def getAveFuncs():
    aveFuncs = {}
    with open(aveFuncPath, 'r', encoding="UTF-8") as fp:
        aveFuncs = json.load(fp)
    return aveFuncs


def readComponentDB():
    componentDB = {}
    jsonLst = []

    for OSS in os.listdir(finalDBPath):
        componentDB[OSS] = []
        with open(finalDBPath + OSS, 'r', encoding="UTF-8") as fp:
            jsonLst = json.load(fp)

            for eachHash in jsonLst:
                hashval = eachHash["hash"]
                componentDB[OSS].append(hashval)

    return componentDB


def readAllVers(repoName):
    allVerList = []
    idx2Ver = {}

    with open(verIDXpath + repoName + "_idx", 'r', encoding="UTF-8") as fp:
        tempVerList = json.load(fp)

        for eachVer in tempVerList:
            allVerList.append(eachVer["ver"])
            idx2Ver[eachVer["idx"]] = eachVer["ver"]

    return allVerList, idx2Ver


def readWeigts(repoName):
    weightDict = {}

    with open(weightPath + repoName + "_weights", 'r', encoding="UTF-8") as fp:
        weightDict = json.load(fp)

    return weightDict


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


def select_candidate_versions(ver_predict_dict, version_core_hits, common_func_count):
    """
    根据核心函数命中选择候选版本。

    规则：
      1) 只保留 score > 0 的版本；
      2) 保留 top-k；
      3) 额外保留 score >= alpha * best_score 的近似并列版本。
    """
    ranked = []
    for version, score in ver_predict_dict.items():
        hits = version_core_hits.get(version, set())
        matched_core_count = len(hits)
        coverage = matched_core_count / max(1, common_func_count)
        ranked.append({
            "version": version,
            "score": float(score),
            "matched_core_count": matched_core_count,
            "coverage": coverage,
            "matched_core_hashes": sorted(hits),
        })

    ranked.sort(key=lambda x: (-x["score"], -x["matched_core_count"], x["version"]))
    positive = [x for x in ranked if x["score"] > 0 or x["matched_core_count"] > 0]
    if not positive:
        ranking_output = []
        for rank, item in enumerate(ranked[:VERSION_RANKING_OUTPUT_LIMIT], 1):
            item = dict(item)
            item["rank"] = rank
            ranking_output.append(item)
        return [], ranking_output

    best_score = positive[0]["score"]
    best_count = positive[0]["matched_core_count"]
    candidates = []
    for rank, item in enumerate(positive, 1):
        item = dict(item)
        item["rank"] = rank
        item["selected_reason"] = []
        if rank <= VERSION_CANDIDATE_TOP_K:
            item["selected_reason"].append("top_k")
        if best_score > 0 and item["score"] >= VERSION_CANDIDATE_ALPHA * best_score:
            item["selected_reason"].append("near_best_score")
        elif best_score <= 0 and item["matched_core_count"] >= VERSION_CANDIDATE_ALPHA * best_count:
            item["selected_reason"].append("near_best_core_count")
        if item["selected_reason"]:
            candidates.append(item)

    ranking_output = []
    for rank, item in enumerate(ranked[:VERSION_RANKING_OUTPUT_LIMIT], 1):
        item = dict(item)
        item["rank"] = rank
        ranking_output.append(item)
    return candidates, ranking_output


def detector(inputDict, inputRepo, hashToFuncName):
    """
    检测目标仓库中使用的第三方库

    注意：由于Processor.py已经过滤为核心函数，只要匹配到函数就认为使用了该库。
    不再需要基于阈值（theta）来判断，因为核心函数已经经过严格筛选。

    Args:
        inputDict: 目标仓库的函数 TLSH 字典 {hash: [paths]}
        inputRepo: 目标仓库名称
        hashToFuncName: 哈希值到函数名的映射 {hash: function_name}

    Returns:
        (reuse_hash_scan_sec, detail_sec, timing_summary)
        输出文件：
        - result_{inputRepo}：TSV 摘要（含表头注释行）
        - result_{inputRepo}_core_versions.json：核心命中 + 候选版本（详细）
        - result_{inputRepo}_func_detail.json：供 expand_module_pairs.py 读取（与 load_detection_results 约定一致）
        - result_{inputRepo}_fun.txt：库、目标函数、OSS函数（核心精确命中；OSS 侧无单独名时与目标函数名相同）
    """
    # inputRepo is the name of the target repo
    componentDB = {}

    componentDB = readComponentDB()
    reuse_hash_scan_sec = 0.0
    detail_sec = 0.0
    detector_start = time.perf_counter()
    timing_summary = {
        "target": inputRepo,
        "candidate_version_policy": {
            "top_k": VERSION_CANDIDATE_TOP_K,
            "alpha": VERSION_CANDIDATE_ALPHA,
        },
        "library_scan_count": 0,
        "detected_library_count": 0,
        "reuse_hash_scan_sec": 0.0,
        "detail_after_hit_sec": 0.0,
        "search_space": 0,
        "libraries": [],
    }

    fres = open(resultPath + "result_" + inputRepo, "w", encoding="UTF-8")
    fres.write(
        "# target\trepo\tprimary_predicted_version\tcore_hit_count\t"
        "candidate_versions_json_array\n"
    )
    fres_fun_path = os.path.join(resultPath, f"result_{inputRepo}_fun.txt")
    fres_fun = open(fres_fun_path, "w", encoding="UTF-8")
    fres_fun.write("# 库\t目标函数\tOSS函数\n")
    core_version_output = []
    aveFuncs = getAveFuncs()
    count = 0
    verDateDict = {}
    # for OSS in componentDB:
    for OSS in componentDB:
        count += 1
        timing_summary["library_scan_count"] += 1
        repoName = OSS.split('_sig')[0]
        # modified for test 3.3.2024
        # if not repoName == "abbrev@@fatfs" and not repoName == "keirf@@flashfloppy":
        #     continue
        # ------------------------------
        # 检查 repoName 是否在 aveFuncs 中，如果不存在则跳过
        if repoName not in aveFuncs:
            print(f"警告: {repoName} 不在 aveFuncs 中，跳过处理")
            continue

        totOSSFuncs = float(aveFuncs[repoName])
        totalDB = len(componentDB[OSS])
        print(count, " / ", len(componentDB), " : ", repoName, " : ", totOSSFuncs, " : ", totalDB)
        # avoid to compare with itself
        if repoName.split("@@")[0] == inputRepo:
            continue
        if repoName not in verDateDict:
            verDateDict = readVerDate(verDateDict, repoName)

        if totOSSFuncs == 0.0:
            continue
        # OSSFP 复用检测：componentDB 中 TLSH 哈希与目标 inputDict 的精确交集（不计入版本预测与 TLSH diff 扫描）
        t_scan = time.perf_counter()
        commonFunc = []
        for hashval in componentDB[OSS]:
            if hashval in inputDict:
                commonFunc.append(hashval)
        commonFunc = list(dict.fromkeys(commonFunc))
        comOSSFuncs = float(len(commonFunc))
        reuse_hash_scan_sec += time.perf_counter() - t_scan

        # 由于Processor.py已经过滤为核心函数，只要匹配到函数就认为使用了该库
        if comOSSFuncs > 0:
            timing_summary["detected_library_count"] += 1
            t_detail = time.perf_counter()
            lib_timing = {
                "lib": repoName,
                "core_exact_hit_count": int(comOSSFuncs),
                "version_prediction_sec": 0.0,
                "candidate_version_selection_sec": 0.0,
                "output_build_sec": 0.0,
                "detail_total_sec": 0.0,
            }
            print(f"[+] Library {repoName} detected: {comOSSFuncs} core functions matched")

            try:
                # 版本预测：基于匹配的核心函数预测最可能的版本
                t_version_prediction = time.perf_counter()
                verPredictDict = {}
                version_core_hits = defaultdict(set)
                allVerList, idx2Ver = readAllVers(repoName)

                for eachVersion in allVerList:
                    verPredictDict[eachVersion] = 0.0

                weightDict = readWeigts(repoName)

                with open(initialDBPath + OSS, 'r', encoding="UTF-8") as fi:
                    jsonLst = json.load(fi)
                    for eachHash in jsonLst:
                        hashval = eachHash["hash"]
                        verlist = eachHash["vers"]

                        if hashval in commonFunc:
                            for addedVer in verlist:
                                if addedVer in idx2Ver:
                                    version_name = idx2Ver[addedVer]
                                    version_core_hits[version_name].add(hashval)
                                    if hashval in weightDict:
                                        verPredictDict[version_name] += weightDict[hashval]
                lib_timing["version_prediction_sec"] = time.perf_counter() - t_version_prediction
            except FileNotFoundError as e:
                print(f"警告: 处理 {repoName} 时文件不存在: {e}，跳过版本预测")
                lib_timing["error"] = f"version_prediction_file_not_found: {e}"
                lib_timing["detail_total_sec"] = time.perf_counter() - t_detail
                timing_summary["libraries"].append(lib_timing)
                detail_sec += time.perf_counter() - t_detail
                continue
            except KeyError as e:
                print(f"警告: 处理 {repoName} 时键不存在: {e}，跳过版本预测")
                lib_timing["error"] = f"version_prediction_key_error: {e}"
                lib_timing["detail_total_sec"] = time.perf_counter() - t_detail
                timing_summary["libraries"].append(lib_timing)
                detail_sec += time.perf_counter() - t_detail
                continue
            except Exception as e:
                print(f"警告: 处理 {repoName} 时发生错误: {e}，跳过版本预测")
                lib_timing["error"] = f"version_prediction_error: {e}"
                lib_timing["detail_total_sec"] = time.perf_counter() - t_detail
                timing_summary["libraries"].append(lib_timing)
                detail_sec += time.perf_counter() - t_detail
                continue

            t_candidate_selection = time.perf_counter()
            candidate_versions, version_ranking_top = select_candidate_versions(
                verPredictDict,
                version_core_hits,
                len(commonFunc),
            )
            lib_timing["candidate_version_selection_sec"] = time.perf_counter() - t_candidate_selection
            sortedByWeight = sorted(verPredictDict.items(), key=lambda x: x[1], reverse=True)
            predicted_primary = (
                candidate_versions[0]["version"]
                if candidate_versions
                else (sortedByWeight[0][0] if sortedByWeight else "UNKNOWN")
            )

            t_output_build = time.perf_counter()
            matched_core_functions = [
                {
                    "tls_hash": h,
                    "func_name": hashToFuncName.get(h, h),
                    "target_paths": inputDict.get(h, []),
                }
                for h in commonFunc
            ]

            cand_ver_labels = json.dumps(
                [c["version"] for c in candidate_versions],
                ensure_ascii=False,
            ) if candidate_versions else "[]"

            fres.write(
                "\t".join(
                    [
                        inputRepo,
                        repoName,
                        predicted_primary,
                        str(len(commonFunc)),
                        cand_ver_labels,
                    ]
                )
                + "\n"
            )

            for h in commonFunc:
                fn = str(hashToFuncName.get(h, h)).strip() or h
                fres_fun.write(f"{repoName}\t{fn}\t{fn}\n")

            lib_entry = {
                "lib": repoName,
                "primary_predicted_version": predicted_primary,
                "candidate_versions": candidate_versions,
                "version_ranking_top": version_ranking_top,
                "version_selection_policy": {
                    "top_k": VERSION_CANDIDATE_TOP_K,
                    "alpha": VERSION_CANDIDATE_ALPHA,
                },
                "matched_core_functions": matched_core_functions,
                "timing": lib_timing,
            }
            core_version_output.append(lib_entry)

            lib_timing["output_build_sec"] = time.perf_counter() - t_output_build
            lib_timing["detail_total_sec"] = time.perf_counter() - t_detail
            lib_timing["predicted_version"] = predicted_primary
            lib_timing["candidate_version_count"] = len(candidate_versions)
            lib_timing["matched_core_function_count"] = len(matched_core_functions)
            timing_summary["libraries"].append(lib_timing)

            detail_sec += time.perf_counter() - t_detail

    fres.close()
    fres_fun.close()
    core_json_path = os.path.join(resultPath, "result_" + inputRepo + "_core_versions.json")
    try:
        with open(core_json_path, "w", encoding="UTF-8") as jf:
            json.dump(
                {"target": inputRepo, "libraries": core_version_output},
                jf,
                ensure_ascii=False,
                indent=2,
            )
    except OSError as e:
        print(f"[-] Warning: cannot write {core_json_path}: {e}")

    # expand_module_pairs：优先读取 result_*_func_detail.json（见 load_detection_results）
    func_detail_items: list[dict] = []
    for entry in core_version_output:
        primary_ver = (entry.get("primary_predicted_version") or "").strip()
        if not primary_ver or primary_ver == "UNKNOWN":
            cands = entry.get("candidate_versions") or []
            if cands and isinstance(cands[0], dict):
                primary_ver = str(cands[0].get("version", "")).strip()
            if not primary_ver:
                primary_ver = "master"
        matched_pairs = []
        for m in entry.get("matched_core_functions", []):
            if not isinstance(m, dict):
                continue
            h = str(m.get("tls_hash", "")).strip()
            fn = str(m.get("func_name", "")).strip() or h
            tp = m.get("target_paths", [])
            if not isinstance(tp, list):
                tp = []
            matched_pairs.append(
                {
                    "target_hash": h,
                    "target_func_name": fn,
                    "target_paths": tp,
                    "oss_hash": h,
                    "oss_func_name": fn,
                    "oss_paths": [],
                }
            )
        func_detail_items.append(
            {
                "lib": entry["lib"],
                "version": primary_ver,
                "matched_pairs": matched_pairs,
                "candidate_versions": entry.get("candidate_versions"),
                "version_ranking_top": entry.get("version_ranking_top"),
                "primary_predicted_version": entry.get("primary_predicted_version"),
            }
        )
    func_detail_path = os.path.join(resultPath, f"result_{inputRepo}_func_detail.json")
    try:
        with open(func_detail_path, "w", encoding="utf-8") as fd:
            json.dump({inputRepo: func_detail_items}, fd, ensure_ascii=False, indent=2)
        print(f"[+] module_expand 输入已写: {func_detail_path}")
    except OSError as e:
        print(f"[-] Warning: cannot write func_detail for module_expand: {e}")

    timing_summary["reuse_hash_scan_sec"] = reuse_hash_scan_sec
    timing_summary["detail_after_hit_sec"] = detail_sec
    timing_summary["detector_total_sec"] = time.perf_counter() - detector_start
    timing_summary["search_space"] = search_space
    return reuse_hash_scan_sec, detail_sec, timing_summary


def main(inputPath, inputRepo):
    target_total_start = time.perf_counter()
    t_sig = time.perf_counter()
    hashing_sec = 0.0
    sig_sec = 0.0
    loaded = load_target_signature_from_hidx(inputRepo)
    if loaded is not None:
        resDict, fileCnt, funcCnt, lineCnt, hashToFuncName = loaded
        sig_sec = time.perf_counter() - t_sig
        print(f"Target signature exists, loaded from hidx: {inputRepo} ({funcCnt} functions, {sig_sec:.6f}s)")
    else:
        resDict, fileCnt, funcCnt, lineCnt, hashToFuncName = hashing(inputPath)
        hashing_sec = time.perf_counter() - t_sig
        print(f"Hashing Done.... ({hashing_sec:.6f}s, files/funcs/lines: {fileCnt}/{funcCnt}/{lineCnt})")
    reuse_sec, detail_sec, timing_summary = detector(resDict, inputRepo, hashToFuncName)
    prep_sec = hashing_sec if hashing_sec > 0.0 else sig_sec
    total_sec = time.perf_counter() - target_total_start
    # time.txt：目标程序名, 库检测时间-不含版本预测(秒), 库检测时间-含版本预测(秒)
    # 第1列 = reuse_hash_scan_sec：componentDB 核心函数扫描累计耗时（纯库检测，不含版本预测）
    # 第2列 = detector_total_sec：detector() 全程（库检测 + 版本预测 + 候选选择与输出写出）
    detect_no_verpred_sec = float(timing_summary.get("reuse_hash_scan_sec", 0.0))
    lib_detect_sec = float(timing_summary.get("detector_total_sec", 0.0))
    time_line = f"{inputRepo},{detect_no_verpred_sec:.6f},{lib_detect_sec:.6f}\n"
    time_txt = os.path.join(resultPath, "time.txt")
    try:
        with open(time_txt, "a", encoding="utf-8") as tf:
            tf.write(time_line)
    except OSError as e:
        print(f"[-] Warning: cannot append time.txt {time_txt}: {e}")
    print(
        f"[timing] 库检测(不含版本预测)={detect_no_verpred_sec:.6f}s, 库检测(含版本预测)={lib_detect_sec:.6f}s (已追加至 time.txt)；端到端={total_sec:.6f}s"
    )
    return prep_sec, reuse_sec, detail_sec
""" EXECUTE """
def _cli() -> None:
    import argparse
    global resultPath, search_space

    ap = argparse.ArgumentParser(
        description="LibGraV anchor function detection (TLSH component matching + version prediction)"
    )
    ap.add_argument("--targets-root", default=str(cfg.TARGET_SOURCE_ROOT),
                    help="目标程序源码根目录（每个目标一个子目录）")
    ap.add_argument("--target", default=None,
                    help="只处理单个目标（目录名或绝对路径）")
    ap.add_argument("--result-dir", default=None,
                    help="检测结果输出目录（默认取 LIBGRAV_RESULT_ROOT）")
    args = ap.parse_args()

    if args.result_dir:
        resultPath = os.path.abspath(args.result_dir)

    # 收集目标程序目录
    if args.target:
        t = args.target
        target_programs = [t if os.path.isdir(t) else os.path.join(args.targets_root, t)]
        target_programs = [p for p in target_programs if os.path.isdir(p)]
        targets_root = args.targets_root
    else:
        targets_root = args.targets_root
        target_programs = []
        if os.path.isdir(targets_root):
            for item in os.listdir(targets_root):
                item_path = os.path.join(targets_root, item)
                if os.path.isdir(item_path):
                    target_programs.append(item_path)

    if len(target_programs) == 0:
        print(f"错误: 在 {targets_root} 目录下未找到任何目标程序")
        sys.exit(1)

    print(f"找到 {len(target_programs)} 个目标程序，开始批量处理...")
    print("=" * 80)

    # 确保结果目录存在
    os.makedirs(resultPath, exist_ok=True)

    # 为每个目标程序执行检测
    total_start_time = time.time()

    for idx, inputPath in enumerate(target_programs, 1):
        # 重置每个程序的搜索空间计数
        search_space = 0
        timeStart = time.time()

        inputRepo = os.path.basename(inputPath)
        print(f"\n[{idx}/{len(target_programs)}] 正在处理: {inputRepo}")
        print(f"路径: {inputPath}")
        print("-" * 80)

        try:
            prep_sec, reuse_sec, detail_sec = main(inputPath, inputRepo)

            timeEnd = time.time()
            elapsed_time = timeEnd - timeStart
            print(f"完成: {inputRepo} - 墙钟: {elapsed_time:.2f}秒, 搜索空间: {search_space}（计时已追加至 time.txt）")

        except Exception as e:
            print(f"错误: 处理 {inputRepo} 时发生异常: {e}")
            import traceback
            traceback.print_exc()
            continue

    total_end_time = time.time()
    total_elapsed = total_end_time - total_start_time

    print("\n" + "=" * 80)
    print(f"批量处理完成!")
    print(f"总共处理 {len(target_programs)} 个目标程序")
    print(f"总耗时: {total_elapsed:.2f}秒")
    print(f"平均每个程序耗时: {total_elapsed/len(target_programs):.2f}秒")


if __name__ == "__main__":
    _cli()