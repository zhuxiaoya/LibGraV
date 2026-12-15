# LibGraV

**LibGraV** is a detection toolchain for open-source component (third-party library) reuse in
C/C++ source code. Built around function-level TLSH signatures, per-version library call graphs,
and LLM-based semantic verification, it identifies embedded third-party libraries and their
versions in a target program, and performs provenance-aware attribution of candidate components.

The workflow is composed of independent scripts that are chained stage by stage, taking you from
building the library signature database to producing the final reuse results.

---

## Directory Layout

```
LibGrav/
├── code/                          # pipeline scripts
│   ├── libgrav_config.py          # global path configuration (env-var driven)
│   ├── build_signature_db.py      # (1) build the library function signature DB
│   ├── preprocess_signatures.py   # (2) signature preprocessing (clone/support/common filter)
│   ├── detect_anchor_functions.py # (3) anchor function detection (TLSH match + version prediction)
│   ├── build_target_callgraph.py  # (4) target function call graph
│   ├── build_library_callgraph.py # (5) library function call graphs (all versions by default)
│   ├── expand_module_pairs.py     # (6) module-pair expansion (A/B/U/D + Tier routing)
│   ├── semantic_verify.py         # (7) LLM module-level verification & attribution
│   └── extract_ops_by_tree_sitter.py # internal helper: tree-sitter operator/operand stats
├── cve_oss_c_cpp_github_only.txt  # reference library list (one GitHub URL per line)
├── dataset2_snapshots.csv         # target snapshots (commit / date / GT library count)
├── ground_truth.txt               # reuse ground truth (target \t owner@@repo)
├── annotation_evidence_summary.csv # evidence for ground-truth annotations
└── requirements.txt
```

> None of the scripts under `code/` contain machine-specific absolute paths. All input/output
> locations are controlled by environment variables (see below).

---

## Requirements

- Python 3.9+
- **universal-ctags** (`ctags`, used for function location and prototype extraction)
- **tree-sitter C/C++ language library**: a prebuilt `my-languages.so` (containing the `cpp`
  language). You can build it with [tree-sitter](https://tree-sitter.github.io/) and
  `tree-sitter-cpp`, for example:
  ```bash
  # build my-languages.so (illustrative; depends on your tree-sitter version)
  git clone https://github.com/tree-sitter/tree-sitter-cpp
  python - <<'PY'
  from tree_sitter import Language
  Language.build_library("vendor/my-languages.so", ["tree-sitter-cpp"])
  PY
  ```

Install the Python dependencies:

```bash
pip install -r requirements.txt
```

> `tree_sitter` must be `0.20.x` (the scripts use the legacy `Language(path, name)` /
> `set_language` API). `tlsh`, `lizard`, and `networkx` are required; `torch` / `transformers` /
> `openai` are needed only for the LLM semantic verification stage.

---

## Configuration

All paths are configured through **environment variables**. Defaults are relative to the project
root (`LIBGRAV_ROOT`, default: current working directory), so there is no need to edit the source.

| Environment variable | Meaning | Default |
|---|---|---|
| `LIBGRAV_ROOT` | project root | current working directory |
| `LIBGRAV_LIB_SOURCE_ROOT` | root dir of cloned library sources | `<root>/data/repos` |
| `LIBGRAV_TARGET_SOURCE_ROOT` | root dir of target programs (one subdir per target) | `<root>/data/targets` |
| `LIBGRAV_SIG_ROOT` | signature database root | `<root>/data/signatures` |
| `LIBGRAV_RESULT_ROOT` | output root | `<root>/output` |
| `LIBGRAV_OSS_URL_LIST` | library list file | `<root>/cve_oss_c_cpp_github_only.txt` |
| `LIBGRAV_TREE_SITTER_SO` | path to `my-languages.so` | `<root>/vendor/my-languages.so` |
| `LIBGRAV_LOCAL_MODEL_DIR` | local LLM directory (optional) | empty (load by name) |
| `LIBGRAV_LOCAL_MODEL_NAME` | local LLM name | `Qwen/Qwen2.5-7B-Instruct` |
| `CTAGS_PATH` | ctags executable | `ctags` (from PATH) |

Example:

```bash
export LIBGRAV_ROOT=/opt/libgrav
export LIBGRAV_LIB_SOURCE_ROOT=/data/lib_repos
export LIBGRAV_TARGET_SOURCE_ROOT=/data/programs
export LIBGRAV_TREE_SITTER_SO=/opt/tree-sitter/my-languages.so
```

Internal signature directories (derived automatically): `repo_functions/`, `componentDB/`,
`metaInfos/`, `verIDX/`, `initialSigs/`, `funcDate/`, `repo_date/`, `repo_mapping/`.
Derived result directories: `target_program_signature/`, `call_graph_target/`, `call_graph_lib/`.

---

## Pipeline

Run the commands below from the `code/` directory; paths use the environment variables above.

### (1) Build the library function signature database

First clone the library sources under `LIBGRAV_LIB_SOURCE_ROOT` (directory name `owner@@repo`),
then:

```bash
python build_signature_db.py \
  --url-list ../cve_oss_c_cpp_github_only.txt \
  --lib-source-root "$LIBGRAV_LIB_SOURCE_ROOT"
```

Parses source code per mainline tag and writes `repo_functions/<owner@@repo>/fuzzy_<tag>.hidx`
(function TLSH hashes, paths, line numbers, author time).

### (2) Signature preprocessing (clone / support / common filtering)

```bash
python preprocess_signatures.py
```

This runs the full preprocessing chain in order:

1. `redundancy` — build `initialSigs/`, `verIDX/`, `funcDate/` from `repo_functions/`;
2. `meta` — build `metaInfos/` (`functionOrigins`, `functionLibraryCounts`, ...);
3. `filter` — apply clone-function removal, support filtering (θ1) and common filtering (θ2),
   producing `componentDB/`.

To run a single stage (e.g. to resume after an interruption), use `--stage`:

```bash
python preprocess_signatures.py --stage redundancy   # or: meta / filter
python preprocess_signatures.py --stage filter --no-resume
```

### (3) Anchor function detection

```bash
python detect_anchor_functions.py \
  --targets-root "$LIBGRAV_TARGET_SOURCE_ROOT" \
  --result-dir "$LIBGRAV_RESULT_ROOT"
# or process a single target
python detect_anchor_functions.py --target some_target --result-dir "$LIBGRAV_RESULT_ROOT"
```

Computes TLSH signatures for each target, matches them against `componentDB/` to detect anchor
functions, predicts library versions, and writes `result_<target>_func_detail.json` and `time.txt`.

### (4) Target function call graph

```bash
python build_target_callgraph.py \
  --target-hidx-dir "$LIBGRAV_RESULT_ROOT/target_program_signature" \
  --target-source-root "$LIBGRAV_TARGET_SOURCE_ROOT" \
  --output-dir "$LIBGRAV_RESULT_ROOT/call_graph_target"
```

### (5) Library function call graphs (all versions by default)

```bash
python build_library_callgraph.py \
  --repo-functions-dir "$LIBGRAV_SIG_ROOT/repo_functions" \
  --lib-source-root "$LIBGRAV_LIB_SOURCE_ROOT" \
  --output-dir "$LIBGRAV_RESULT_ROOT/call_graph_lib"
```

By default it iterates over **all versions** found in `repo_functions/<lib>/fuzzy_*.hidx`, checking
out each version via git before building the call graph. Use `--library owner@@repo` to limit to
specific libraries, or `--from-detection` to fall back to the old behavior (only versions that
appear in detection results).

### (6) Module-pair expansion

```bash
python expand_module_pairs.py \
  --detection-dir "$LIBGRAV_RESULT_ROOT" \
  --output-base "$LIBGRAV_RESULT_ROOT" \
  --target-call-graph-dir "$LIBGRAV_RESULT_ROOT/call_graph_target" \
  --lib-call-graph-dir "$LIBGRAV_RESULT_ROOT/call_graph_lib" \
  --target-signature-dir "$LIBGRAV_RESULT_ROOT/target_program_signature" \
  --repo-functions-dir "$LIBGRAV_SIG_ROOT/repo_functions"
```

Builds `modules_<target>/` module pairs from the detection results, performing anchor A/B/U/D
expansion and Tier A/B/C routing.

### (7) LLM semantic verification & attribution

```bash
# local model
python semantic_verify.py --backend local --modules-root "$LIBGRAV_RESULT_ROOT" \
  --output-dir "$LIBGRAV_RESULT_ROOT/module_verification"

# DeepSeek official API
export DEEPSEEK_API_KEY="<YOUR_API_KEY>"
python semantic_verify.py --backend api --modules-root "$LIBGRAV_RESULT_ROOT" \
  --output-dir "$LIBGRAV_RESULT_ROOT/module_verification"

# Alibaba Cloud OpenAI-compatible endpoint
python semantic_verify.py --backend openai --api-model deepseek-v4.1-flash-1017 \
  --modules-root "$LIBGRAV_RESULT_ROOT" \
  --output-dir "$LIBGRAV_RESULT_ROOT/module_verification"
```

Generates `<target>_llm_verification.json` for each module pair and writes `run_metadata.json`.

---

## Data Files

| File | Description |
|---|---|
| `cve_oss_c_cpp_github_only.txt` | reference library list, one GitHub URL per line, used to build the signature DB |
| `dataset2_snapshots.csv` | target snapshots (head_commit, commit_date, github_url, GT library count, etc.) |
| `ground_truth.txt` | reuse ground truth, format `target \t owner@@repo` |
| `annotation_evidence_summary.csv` | evidence for ground-truth annotations (evidence type, folder, verified, etc.) |

---

## Script Naming Map (old → new)

| Old filename | New filename |
|---|---|
| `OSS_Processor.py` | `build_signature_db.py` |
| `Processor_dataset2_clone_path.py` | `preprocess_signatures.py` |
| `Detector.py` | `detect_anchor_functions.py` |
| `build_target_callgraph_treesitter.py` | `build_target_callgraph.py` |
| `build_library_version_callgraph_treesitter.py` | `build_library_callgraph.py` |
| `Detector_module_expand.py` | `expand_module_pairs.py` |
| `Detector_dataset2_detailed_semantic_verify.py` | `semantic_verify.py` |

---

## Notes

- Intermediate results of each script are persisted per-directory and support resumable runs
  (existing outputs are skipped by default; use the respective `--force` or delete the files to
  recompute).
- `build_signature_db.py` assumes the library sources have already been cloned into
  `LIBGRAV_LIB_SOURCE_ROOT`; it does not clone them automatically.
