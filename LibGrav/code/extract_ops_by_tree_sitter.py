from tree_sitter import Language, Parser
from typing import Dict, Any, List, Optional, Tuple
from collections import defaultdict

import libgrav_config as cfg

_CPP_LANGUAGE = None


def get_cpp_language() -> Language:
    """按需加载 tree-sitter C++ 语言（路径来自 LIBGRAV_TREE_SITTER_SO）。"""
    global _CPP_LANGUAGE
    if _CPP_LANGUAGE is None:
        _CPP_LANGUAGE = Language(str(cfg.TREE_SITTER_SO), 'cpp')
    return _CPP_LANGUAGE

# ---------------------------------------------------------------------------
# Fast / non-recursive operator & operand extraction
# ---------------------------------------------------------------------------
# Design goals:
# 1. keep the same main API: analyze_operators_and_operands(root, source_code)
# 2. avoid Python recursion on deep ASTs
# 3. avoid decoding huge subtree texts whenever possible
# 4. provide stable counts for HV calculation in downstream scripts
#
# This implementation is intentionally count-oriented. It does not try to build
# large verbose operator/operand reports unless explicitly requested.
# ---------------------------------------------------------------------------

_OPERATOR_NODE_TYPES = {
    'binary_expression',
    'unary_expression',
    'assignment_expression',
    'update_expression',
    'comparison_expression',
    'logical_expression',
    'bitwise_expression',
    'call_expression',
    'field_expression',
    'pointer_expression',
    'subscript_expression',
    'conditional_expression',
}

_SIMPLE_OPERAND_TYPES = {
    'identifier',
    'number_literal',
    'string_literal',
    'character_literal',
    'true',
    'false',
    'null',
    'this',
    'field_identifier',
    'type_identifier',
}

_OPERATOR_TOKEN_TYPES = {
    '+', '-', '*', '/', '%', '++', '--',
    '==', '!=', '<', '>', '<=', '>=',
    '&&', '||', '!', '&', '|', '^', '~', '<<', '>>',
    '=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=',
    '.', '->', '::', '?', ':', ',',
}

_NODETYPE_FALLBACK_OPERATOR = {
    'call_expression': 'call',
    'field_expression': '.',
    'pointer_expression': '*',
    'subscript_expression': '[]',
    'conditional_expression': '?:',
}


def is_operator_node(node) -> bool:
    return node.type in _OPERATOR_NODE_TYPES


def is_simple_operand(node_type: str) -> bool:
    return node_type in _SIMPLE_OPERAND_TYPES


def _safe_decode(source_code: bytes, start: int, end: int, max_len: int = 256) -> str:
    if end <= start:
        return ''
    segment = source_code[start:min(end, start + max_len)]
    try:
        text = segment.decode('utf8', errors='ignore').strip()
    except Exception:
        return ''
    return text


def _operator_text(node, source_code: bytes) -> str:
    # Prefer explicit operator token children.
    for child in node.children:
        if child.type in _OPERATOR_TOKEN_TYPES:
            return child.type

    # Fallbacks for common composite nodes.
    if node.type in _NODETYPE_FALLBACK_OPERATOR:
        return _NODETYPE_FALLBACK_OPERATOR[node.type]

    # As a last resort, avoid decoding the whole subtree; use node type itself.
    return node.type


# Kept for compatibility with older callers.
def create_operand_info(node, source_code: bytes, parent_operator: str) -> Optional[Dict[str, Any]]:
    text = _safe_decode(source_code, node.start_byte, node.end_byte)
    if not text:
        return None
    return {
        'text': text,
        'type': node.type,
        'line': node.start_point[0] + 1,
        'column': node.start_point[1] + 1,
        'parent_operator': parent_operator,
    }


# Kept for compatibility. Implemented iteratively.
def extract_operands(node, source_code: bytes, processed_nodes=None) -> List[Dict[str, Any]]:
    if processed_nodes is None:
        processed_nodes = set()

    operands: List[Dict[str, Any]] = []
    parent_operator = _operator_text(node, source_code)
    stack = list(reversed(node.children))

    while stack:
        cur = stack.pop()
        node_id = (cur.start_byte, cur.end_byte)
        if node_id in processed_nodes:
            continue

        if cur.type in _OPERATOR_TOKEN_TYPES:
            continue

        if is_simple_operand(cur.type):
            info = create_operand_info(cur, source_code, parent_operator)
            if info is not None:
                operands.append(info)
                processed_nodes.add(node_id)
            continue

        if cur.children:
            for child in reversed(cur.children):
                stack.append(child)

    return operands


# Kept for compatibility.
def categorize_operator(operator_text: str, operator_type: str) -> str:
    operator_categories = {
        'arithmetic': ['+', '-', '*', '/', '%', '++', '--'],
        'comparison': ['==', '!=', '<', '>', '<=', '>='],
        'logical': ['&&', '||', '!'],
        'bitwise': ['&', '|', '^', '~', '<<', '>>'],
        'assignment': ['=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>='],
        'member_access': ['.', '->', '::'],
        'other': ['?', ':', ',', 'sizeof', 'typeid', 'dynamic_cast', 'static_cast', 'reinterpret_cast', 'const_cast', 'call', '[]', '?:'],
    }
    for category, operators in operator_categories.items():
        if operator_text in operators:
            return category

    type_to_category = {
        'binary_expression': 'arithmetic',
        'unary_expression': 'arithmetic',
        'assignment_expression': 'assignment',
        'comparison_expression': 'comparison',
        'logical_expression': 'logical',
        'bitwise_expression': 'bitwise',
        'call_expression': 'function_call',
        'field_expression': 'member_access',
        'pointer_expression': 'pointer',
        'subscript_expression': 'array_access',
        'conditional_expression': 'conditional',
    }
    return type_to_category.get(operator_type, 'other')


# Kept for compatibility.
def extract_operator_and_operands(node, source_code: bytes, processed_nodes) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    try:
        operator_text = _operator_text(node, source_code)
        operand_list = extract_operands(node, source_code, processed_nodes)
        operator_info = {
            'operator': operator_text,
            'type': node.type,
            'category': categorize_operator(operator_text, node.type),
            'line_number': node.start_point[0] + 1,
            'column': node.start_point[1] + 1,
            'operand_count': len(operand_list),
        }
        return operator_info, operand_list
    except Exception:
        return None, []


# Main function used by downstream processors.
def analyze_operators_and_operands(node, source_code: bytes, depth: int = 0, processed_nodes=None) -> Dict[str, Any]:
    if processed_nodes is None:
        processed_nodes = set()

    operator_count = 0
    operand_count = 0
    operator_texts_set = set()
    operand_texts_set = set()

    # Iterative DFS over the AST.
    stack = [node]
    while stack:
        cur = stack.pop()

        if is_operator_node(cur):
            op_text = _operator_text(cur, source_code)
            operator_count += 1
            operator_texts_set.add(op_text)

        # Count simple operand leaves once.
        if is_simple_operand(cur.type):
            node_id = (cur.start_byte, cur.end_byte)
            if node_id not in processed_nodes:
                text = _safe_decode(source_code, cur.start_byte, cur.end_byte)
                if text:
                    operand_count += 1
                    operand_texts_set.add(text)
                    processed_nodes.add(node_id)

        # Push children.
        children = cur.children
        if children:
            for child in reversed(children):
                stack.append(child)

    result = {
        'operator_count': operator_count,
        'operand_count': operand_count,
        'unique_operator_count': len(operator_texts_set),
        'unique_operand_count': len(operand_texts_set),
    }

    if depth == 0:
        return result

    # Preserve older nested-call contract just in case.
    return {
        'operator_count': operator_count,
        'operand_count': operand_count,
        'operator_texts_set': operator_texts_set,
        'operand_texts_set': operand_texts_set,
    }


# Kept for compatibility with old standalone debugging code.
def generate_separate_lists(analysis_results: Dict[str, Any]) -> Dict[str, Any]:
    summary = {
        'total_operators': analysis_results.get('operator_count', 0),
        'total_operands': analysis_results.get('operand_count', 0),
        'operator_categories': {},
        'operand_types': {},
        'complexity_score': 0.0,
    }
    total_ops = max(1, summary['total_operators'])
    summary['complexity_score'] = round(summary['total_operands'] / total_ops, 2)
    return {
        'summary': summary,
        'operators': [],
        'operands': [],
    }


def calculate_ast_depth(node, depth=0):
    # Non-recursive depth computation to avoid recursion errors.
    max_depth = depth
    stack = [(node, depth)]
    while stack:
        cur, cur_depth = stack.pop()
        if cur_depth > max_depth:
            max_depth = cur_depth
        for child in cur.children:
            stack.append((child, cur_depth + 1))
    return max_depth


def export_to_json(data, filename="operator_analysis.json"):
    import json
    with open(filename, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    cpp_code = """
    int calculate(int a, int b) {
        int result = a + b * 2;
        if (result > 100 && a != 0) {
            result -= 10;
        }
        return result;
    }
    """

    parser = Parser()
    parser.set_language(get_cpp_language())
    code_bytes = bytes(cpp_code, "utf8")
    tree = parser.parse(code_bytes)
    root_node = tree.root_node
    analysis_results = analyze_operators_and_operands(root_node, code_bytes)
    print(analysis_results)