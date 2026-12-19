"""Safe AST Expression Evaluator and safe template interpolation."""

import ast
import re
from functools import lru_cache
from typing import Any, Dict, Set

from zenith.core.exceptions import UnsafeExpressionError
from zenith.core.shields import contains_pii, is_public_url, is_safe_path, matches

# Disallowed dunder and private attribute pattern
_FORBIDDEN_ATTR_PATTERN = re.compile(r"^_{1,2}.*")

_SAFE_METHODS: Set[str] = {
    "lower",
    "upper",
    "strip",
    "startswith",
    "endswith",
    "split",
    "replace",
    "count",
    "get",
    "keys",
    "values",
    "items",
}

_SAFE_BUILTINS: Dict[str, Any] = {
    "len": len,
    "any": any,
    "all": all,
    "min": min,
    "max": max,
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "matches": matches,
    "contains_pii": contains_pii,
    "is_safe_path": is_safe_path,
    "is_public_url": is_public_url,
}

# Permitted AST node types for safe condition evaluation
_SAFE_NODE_TYPES: Set[type] = {
    ast.Expression,
    ast.Constant,
    ast.Name,
    ast.Attribute,
    ast.Subscript,
    ast.Load,
    ast.Store,
    ast.Call,
    ast.UnaryOp,
    ast.UAdd,
    ast.USub,
    ast.Not,
    ast.BinOp,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.Compare,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.List,
    ast.Tuple,
    ast.Set,
    ast.Dict,
    ast.Slice,
    ast.comprehension,
    ast.GeneratorExp,
    ast.ListComp,
}


class SafeASTVisitor(ast.NodeVisitor):
    """AST validator that verifies every node is strictly in the safe whitelist."""

    def generic_visit(self, node: ast.AST) -> None:
        if type(node) not in _SAFE_NODE_TYPES:
            raise UnsafeExpressionError(
                f"Security violation: AST node '{type(node).__name__}' is forbidden in policy expressions."
            )
        super().generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if _FORBIDDEN_ATTR_PATTERN.match(node.attr):
            raise UnsafeExpressionError(
                f"Security violation: Access to private or dunder attribute '{node.attr}' is forbidden."
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Only allow whitelisted method calls or whitelisted builtin functions
        if isinstance(node.func, ast.Attribute):
            if node.func.attr not in _SAFE_METHODS:
                raise UnsafeExpressionError(
                    f"Security violation: Method call '{node.func.attr}' is forbidden in policy expressions."
                )
        elif isinstance(node.func, ast.Name):
            if node.func.id not in _SAFE_BUILTINS:
                raise UnsafeExpressionError(
                    f"Security violation: Function call '{node.func.id}' is forbidden in policy expressions."
                )
        else:
            raise UnsafeExpressionError("Security violation: Dynamic or indirect function calls are forbidden.")
        self.generic_visit(node)


@lru_cache(maxsize=1024)
def _compile_safe_expression(expr: str) -> ast.Expression:
    """Parse, validate, and compile an expression to an AST."""
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError as e:
        raise UnsafeExpressionError(f"Syntax error in policy condition: '{expr}'. Error: {e}") from e

    visitor = SafeASTVisitor()
    visitor.visit(tree)
    return tree


def _eval_node(node: ast.AST, env: Dict[str, Any]) -> Any:
    """Recursively evaluate validated safe AST nodes."""
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, env)

    if isinstance(node, ast.Constant):
        return node.value

    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        if node.id in ("True", "true"):
            return True
        if node.id in ("False", "false"):
            return False
        if node.id in ("None", "null"):
            return None
        raise UnsafeExpressionError(f"Variable '{node.id}' is undefined in policy evaluation scope.")

    if isinstance(node, ast.Attribute):
        val = _eval_node(node.value, env)
        if _FORBIDDEN_ATTR_PATTERN.match(node.attr):
            raise UnsafeExpressionError(f"Forbidden access to attribute '{node.attr}'.")
        if isinstance(val, dict):
            return val.get(node.attr)
        return getattr(val, node.attr, None)

    if isinstance(node, ast.Subscript):
        val = _eval_node(node.value, env)
        slice_val = _eval_node(node.slice, env)
        try:
            return val[slice_val]
        except (KeyError, IndexError, TypeError):
            return None

    if isinstance(node, ast.UnaryOp):
        operand = _eval_node(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not operand
        if isinstance(node.op, ast.USub):
            return -operand
        if isinstance(node.op, ast.UAdd):
            return +operand
        raise UnsafeExpressionError(f"Unsupported unary operator: {type(node.op).__name__}")

    if isinstance(node, ast.BinOp):
        left = _eval_node(node.left, env)
        right = _eval_node(node.right, env)
        try:
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                return left / right
            if isinstance(node.op, ast.FloorDiv):
                return left // right
            if isinstance(node.op, ast.Mod):
                return left % right
            if isinstance(node.op, ast.Pow):
                return left ** right
        except ZeroDivisionError as e:
            raise UnsafeExpressionError(f"Division by zero in policy expression: {e}") from e
        except OverflowError as e:
            raise UnsafeExpressionError(f"Numerical overflow in policy expression: {e}") from e
        raise UnsafeExpressionError(f"Unsupported binary operator: {type(node.op).__name__}")

    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            for val_node in node.values:
                if not _eval_node(val_node, env):
                    return False
            return True
        if isinstance(node.op, ast.Or):
            for val_node in node.values:
                if _eval_node(val_node, env):
                    return True
            return False
        raise UnsafeExpressionError(f"Unsupported boolean operator: {type(node.op).__name__}")

    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, env)
        for op, comparator in zip(node.ops, node.comparators):
            right = _eval_node(comparator, env)
            if isinstance(op, ast.Eq):
                res = left == right
            elif isinstance(op, ast.NotEq):
                res = left != right
            elif isinstance(op, ast.Lt):
                res = left < right
            elif isinstance(op, ast.LtE):
                res = left <= right
            elif isinstance(op, ast.Gt):
                res = left > right
            elif isinstance(op, ast.GtE):
                res = left >= right
            elif isinstance(op, ast.In):
                res = left in right if right is not None else False
            elif isinstance(op, ast.NotIn):
                res = left not in right if right is not None else False
            else:
                raise UnsafeExpressionError(f"Unsupported comparison operator: {type(op).__name__}")
            if not res:
                return False
            left = right
        return True

    if isinstance(node, ast.List):
        return [_eval_node(elt, env) for elt in node.elts]

    if isinstance(node, ast.Tuple):
        return tuple(_eval_node(elt, env) for elt in node.elts)

    if isinstance(node, ast.Set):
        return {_eval_node(elt, env) for elt in node.elts}

    if isinstance(node, ast.Dict):
        return {
            _eval_node(k, env): _eval_node(v, env)
            for k, v in zip(node.keys, node.values)
            if k is not None
        }

    if isinstance(node, ast.Call):
        args = [_eval_node(arg, env) for arg in node.args]
        if isinstance(node.func, ast.Attribute):
            obj = _eval_node(node.func.value, env)
            method = getattr(obj, node.func.attr, None)
            if method is None or node.func.attr not in _SAFE_METHODS:
                raise UnsafeExpressionError(f"Forbidden method call: '{node.func.attr}'")
            return method(*args)
        elif isinstance(node.func, ast.Name):
            func = _SAFE_BUILTINS.get(node.func.id)
            if func is None:
                raise UnsafeExpressionError(f"Forbidden function call: '{node.func.id}'")
            return func(*args)
        raise UnsafeExpressionError("Forbidden function invocation")

    if isinstance(node, ast.GeneratorExp) or isinstance(node, ast.ListComp):
        # Support single-generator list/gen comprehension for any(domain in args.to for domain in [...])
        gen = node.generators[0]
        iter_val = _eval_node(gen.iter, env)
        target_name = gen.target.id if isinstance(gen.target, ast.Name) else None
        res_list = []
        if target_name and iter_val is not None:
            for item in iter_val:
                local_env = dict(env)
                local_env[target_name] = item
                if not gen.ifs or all(_eval_node(cond, local_env) for cond in gen.ifs):
                    res_list.append(_eval_node(node.elt, local_env))
        return res_list

    raise UnsafeExpressionError(f"Evaluation of node '{type(node).__name__}' is not implemented.")


class SafeASTEvaluator:
    """Safe evaluation engine for Tier 1 policy rules and expressions."""

    @staticmethod
    def evaluate(expression: str, scope: Dict[str, Any]) -> Any:
        """Evaluate a safe Python-subset expression in microsecond time.

        Args:
            expression: The boolean condition or calculation string.
            scope: Environment dictionary (e.g. {'args': {...}, 'task': {...}}).

        Returns:
            The evaluated result.
        """
        tree = _compile_safe_expression(expression)
        return _eval_node(tree, scope)


# Regex pattern to match bracketed interpolation expressions like {args.amount} or {args.amount:.2f}
_INTERPOLATION_PATTERN = re.compile(r"\{([^{}:]+)(?::([^{}]+))?\}")
_SAFE_FORMAT_SPEC = re.compile(r"^[0-9]*\.?[0-9]*[fdeEgGnsxX%_d]?$")
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-9;?]*[a-zA-Z]|\][^\x07]*\x07|.)")
_BIDI_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def sanitize_terminal_text(value: str) -> str:
    """Strip ANSI/ESC sequences, control chars, CR/LF, bidi/zero-width chars; collapse to one line."""
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = _BIDI_ZW_RE.sub("", cleaned)
    cleaned = _CTRL_CHAR_RE.sub(" ", cleaned)
    return " ".join(cleaned.split())


def safe_interpolate(template: str, values: Dict[str, Any]) -> str:
    """Safely interpolate approval prompt templates without raw str.format() vulnerabilities.

    Evaluates embedded expressions inside `{...}` using SafeASTEvaluator, supporting optional
    format specifiers (e.g. {args.amount:.2f}) while strictly preventing access to dunders,
    functions, or arbitrary object attributes. All interpolated values are sanitized against
    terminal escape injection, control characters, and bidi/zero-width spoofing.
    """
    def replacer(match: re.Match[str]) -> str:
        expr = match.group(1).strip()
        spec = match.group(2)
        try:
            res = SafeASTEvaluator.evaluate(expr, values)
            if res is None:
                return ""
            if spec:
                spec_clean = spec.strip()
                if _SAFE_FORMAT_SPEC.match(spec_clean):
                    return sanitize_terminal_text(format(res, spec_clean))
            return sanitize_terminal_text(str(res))
        except Exception:
            return match.group(0)

    return _INTERPOLATION_PATTERN.sub(replacer, template)
