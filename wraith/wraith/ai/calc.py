"""Safe arithmetic for the code router. The ast module only, never eval().

Allowed: numbers, + - * / // % **, unary +/-, parentheses. Everything else is
refused. Limits stop denial-of-service input such as 9**9**9: the expression
length, node count, exponent size and result size are capped.
"""

from __future__ import annotations

import ast
import math
import operator

MAX_EXPR_CHARS = 200
MAX_NODES = 64
MAX_EXPONENT = 64
MAX_RESULT_BITS = 400  # about 120 decimal digits
MAX_ABS_FLOAT = 1e120


class CalcError(ValueError):
    """The expression is not allowed or cannot be computed. Message is user-facing."""


_BIN = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def normalize(text: str) -> str:
    out = (text or "").strip()
    for a, b in (("\u00d7", "*"), ("\u00f7", "/"), ("\u2212", "-"), ("^", "**")):
        out = out.replace(a, b)
    return out.replace(",", "")


def _check_size(value):
    if isinstance(value, bool):
        raise CalcError("not a number")
    if isinstance(value, int):
        if value.bit_length() > MAX_RESULT_BITS:
            raise CalcError("result too large")
    elif isinstance(value, float):
        if math.isnan(value) or math.isinf(value) or abs(value) > MAX_ABS_FLOAT:
            raise CalcError("result too large")
    else:
        raise CalcError("not a number")
    return value


def _eval(node):
    if isinstance(node, ast.Expression):
        return _eval(node.body)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
            raise CalcError("only numbers are allowed")
        return _check_size(node.value)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
        return _check_size(_UNARY[type(node.op)](_eval(node.operand)))
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN:
        left = _eval(node.left)
        right = _eval(node.right)
        if isinstance(node.op, ast.Pow):
            if abs(right) > MAX_EXPONENT and abs(left) not in (0, 1):
                raise CalcError(f"exponent too large (limit {MAX_EXPONENT})")
            if isinstance(left, int) and isinstance(right, int) and right > 0 and abs(left) > 1:
                if left.bit_length() * right > MAX_RESULT_BITS + 64:
                    raise CalcError("result too large")
        if isinstance(node.op, ast.Mult) and isinstance(left, int) and isinstance(right, int):
            if left.bit_length() + right.bit_length() > MAX_RESULT_BITS + 1:
                raise CalcError("result too large")
        try:
            value = _BIN[type(node.op)](left, right)
        except ZeroDivisionError as exc:
            raise CalcError("division by zero is undefined") from exc
        except OverflowError as exc:
            raise CalcError("result too large") from exc
        if isinstance(value, complex):
            raise CalcError("result is not a real number")
        return _check_size(value)
    raise CalcError("only + - * / // % ** and parentheses are allowed")


def evaluate(text: str):
    expr = normalize(text)
    if not expr:
        raise CalcError("empty expression")
    if len(expr) > MAX_EXPR_CHARS:
        raise CalcError(f"expression longer than {MAX_EXPR_CHARS} characters")
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise CalcError("not a valid arithmetic expression") from exc
    if sum(1 for _ in ast.walk(tree)) > MAX_NODES:
        raise CalcError("expression too complex")
    return _eval(tree)


def format_number(value) -> str:
    if isinstance(value, float):
        if value.is_integer() and abs(value) < 1e15:
            return str(int(value))
        return f"{value:.10g}"
    return str(value)
