"""Exact arithmetic, unit conversion, and date arithmetic using Python itself."""

from __future__ import annotations

import ast
import operator
import re
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, localcontext
from fractions import Fraction
from typing import Any, Callable

_BIN: dict[type[ast.operator], Callable[[Decimal, Decimal], Decimal]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}

# Canonical unit -> (dimension, factor to base unit). Temperature handled separately.
_UNITS: dict[str, tuple[str, Decimal]] = {}


def _add(names: tuple[str, ...], dim: str, factor: str) -> None:
    for name in names:
        _UNITS[name] = (dim, Decimal(factor))


_add(("mm", "millimeter", "millimeters"), "length", "0.001")
_add(("cm", "centimeter", "centimeters"), "length", "0.01")
_add(("m", "meter", "meters"), "length", "1")
_add(("km", "kilometer", "kilometers"), "length", "1000")
_add(("in", "inch", "inches"), "length", "0.0254")
_add(("ft", "foot", "feet"), "length", "0.3048")
_add(("yd", "yard", "yards"), "length", "0.9144")
_add(("mi", "mile", "miles"), "length", "1609.344")
_add(("mg",), "mass", "0.001")
_add(("g", "gram", "grams"), "mass", "1")
_add(("kg", "kilogram", "kilograms"), "mass", "1000")
_add(("oz", "ounce", "ounces"), "mass", "28.349523125")
_add(("lb", "lbs", "pound", "pounds"), "mass", "453.59237")
_add(("ml", "milliliter", "milliliters"), "volume", "0.001")
_add(("l", "liter", "liters", "litre", "litres"), "volume", "1")
_add(("gal", "gallon", "gallons"), "volume", "3.785411784")
_add(("ms",), "time", "0.001")
_add(("s", "sec", "second", "seconds"), "time", "1")
_add(("min", "minute", "minutes"), "time", "60")
_add(("h", "hr", "hour", "hours"), "time", "3600")
_add(("day", "days"), "time", "86400")
_add(("b", "byte", "bytes"), "data", "1")
_add(("kb",), "data", "1000")
_add(("mb",), "data", "1000000")
_add(("gb",), "data", "1000000000")
_add(("tb",), "data", "1000000000000")
_add(("kib",), "data", "1024")
_add(("mib",), "data", "1048576")
_add(("gib",), "data", "1073741824")
_add(("tib",), "data", "1099511627776")
_add(("m/s", "mps"), "speed", "1")
_add(("km/h", "kph", "kmh"), "speed", "0.2777777777777777777777777778")
_add(("mph",), "speed", "0.44704")
_TEMP = {"c", "f", "k", "celsius", "fahrenheit", "kelvin"}


class MathError(ValueError):
    pass


def _decimal(value: Any) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (int, float, str, Decimal)):
        raise MathError("Not a number.")
    try:
        return Decimal(str(value))
    except InvalidOperation as exc:
        raise MathError("Not a number.") from exc


def _eval(node: ast.AST) -> Decimal:
    if isinstance(node, ast.Expression):
        return _eval(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return Decimal(str(node.value))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        value = _eval(node.operand)
        return value if isinstance(node.op, ast.UAdd) else -value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
        base = _eval(node.left)
        exp = _eval(node.right)
        if exp != exp.to_integral_value() or abs(exp) > 1000:
            raise MathError("Exponent must be an integer between -1000 and 1000.")
        return base ** int(exp)
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN:
        left = _eval(node.left)
        right = _eval(node.right)
        try:
            return _BIN[type(node.op)](left, right)
        except (InvalidOperation, ZeroDivisionError) as exc:
            raise MathError(str(exc) or "Arithmetic error.") from exc
    raise MathError(f"Unsupported expression: {type(node).__name__}")


def exact_arithmetic(expression: str) -> dict[str, Any]:
    expr = (expression or "").strip()
    if not expr or len(expr) > 400:
        raise MathError("Expression must be 1..400 characters.")
    with localcontext() as ctx:
        ctx.prec = 50
        tree = ast.parse(expr, mode="eval")
        value = _eval(tree)
    fraction = Fraction(value)
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return {
        "expression": expr,
        "result": text,
        "fraction": f"{fraction.numerator}/{fraction.denominator}",
    }


def _norm_unit(unit: str) -> str:
    return unit.strip().lower().replace("°", "")


def _to_celsius(value: Decimal, unit: str) -> Decimal:
    if unit in ("c", "celsius"):
        return value
    if unit in ("f", "fahrenheit"):
        return (value - Decimal(32)) * Decimal(5) / Decimal(9)
    if unit in ("k", "kelvin"):
        return value - Decimal("273.15")
    raise MathError(f"Unknown temperature unit: {unit}")


def _from_celsius(value: Decimal, unit: str) -> Decimal:
    if unit in ("c", "celsius"):
        return value
    if unit in ("f", "fahrenheit"):
        return value * Decimal(9) / Decimal(5) + Decimal(32)
    if unit in ("k", "kelvin"):
        return value + Decimal("273.15")
    raise MathError(f"Unknown temperature unit: {unit}")


def convert_units(value: str | int | float, source: str, target: str) -> dict[str, Any]:
    amount = _decimal(value)
    src = _norm_unit(source)
    dst = _norm_unit(target)
    with localcontext() as ctx:
        ctx.prec = 50
        if src in _TEMP or dst in _TEMP:
            if src not in _TEMP or dst not in _TEMP:
                raise MathError("Temperature units can only convert to other temperature units.")
            result = _from_celsius(_to_celsius(amount, src), dst)
        else:
            if src not in _UNITS or dst not in _UNITS:
                raise MathError(f"Unknown unit: {source if src not in _UNITS else target}")
            dim_a, factor_a = _UNITS[src]
            dim_b, factor_b = _UNITS[dst]
            if dim_a != dim_b:
                raise MathError(f"Cannot convert {dim_a} to {dim_b}.")
            result = amount * factor_a / factor_b
    text = format(result, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return {"value": str(amount), "from": source, "to": target, "result": text}


def _parse_date(text: str) -> date:
    try:
        return date.fromisoformat(text.strip())
    except ValueError as exc:
        raise MathError(f"Invalid date: {text}") from exc


_WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def date_math(query: str) -> dict[str, Any]:
    text = " ".join((query or "").split())
    m = re.fullmatch(r"(?i)days between (\d{4}-\d{2}-\d{2}) and (\d{4}-\d{2}-\d{2})", text)
    if m:
        a = _parse_date(m.group(1))
        b = _parse_date(m.group(2))
        return {"days": (b - a).days, "from": a.isoformat(), "to": b.isoformat()}
    m = re.fullmatch(r"(?i)(\d{4}-\d{2}-\d{2})\s*([+-])\s*(\d+)\s*(days?|weeks?)", text)
    if m:
        start = _parse_date(m.group(1))
        n = int(m.group(3))
        if m.group(4).lower().startswith("week"):
            n *= 7
        if m.group(2) == "-":
            n = -n
        result = start + timedelta(days=n)
        return {"date": result.isoformat(), "weekday": _WEEKDAYS[result.weekday()]}
    m = re.fullmatch(r"(?i)weekday(?: of)? (\d{4}-\d{2}-\d{2})", text)
    if m:
        d = _parse_date(m.group(1))
        return {"date": d.isoformat(), "weekday": _WEEKDAYS[d.weekday()]}
    raise MathError("Unrecognized date query.")


_CONVERT_RE = re.compile(
    r"(?i)^(?:convert\s+)?(-?\d+(?:\.\d+)?)\s*([a-zA-Z°/]+)\s+(?:to|in)\s+([a-zA-Z°/]+)$"
)


def evaluate(query: str) -> dict[str, Any]:
    text = (query or "").strip()
    if not text:
        raise MathError("Empty query.")
    m = _CONVERT_RE.match(text)
    if m:
        return convert_units(m.group(1), m.group(2), m.group(3))
    if re.search(r"(?i)\b(days between|weekday)\b", text) or re.search(r"\d{4}-\d{2}-\d{2}\s*[+-]", text):
        return date_math(text)
    return exact_arithmetic(text)
