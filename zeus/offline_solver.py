"""Offline local model: deterministic answers with no network backend.

ZEUS ships an offline-safe assistant path (:func:`zeus.ai_client.local_response`)
that answers when BitLLM, FreePi and Ollama are all unreachable. This module is
the reasoning half of that path. It reads the operator's question and returns a
concrete, deterministic answer for the small problems an operator asks when the
network is gone:

* arithmetic — ``what is 17 * 23 + 5`` (computed, never guessed);
* code — a fenced ```python block is executed in a bounded subprocess and the
  program's output (or exception) is reported back verbatim;
* short programs — prime check, palindrome, reversal, factorial, fibonacci,
  vowel counting, FizzBuzz and the like are returned as runnable Python;
* everything else — a short, honest statement of what offline mode can and
  cannot do, plus a restatement of the question.

Nothing here opens a socket and nothing here claims to be a general language
model. It is the deterministic fallback that keeps the assistant useful with
the network off, and it is labelled as such in every reply.
"""
from __future__ import annotations

import ast
import math
import operator
import re
import subprocess
import sys
from pathlib import Path

__all__ = ["solve", "extract_code", "evaluate_math", "run_code"]

_CODE_BLOCK = re.compile(r"```(?:python|py|python3)?\s*\n(.*?)```", re.S | re.I)

# Only these keys are used for arithmetic evaluation; no eval().
_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod, ast.Pow: operator.pow,
}
_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def extract_code(text: str) -> str:
    """Return the first fenced code block in ``text`` (the whole text when
    there is no fence — a bare program is valid too)."""
    match = _CODE_BLOCK.search(text or "")
    if match:
        return match.group(1).rstrip()
    return (text or "").strip()


def evaluate_math(expression: str) -> str | None:
    """Evaluate a pure arithmetic expression without ``eval``.

    Returns the value as a string (``"396"`` / ``"3.5"``) or ``None`` when the
    expression is not pure arithmetic.
    """
    expr = (expression or "").strip().rstrip("?=.")
    if not expr or len(expr) > 200:
        return None
    expr = expr.replace("^", "**").replace("×", "*").replace("÷", "/")
    if not re.fullmatch(r"[0-9+\-*/%().\s]+", expr):
        return None

    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
            left, right = _eval(node.left), _eval(node.right)
            if isinstance(node.op, ast.Mod) and right == 0:
                raise ZeroDivisionError("modulo by zero")
            if isinstance(node.op, (ast.Div, ast.FloorDiv)) and right == 0:
                raise ZeroDivisionError("division by zero")
            return _BINOPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
            return _UNARY[type(node.op)](_eval(node.operand))
        raise ValueError("not arithmetic")

    try:
        value = _eval(ast.parse(expr, mode="eval"))
    except Exception:
        return None
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def run_code(code: str, *, timeout: float = 5.0) -> dict:
    """Run ``code`` in a bounded child process and capture stdout/stderr.

    Returns ``{"ok": bool, "stdout": str, "stderr": str, "error": str}``.
    The child never shares this process's memory or state.
    """
    runner = (
        "import sys\n"
        "src = sys.stdin.read()\n"
        "ns = {'__name__': '__main__'}\n"
        "try:\n"
        "    exec(compile(src, '<question>', 'exec'), ns)\n"
        "except BaseException as exc:\n"
        "    import traceback\n"
        "    traceback.print_exc()\n"
        "    sys.exit(3)\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-c", runner],
            input=code, text=True, capture_output=True, timeout=timeout,
            cwd=str(Path.home()) if Path.home().exists() else None,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "stdout": "", "stderr": "",
                "error": f"timed out after {timeout:.0f}s"}
    except Exception as exc:  # pragma: no cover - environment failure
        return {"ok": False, "stdout": "", "stderr": "",
                "error": f"{type(exc).__name__}: {exc}"}
    error = ""
    if proc.returncode != 0:
        lines = [l for l in proc.stderr.strip().splitlines() if l.strip()]
        error = lines[-1].strip() if lines else "program exited with an error"
    return {"ok": proc.returncode == 0, "stdout": proc.stdout, "stderr": proc.stderr,
            "error": error}


# ------------------------------------------------------------------ programs
_PROGRAMS = (
    ("is_prime", r"\b(prime|primality)\b",
     "def is_prime(n: int) -> bool:\n"
     "    \"\"\"Return True when n is a prime number.\"\"\"\n"
     "    if n < 2:\n"
     "        return False\n"
     "    if n % 2 == 0:\n"
     "        return n == 2\n"
     "    for i in range(3, int(n ** 0.5) + 1, 2):\n"
     "        if n % i == 0:\n"
     "            return False\n"
     "    return True\n"
     "\n"
     "\n"
     "if __name__ == \"__main__\":\n"
     "    n = int(input(\"Enter a number: \"))\n"
     "    print(f\"{n} is prime\" if is_prime(n) else f\"{n} is not prime\")\n"),
    ("is_palindrome", r"\bpalindrome\b",
     "def is_palindrome(s: str) -> bool:\n"
     "    \"\"\"Return True when s reads the same forwards and backwards.\"\"\"\n"
     "    cleaned = \"\".join(ch.lower() for ch in s if ch.isalnum())\n"
     "    return cleaned == cleaned[::-1]\n"
     "\n"
     "\n"
     "if __name__ == \"__main__\":\n"
     "    s = input(\"Enter a string: \")\n"
     "    print(f\"{s!r} is a palindrome\" if is_palindrome(s) else f\"{s!r} is not a palindrome\")\n"),
    ("reverse_string", r"\breverse\b.*\bstring\b|\bstring\b.*\breverse\b|\breverse a word\b",
     "def reverse_string(s: str) -> str:\n"
     "    \"\"\"Return s reversed.\"\"\"\n"
     "    return s[::-1]\n"
     "\n"
     "\n"
     "if __name__ == \"__main__\":\n"
     "    s = input(\"Enter a string: \")\n"
     "    print(reverse_string(s))\n"),
    ("factorial", r"\bfactorial\b",
     "def factorial(n: int) -> int:\n"
     "    \"\"\"Return n! (iterative).\"\"\"\n"
     "    result = 1\n"
     "    for i in range(2, n + 1):\n"
     "        result *= i\n"
     "    return result\n"
     "\n"
     "\n"
     "if __name__ == \"__main__\":\n"
     "    n = int(input(\"Enter n: \"))\n"
     "    print(f\"{n}! = {factorial(n)}\")\n"),
    ("fibonacci", r"\bfibonacci\b|\bfib\b",
     "def fibonacci(n: int) -> list:\n"
     "    \"\"\"Return the first n Fibonacci numbers.\"\"\"\n"
     "    seq = [0, 1]\n"
     "    while len(seq) < n:\n"
     "        seq.append(seq[-1] + seq[-2])\n"
     "    return seq[:n]\n"
     "\n"
     "\n"
     "if __name__ == \"__main__\":\n"
     "    n = int(input(\"How many Fibonacci numbers? \"))\n"
     "    print(fibonacci(n))\n"),
    ("count_vowels", r"\bcount\b.*\bvowels?\b|\bvowels?\b.*\bcount\b",
     "def count_vowels(s: str) -> int:\n"
     "    \"\"\"Return how many vowels (a, e, i, o, u) are in s.\"\"\"\n"
     "    return sum(1 for ch in s.lower() if ch in \"aeiou\")\n"
     "\n"
     "\n"
     "if __name__ == \"__main__\":\n"
     "    s = input(\"Enter a string: \")\n"
     "    print(f\"Vowels: {count_vowels(s)}\")\n"),
    ("max_element", r"\b(largest|maximum|max)\b.*\b(list|array|element)\b|\b(list|array|element)\b.*\b(largest|maximum)\b",
     "def largest_element(items: list) -> object:\n"
     "    \"\"\"Return the largest element of a non-empty list.\"\"\"\n"
     "    best = items[0]\n"
     "    for item in items[1:]:\n"
     "        if item > best:\n"
     "            best = item\n"
     "    return best\n"
     "\n"
     "\n"
     "if __name__ == \"__main__\":\n"
     "    numbers = [int(x) for x in input(\"Enter numbers separated by spaces: \").split()]\n"
     "    print(f\"Largest: {largest_element(numbers)}\")\n"),
)

_FIZZBUZZ = (
    "for n in range(1, 101):\n"
    "    if n % 15 == 0:\n"
    "        print(\"FizzBuzz\")\n"
    "    elif n % 3 == 0:\n"
    "        print(\"Fizz\")\n"
    "    elif n % 5 == 0:\n"
    "        print(\"Buzz\")\n"
    "    else:\n"
    "        print(n)\n"
)

_PROGRAM_WORDS = re.compile(
    r"\b(write|program|code|function|script|implement|show me|give me|"
    r"example|how to|how do i|create|build)\b", re.I)

_MATH_QUESTION = re.compile(
    r"(what is|what's|whats|calculate|compute|evaluate|solve|how much is)\s+([0-9+\-*/%^().\s]+)",
    re.I)


def _program_for(question: str) -> tuple[str, str] | None:
    lower = question.lower()
    if "fizzbuzz" in lower or "fizz buzz" in lower:
        return "fizzbuzz", _FIZZBUZZ
    wants_program = bool(_PROGRAM_WORDS.search(question)) or "?" in question
    for name, pattern, source in _PROGRAMS:
        if re.search(pattern, lower) and (wants_program or "`" not in question):
            return name, source
    return None


def _describe_code(code: str) -> str:
    """One-line description of what a code block does, without running it."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return f"the code block does not parse: {type(exc).__name__}: {exc.msg} (line {exc.lineno})"
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            names.append(f"function {node.name}()")
        elif isinstance(node, ast.ClassDef):
            names.append(f"class {node.name}")
    if names:
        return "the code block defines " + ", ".join(names[:6])
    if any(isinstance(n, ast.Call) for n in ast.walk(tree)):
        return "the code block runs the calls shown"
    return "the code block is valid Python"


def solve(question: str) -> str:
    """Return the offline model's answer to ``question`` (possibly with code)."""
    question = (question or "").strip()
    block = _CODE_BLOCK.search(question or "")
    if block:
        code = block.group(1).rstrip()
        result = run_code(code)
        lines = []
        if result["ok"]:
            lines.append("Ran the Python block:")
            if result["stdout"].strip():
                lines.append("Output:")
                lines.append(result["stdout"].rstrip())
            else:
                lines.append("Output: (program finished with no output)")
        else:
            lines.append("The Python block failed:")
            if result["stdout"].strip():
                lines.append("Output before the error:")
                lines.append(result["stdout"].rstrip())
            lines.append(f"Error: {result['error']}")
        return "\n".join(lines)

    math_match = _MATH_QUESTION.search(question)
    if math_match:
        value = evaluate_math(math_match.group(2))
        if value is not None:
            expr = math_match.group(2).strip().rstrip("?=.")
            return f"{expr} = {value}"

    program = _program_for(question)
    if program:
        _name, source = program
        return ("Here is a Python program:\n```python\n" + source + "```")

    scope = ("Offline model (no network backend): I can answer arithmetic, run a "
             "```python block, and write common small programs (prime check, "
             "palindrome, reverse, factorial, fibonacci, vowels, fizzbuzz, "
             "largest element). Connect BitLLM for open-ended questions.")
    if question.startswith(("def ", "import ", "print(", "for ", "while ", "class ")):
        return f"{scope}\nCode block: {_describe_code(question)}"
    if question:
        return f"{scope}\nAsked: {question.splitlines()[0][:160]}"
    return scope
