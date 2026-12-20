"""Offline model: deterministic local synthesis for small programming problems.

When no BitLLM / FreePi / Ollama backend is reachable, ZEUS's assistant used to
answer only "model backend unavailable". These tests pin an offline local model
that reads the question (including any ```python code block in it) and returns
a concrete answer: a fixed program, a computed result, or an explanation of a
code block. They also pin that the offline model is deterministic and that it
never takes over when a real backend answers.
"""
from __future__ import annotations

import pytest

from zeus import ai_client
from zeus import offline_solver as solver


# ------------------------------------------------------------------ arithmetic
def test_arithmetic_question_is_computed_exactly():
    out = solver.solve("what is 17 * 23 + 5?")
    assert "396" in out
    assert "17 * 23 + 5" in out or "396" in out


def test_arithmetic_with_code_block_evaluates_the_expression():
    out = solver.solve("calculate\n```python\nprint(1234 * 5678)\n```")
    assert "7006652" in out


def test_a_python_block_runs_and_its_output_is_returned():
    out = solver.solve(
        "run this and tell me what it prints\n```python\n"
        "total = sum(i * i for i in range(1, 11))\n"
        "print('sum of squares', total)\n```")
    assert "sum of squares 385" in out


def test_a_buggy_block_is_explained_not_crashed():
    out = solver.solve("why does this fail\n```python\nprint(undefined_name)\n```")
    assert "NameError" in out
    assert "undefined_name" in out


def test_a_failing_loop_prints_partial_output_and_the_error():
    out = solver.solve(
        "```python\nfor i in range(5):\n    print(i)\n    if i == 2:\n        x = 1 / 0\n```")
    assert "ZeroDivisionError" in out
    assert "0\n1\n2" in out


# ------------------------------------------------------------------ programs
@pytest.mark.parametrize("words,expected", [
    ("check if a number is prime", "def is_prime"),
    ("write a program to check if a string is a palindrome", "def is_palindrome"),
    ("reverse a string", "def reverse_string"),
    ("find the factorial of a number", "def factorial"),
    ("generate fibonacci numbers", "def fibonacci"),
    ("count vowels in a string", "def count_vowels"),
    ("print the largest element in a list", None),
    ("fizzbuzz", "FizzBuzz"),
])
def test_program_requests_return_runnable_code(words, expected):
    out = solver.solve(words)
    assert "```python" in out, out
    code = solver.extract_code(out)
    assert code and compile(code, "<offline>", "exec") is not None
    if expected:
        assert expected in out


def test_the_returned_program_for_primes_actually_works():
    out = solver.solve("write a program that checks if a number is prime")
    code = solver.extract_code(out)
    ns: dict = {}
    exec(code, ns)  # noqa: S102 - executing the offline model's own output
    fn = ns.get("is_prime")
    assert callable(fn)
    assert [n for n in range(2, 20) if fn(n)] == [2, 3, 5, 7, 11, 13, 17, 19]


def test_fizzbuzz_style_request_is_runnable():
    out = solver.solve("show me fizzbuzz in python")
    code = solver.extract_code(out)
    assert "FizzBuzz" in code
    result = solver.run_code(code.replace("range(1, 101)", "range(1, 16)"))
    assert result["ok"], result["error"]
    lines = result["stdout"].split()
    assert lines[2] == "Fizz" and lines[4] == "Buzz" and lines[14] == "FizzBuzz"


# ------------------------------------------------------------------ deterministic
def test_offline_answer_is_deterministic_and_labelled():
    a = ai_client.local_response("what is 6 * 7?")
    b = ai_client.local_response("what is 6 * 7?")
    assert a == b
    assert "Offline local analysis" in a
    assert "42" in a


def test_offline_model_section_is_inside_local_response():
    out = ai_client.local_response("write a program to check if a number is prime")
    assert "def is_prime" in out


def test_plain_question_still_gets_an_answer_heading():
    out = solver.solve("hello there, who are you?")
    assert out.strip()
    assert "ZEUS" in out or "offline" in out.lower()
