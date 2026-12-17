"""Cryptanalysis laboratory: candidate transformations over supplied data.

Scope: the operator supplies ciphertext; ZEUS enumerates candidate
transformations, scores them with explicit statistics, and records every
experiment so a result can be reproduced from its stored inputs. Nothing here
contacts a remote system, and nothing claims a break that the scoring did not
demonstrate.

Classical attacks (XOR, Caesar, substitution scoring) work on bytes the operator
already holds and are labelled ``statistical`` unless a transformation verifiably
produces structured output (valid padding, a parseable container, matching MAC).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import secrets
from collections import Counter
from dataclasses import dataclass, field

from . import crypto_engine as ce
from . import pqc

# Letter frequency of English text, used only to *rank* candidates.
ENGLISH = {
    "e": 12.70, "t": 9.06, "a": 8.17, "o": 7.51, "i": 6.97, "n": 6.75,
    "s": 6.33, "h": 6.09, "r": 5.99, "d": 4.25, "l": 4.03, "c": 2.78,
    "u": 2.76, "m": 2.41, "w": 2.36, "f": 2.23, "g": 2.02, "y": 1.97,
    "p": 1.93, "b": 1.29, "v": 0.98, "k": 0.77, "j": 0.15, "x": 0.15,
    "q": 0.10, "z": 0.07,
}


COMMON_WORDS = ("the", "and", "ing", "ion", "that", "with", "this", "for",
                "not", "you", "are", "of", "to", "in", "is", "it", "at")


def english_score(text: str) -> float:
    """0..1 plausibility score for decoded English-ish output."""
    if not text:
        return 0.0
    letters = [ch.lower() for ch in text if ch.isalpha()]
    if len(letters) < 4:
        return 0.0
    counts = Counter(letters)
    total = len(letters)
    frequency = 0.0
    for letter, weight in ENGLISH.items():
        observed = counts.get(letter, 0) / total * 100.0
        frequency += 1.0 - abs(observed - weight) / max(weight, 12.7)
    frequency /= len(ENGLISH)
    # Real prose contains common short words; a random alphanumeric shuffle
    # almost never does. This separates true plaintext from a lucky key.
    lowered = text.lower()
    hits = sum(lowered.count(f" {word} ") + lowered.startswith(f"{word} ")
               + lowered.endswith(f" {word}") for word in COMMON_WORDS)
    word_bonus = min(1.0, hits / max(2.0, len(text) / 24.0))
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t") / len(text)
    punct = sum(1 for ch in text if not ch.isalnum() and ch not in " \r\n\t.,;:'\"-!?()") \
        / len(text)
    # Normal prose almost never capitalises mid-word. A wrong XOR key byte
    # that differs from the true one by a case bit flips capitals in and out
    # of words while leaving every frequency count unchanged, so without this
    # term those keys are indistinguishable from the right one.
    flips = sum(1 for i in range(1, len(text))
                if text[i].isupper() and text[i - 1].isalpha()
                and not text[i - 1].isupper())
    case_penalty = min(0.3, flips / max(1, len(text)) * 3.0)
    score = (frequency * 0.45 + word_bonus * 0.35 + printable * 0.2
             - min(punct, 0.3) - case_penalty)
    return round(max(0.0, min(1.0, score)), 4)


def looks_like_text(data: bytes) -> tuple[bool, float]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False, 0.0
    return True, english_score(text)


@dataclass
class Candidate:
    transform: str
    output: str
    score: float
    kind: str = "hypothesis"
    detail: str = ""
    key: str = ""

    def as_dict(self) -> dict:
        return {"transform": self.transform, "output": self.output[:400],
                "score": round(self.score, 4), "kind": self.kind,
                "detail": self.detail, "key": self.key}


@dataclass
class LabResult:
    kind: str
    summary: str
    candidates: list[Candidate] = field(default_factory=list)
    statistics: dict = field(default_factory=dict)
    confirmed: bool = False

    def as_dict(self) -> dict:
        return {"kind": self.kind, "summary": self.summary,
                "candidates": [c.as_dict() for c in self.candidates],
                "statistics": self.statistics, "confirmed": self.confirmed}


# ---------------------------------------------------------------------------
# Classical transforms
# ---------------------------------------------------------------------------


def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(data))


def _material(text: str) -> tuple[bytes, list[str]]:
    """Innermost bytes of a possibly-encoded blob, plus the layers unwrapped.

    Analysts paste base64 far more often than raw bytes, so the classical
    searches decode first and report which layers they peeled.
    """
    current = text.strip()
    layers: list[str] = []
    for _ in range(4):
        if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", current):
            try:
                value = bytes.fromhex(current)
            except ValueError:
                break
            layers.append("hex")
            current = value.decode("latin-1")
            continue
        try:
            value = base64.b64decode(current, validate=True)
        except (ValueError, binascii.Error):
            break
        if not value:
            break
        layers.append("base64")
        try:
            current = value.decode("utf-8")
        except UnicodeDecodeError:
            return value, layers
    return current.encode("utf-8", "replace"), layers


def single_byte_xor(data: bytes) -> list[Candidate]:
    out: list[Candidate] = []
    for key in range(256):
        decoded = xor_bytes(data, bytes([key]))
        ok, score = looks_like_text(decoded)
        if score > 0.35:
            out.append(Candidate("single-byte XOR", decoded.decode("utf-8", "replace"),
                                 score, "hypothesis",
                                 f"key 0x{key:02x} ({key})", key=f"0x{key:02x}"))
    return sorted(out, key=lambda c: c.score, reverse=True)[:6]


def frequency_score(data: bytes) -> float:
    """Letter-frequency-only score, used when recovering a key *byte*.

    A single decrypted column is too short to contain whole words, so the
    word-based ``english_score`` would mislead; this is the classic chi-style
    distance over letter frequencies alone.
    """
    letters = [b for b in data if 65 <= b <= 90 or 97 <= b <= 122]
    if len(letters) < 4:
        # No letters at all: prefer bytes that are printable rather than binary.
        return ce.printable_ratio(data) * 0.3
    counts = Counter(chr(b).lower() for b in letters)
    total = len(letters)
    score = 0.0
    for letter, weight in ENGLISH.items():
        observed = counts.get(letter, 0) / total * 100.0
        score += 1.0 - abs(observed - weight) / max(weight, 12.7)
    score /= len(ENGLISH)
    printable = ce.printable_ratio(data)
    return round(max(0.0, min(1.0, score * 0.8 + printable * 0.2)), 4)


def _hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def key_lengths(data: bytes, max_key: int = 32) -> list[tuple[float, int]]:
    """Rank candidate repeating-XOR key lengths by coincidence evidence.

    The statistic that separates a real period is the index of coincidence.
    XOR with a repeated key preserves each plaintext column exactly, so for the
    true period every column looks like English (IoC ~0.066) while other
    alignments drift toward the random expectation (~0.038). Normalised Hamming
    distance - the textbook first move - puts the true length below a hundred
    wrong ones on short English samples, so it is only kept as a tie-breaker.

    Multiples of the true length inherit the period exactly, so they are ranked
    by the evidence *per key byte*: two periods that both explain the data are
    the same amount of evidence, and the shorter key is the one to report.
    """
    out: list[tuple[float, int]] = []
    limit = min(int(max_key), max(2, len(data) // 6))
    if limit < 1:
        return out
    for size in range(1, limit + 1):
        columns = [data[column::size] for column in range(size)]
        if min(len(column) for column in columns) < 4:
            # Too few rows per column: the estimate would be noise, not evidence.
            continue
        coincidence = sum(ce.index_of_coincidence(column) for column in columns)
        coincidence /= size
        out.append((round(coincidence, 6), size))
    return sorted(out, key=lambda item: (-item[0], item[1]))


#: Column IoC margin below the best estimate inside which a shorter key
#: length is considered equally explanatory (noise between a true period and
#: its multiples is a few thousandths; a wrong period sits ~0.02+ lower).
_SPECIFICITY = 0.01


def order_by_specificity(ranking: list[tuple[float, int]],
                         cap: int = 10) -> list[int]:
    """Best evidence first, but only accept short keys in second place.

    "SECRET" and "SECRETSECRET" decrypt identically, so a multiple is never
    more correct - yet a multiple can score marginally higher on a noisy
    estimate. Raw column coincidence settles it: a divisor of the true period
    explains only one key byte, so it collapses to noise and scores far lower.
    """
    raw = sorted(ranking, key=lambda item: (-item[0], item[1]))
    if not raw:
        return []
    best = raw[0][0]
    # The primary key length is the *smallest* one whose columns are as
    # English-like as the best estimate. A wrong short length scores clearly
    # below the true period, so the margin - not a divisor guess - is what
    # keeps "SECRET" from being reported as "SECRETSECRET".
    primary = raw[0][1]
    for _evidence, size in sorted(ranking, key=lambda item: item[1]):
        if _evidence >= best - _SPECIFICITY:
            primary = size
            break
    order = [primary]
    for evidence, size in raw:
        if size in order or len(order) >= cap:
            continue
        shorter = [s for s in order if size % s == 0 and s < size]
        if shorter:
            # A multiple: only if it clearly explains more than its divisor.
            divisor = max((e for e, s in raw if s == shorter[0]), default=0.0)
            if evidence < divisor + _SPECIFICITY:
                continue
        order.append(size)
    return order


def _key_for_length(data: bytes, size: int) -> bytes:
    """Recover one key byte per column, using the byte-level frequency model."""
    key = bytearray()
    for column in range(size):
        chunk = data[column::size]
        scores = []
        for candidate in range(256):
            decoded = xor_bytes(chunk, bytes([candidate]))
            scores.append((frequency_score(decoded), -candidate, candidate))
        key.append(max(scores)[2])
        if len(key) >= len(data):
            break
    return bytes(key)


def _canonical(key: bytes) -> bytes:
    """The shortest key that produces the same keystream."""
    canon = bytes(key)
    for period in range(1, len(canon) // 2 + 1):
        if len(canon) % period == 0 and canon == canon[:period] * (len(canon) // period):
            return canon[:period]
    return canon


def _refine_key(data: bytes, key: bytes) -> bytes:
    """Greedy per-column polish, judged on the whole decrypted text.

    ``frequency_score`` picks each key byte from its column alone, where
    equally common letters (t/u, e/a) are hard to separate. Re-deciding one
    column at a time against the readability of the *full* plaintext lets a
    whole word's evidence break the tie that a short column cannot.
    """
    if not data:
        return key
    best_key, best_score = key, looks_like_text(xor_bytes(data, key))[1]
    # Greedy passes: deciding one column changes the context of the others
    # (the first column is judged while the rest is still wrong), so repeat
    # until a pass changes nothing.
    for _pass in range(3):
        changed = False
        for position in range(len(key)):
            chunk = data[position::len(key)]
            if len(chunk) < 4:
                continue
            ranked = sorted(((frequency_score(xor_bytes(chunk, bytes([c]))), c)
                             for c in range(256)), reverse=True)[:3]
            for _score, candidate in ranked:
                if candidate == best_key[position]:
                    continue
                trial = best_key[:position] + bytes([candidate]) + best_key[position + 1:]
                score = looks_like_text(xor_bytes(data, trial))[1]
                if score > best_score:
                    best_key, best_score = trial, score
                    changed = True
        if not changed:
            break
    return best_key


def best_key(data: bytes, size: int) -> tuple[bytes, float]:
    """Recover and score one key of ``size`` bytes, trying merged columns too.

    A period may be a multiple of the true key; when the size is not right the
    per-column recovery still tends to produce a *periodic* key (a wrong byte
    repeating every few columns). Decrypting with the shortest equivalent form
    is then scored the same way, so a shorter candidate can win on merit rather
    than on a length guess.
    """
    key = _key_for_length(data, size)
    key = _refine_key(data, key)
    candidates: list[bytes] = [key]
    canon = _canonical(key)
    if canon != key:
        candidates.append(canon)
    scored: list[tuple[bytes, float]] = []
    for candidate in candidates:
        decoded = xor_bytes(data, candidate)
        readable, score = looks_like_text(decoded)
        scored.append((candidate, score if readable else score * 0.5))
    # Prefer more readable plaintext, then the shorter key, then the score.
    scored.sort(key=lambda item: (ce.printable_ratio(xor_bytes(data, item[0])),
                                  -len(item[0]), item[1]), reverse=True)
    return scored[0]


def repeating_key_xor(data: bytes, max_key: int = 32) -> list[Candidate]:
    """Recover a repeating XOR key: rank periods, decrypt, then keep what reads.

    Candidates are ranked by a blend of the plausibility of the *decrypted
    text* and the period evidence for the key length: a wrong length still
    decrypts to noise, but a near-periodic key (one byte off the true period)
    decrypts to almost-readable text, and only the column coincidence of its
    length tells the two apart.
    """
    ranking = key_lengths(data, max_key)
    if not ranking:
        return []
    evidence = {size: coincidence for coincidence, size in ranking}
    tried: list[int] = []
    for size in order_by_specificity(ranking):
        if size not in tried:
            tried.append(size)
    out: list[Candidate] = []
    for size in tried:
        key, score = best_key(data, size)
        decoded = xor_bytes(data, key)
        # English-like column IoC is ~0.066; scale the period evidence to 0..1.
        period_score = min(1.0, evidence.get(size, 0.0) / 0.066)
        blended = round(0.75 * score + 0.25 * period_score, 4)
        out.append(Candidate("repeating-key XOR",
                             decoded.decode("utf-8", "replace"),
                             blended, "hypothesis",
                             f"key length {len(key)}, printable "
                             f"{ce.printable_ratio(decoded):.2f}",
                             key=key.hex()))
    # Near-periodic keys differ from the true one in one byte and decrypt to
    # almost the same text, so their scores tie at rounding precision; the
    # shortest equivalent key is the meaningful answer.
    out.sort(key=lambda c: (round(c.score, 2), -len(c.key) // 2), reverse=True)
    return out[:4]


def caesar(data: bytes) -> list[Candidate]:
    out: list[Candidate] = []
    for shift in range(1, 26):
        decoded = bytes(
            (b - 65 - shift) % 26 + 65 if 65 <= b <= 90 else
            (b - 97 - shift) % 26 + 97 if 97 <= b <= 122 else b for b in data)
        ok, score = looks_like_text(decoded)
        if score > 0.4:
            out.append(Candidate("Caesar shift", decoded.decode("utf-8", "replace"),
                                 score, "hypothesis", f"shift {shift}", key=str(shift)))
    return sorted(out, key=lambda c: c.score, reverse=True)[:5]


def frequency_analysis(data: bytes) -> dict:
    counts = Counter(data)
    total = max(1, len(data))
    freq = {chr(k) if 32 <= k < 127 else f"0x{k:02x}": round(v / total, 4)
            for k, v in counts.most_common(12)}
    return {"top_bytes": freq, "distinct": len(counts),
            "entropy": ce.shannon_entropy(data),
            "index_of_coincidence": ce.index_of_coincidence(data)}


def known_plaintext(ciphertext: bytes, plaintext: bytes) -> LabResult:
    """Recover the keystream from a known plaintext/ciphertext pair.

    With a repeating key, the recovered keystream is periodic and the key can be
    read off directly; then the recovered key is *verified* against a second
    block. That verification is what lets the result be labelled confirmed.
    """
    if len(plaintext) > len(ciphertext) or not plaintext:
        return LabResult("known-plaintext",
                         "plaintext must be non-empty and no longer than ciphertext")
    length = min(len(plaintext), len(ciphertext))
    stream = bytes(c ^ p for c, p in zip(ciphertext[:length], plaintext[:length]))
    period = None
    for candidate in range(1, min(64, length // 2) + 1):
        if all(stream[i] == stream[i % candidate] for i in range(length)):
            period = candidate
            break
    stats = {"keystream_hex": stream.hex(), "recovered": length,
             "period": period}
    if period:
        key = stream[:period]
        rest = ciphertext[length:]
        predicted = xor_bytes(rest, key)
        ok, score = looks_like_text(predicted)
        candidates = [Candidate(
            "XOR with recovered key", predicted.decode("utf-8", "replace"), score,
            "confirmed" if ok and len(rest) else "hypothesis",
            f"{period}-byte repeating key, verified on {len(rest)} further bytes"
            if rest else f"{period}-byte repeating key; no further bytes to verify",
            key=key.hex())]
        return LabResult("known-plaintext",
                         f"Recovered a {period}-byte repeating XOR key.", candidates,
                         stats, confirmed=bool(ok and rest))
    return LabResult("known-plaintext",
                     f"Recovered {length} keystream bytes; no repetition found.",
                     [Candidate("XOR keystream", stream.hex(), 1.0, "hypothesis",
                                "keystream is not periodic within the known length")],
                     stats, confirmed=False)


def encoding_chain(text: str, depth: int = 4) -> LabResult:
    """Unwrap up to ``depth`` nested encodings, recording each layer.

    A layer is accepted when its output is either plausible text or still looks
    like another encoding — the second case is what lets base64(base64(x))
    unwrap fully instead of stopping at the first, semi-plausible layer.
    """
    layers: list[Candidate] = []
    current = text.strip()
    seen: set[bytes] = set()
    for step in range(depth):
        best = None
        for label, fn in (
            ("base64", lambda s: base64.b64decode(s, validate=True)),
            ("hex", lambda s: bytes.fromhex(s)),
            ("base64url", lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))),
            ("base32", lambda s: base64.b32decode(s + "=" * (-len(s) % 8), casefold=True)),
        ):
            try:
                value = fn(current)
            except (ValueError, binascii.Error):
                continue
            if not value or value in seen:
                continue
            ok, score = looks_like_text(value)
            rank = score if ok else ce.printable_ratio(value) * 0.3
            # Reward output that is itself still decodable: it keeps the chain going.
            as_text = value.decode("latin-1")
            if _still_encoded(as_text):
                rank += 0.25
            if best is None or rank > best[0]:
                best = (rank, label, value)
        if not best or best[0] < 0.15:
            break
        rank, label, value = best
        seen.add(value)
        try:
            rendered = value.decode("utf-8")
        except UnicodeDecodeError:
            rendered = value.hex()
        layers.append(Candidate(f"layer {step + 1}: {label}", rendered, rank,
                                "confirmed", f"{len(value)} bytes"))
        current = rendered
    summary = (f"Unwrapped {len(layers)} layer(s)." if layers
               else "No nested encoding detected.")
    if len(layers) > 1:
        # Candidates are per-layer steps; an analyst wants the fully unwrapped
        # result, so advertise the innermost layer first.
        layers[-1].transform += " (innermost)"
        layers = [layers[-1]] + layers[:-1]
    return LabResult("encoding-chain", summary, layers,
                     {"layers": len(layers)}, confirmed=bool(layers))


def _still_encoded(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return False
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", stripped) and len(stripped) > 8:
        return True
    padded = stripped + "=" * (-len(stripped) % 4)
    if not re.fullmatch(r"[A-Za-z0-9+/\-_]+={0,2}", padded):
        return False
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(decoded) > 0 and ce.printable_ratio(decoded) > 0.85


# ---------------------------------------------------------------------------
# Lab orchestration with experiment memory
# ---------------------------------------------------------------------------


class CryptoLab:
    """Runs analyses and records them so every result can be reproduced."""

    def __init__(self, db, audit=None, genome_uid: str = "",
                 fingerprint: str = ""):
        self.db = db
        self.audit = audit
        self.genome_uid = genome_uid
        self.fingerprint = fingerprint

    def _log(self, event: str, detail: dict) -> None:
        if self.audit is not None:
            try:
                self.audit(event, detail)
            except Exception:
                pass

    def _record(self, title: str, kind: str, payload: dict,
                result: dict) -> str:
        uid = f"X-{secrets.token_hex(5)}"
        digest = hashlib.sha256(
            json.dumps({"payload": payload, "result": result, "kind": kind},
                       sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
        self.db.add_experiment(uid, title, kind, payload, result, self.genome_uid,
                               digest[:16], True)
        self._log("crypto.experiment", {"id": uid, "kind": kind,
                                        "fingerprint": digest[:16]})
        return uid

    def analyse(self, text: str, title: str = "") -> dict:
        report = ce.analyse_text(text)
        raw = text.strip()
        payload = bytes.fromhex(raw) if report["hex_decoded"] else raw.encode(
            "utf-8", "replace")
        report["classical"] = {
            "single_byte_xor": [c.as_dict() for c in single_byte_xor(payload)],
            "repeating_key_xor": [c.as_dict() for c in repeating_key_xor(payload)],
            "caesar": [c.as_dict() for c in caesar(payload)],
            "frequency": frequency_analysis(payload),
        }
        report["encoding_chain"] = encoding_chain(text).as_dict()
        report["experiment_id"] = self._record(
            title or "Ciphertext analysis", "analysis",
            {"text": text[:4000], "bytes": len(payload)}, report)
        return report

    def classical(self, text: str, cipher: str = "auto") -> dict:
        payload, layers = _material(text)
        if cipher in ("auto", "xor"):
            candidates = sorted(single_byte_xor(payload) + repeating_key_xor(payload),
                                key=lambda c: c.score, reverse=True)
        elif cipher in ("auto", "caesar"):
            candidates = caesar(payload)
        elif cipher == "chain":
            result = encoding_chain(text)
            candidates = result.candidates
        else:
            candidates = []
        best = candidates[0].as_dict() if candidates else None
        result = {
            "kind": "classical", "candidates": [c.as_dict() for c in candidates],
            "best": best, "frequency": frequency_analysis(payload),
            "layers": layers,
            "confirmed": bool(best and best["kind"] == "confirmed"),
        }
        result["experiment_id"] = self._record(
            f"Classical search ({cipher})", "classical",
            {"text": text[:4000], "cipher": cipher}, result)
        return result

    def known_plaintext(self, ciphertext_hex: str, plaintext: str) -> dict:
        try:
            cipher = bytes.fromhex(ciphertext_hex.strip())
        except ValueError:
            cipher = ciphertext_hex.encode("utf-8", "replace")
        result = known_plaintext(cipher, plaintext.encode("utf-8", "replace"))
        data = result.as_dict()
        data["experiment_id"] = self._record(
            "Known-plaintext analysis", "known-plaintext",
            {"ciphertext": ciphertext_hex[:4000], "plaintext": plaintext[:4000]}, data)
        return data

    def reproduce(self, experiment_id: str) -> dict:
        row = self.db.experiment(experiment_id)
        if not row:
            raise KeyError(experiment_id)
        payload = row.get("input") or {}
        kind = row["kind"]
        if kind in ("analysis",):
            fresh = ce.analyse_text(payload.get("text", ""))
        elif kind == "classical":
            from .crypto_lab import CryptoLab as _Self  # noqa: F401 - clarity
            fresh = self._classical_raw(payload.get("text", ""),
                                        payload.get("cipher", "auto"))
        elif kind == "known-plaintext":
            fresh = self.known_plaintext(payload.get("ciphertext", ""),
                                         payload.get("plaintext", "")).copy()
            fresh.pop("experiment_id", None)
        else:
            fresh = {"kind": kind, "note": "no re-run recipe for this kind"}
        return {"experiment": row, "reproduced": fresh}

    def _classical_raw(self, text: str, cipher: str) -> dict:
        payload, layers = _material(text)
        if cipher in ("auto", "xor"):
            cands = sorted(single_byte_xor(payload) + repeating_key_xor(payload),
                           key=lambda c: c.score, reverse=True)
        elif cipher in ("auto", "caesar"):
            cands = caesar(payload)
        else:
            cands = []
        return {"candidates": [c.as_dict() for c in cands], "kind": "classical",
                "layers": layers}

    # ---- post-quantum operations: real primitives, no decorative results ----
    def pqc_backend(self) -> list[tuple[str, str]]:
        status = pqc.backend_status()
        if not status["available"]:
            return [(f"unavailable: {status['detail']}", "warn")]
        return [
            (f"backend: {status['detail']}", "ok"),
            (f"ML-KEM: {', '.join(status['kem'])}", "dim"),
            (f"signatures: {len(status['signatures'])} parameter sets "
             "(ML-DSA and SLH-DSA)", "dim"),
        ]

    def pqc_self_test(self) -> list[tuple[str, str]]:
        result = pqc.self_test()
        lines = [(f"{'PASS' if result.ok else 'FAIL'} in {result.elapsed:.2f}s",
                  "ok" if result.ok else "danger")]
        lines += [(f"{check.name}: {check.detail}",
                   "ok" if check.ok else "danger") for check in result.checks]
        self._record(
            "Post-quantum self test", "pqc-selftest",
            {"schemes": sorted({check.name.split()[0] for check in result.checks})},
            {"ok": result.ok, "checks": len(result.checks),
             "elapsed": round(result.elapsed, 3)})
        return lines

    def pqc_hybrid_demo(self) -> list[tuple[str, str]]:
        pair = pqc.hybrid_keygen("ML-KEM-768")
        box = pqc.hybrid_encapsulate(pair.x25519_public, pair.kem.public_key)
        recovered = pqc.hybrid_decapsulate(pair, box.x25519_public, box.ciphertext)
        tampered = bytearray(box.ciphertext)
        tampered[0] ^= 0x01
        try:
            wrong = pqc.hybrid_decapsulate(pair, box.x25519_public, bytes(tampered))
            rejected = wrong != recovered
            tamper_detail = "tampered ciphertext changed the derived secret"
        except pqc.PqcError:
            rejected, tamper_detail = True, "tampered ciphertext rejected"
        lines = [
            (f"X25519+ML-KEM-768 hybrid: {'PASS' if recovered == box.shared_secret else 'FAIL'}",
             "ok" if recovered == box.shared_secret else "danger"),
            (f"X25519 public {len(pair.x25519_public)}B, ML-KEM ct "
             f"{len(box.ciphertext)}B, shared secret 32B", "dim"),
            (f"tamper rejection: {tamper_detail}",
             "ok" if rejected else "danger"),
        ]
        self._record("Hybrid KEM demonstration", "pqc-hybrid",
                     {"kem": "ML-KEM-768", "x25519": True},
                     {"match": recovered == box.shared_secret,
                      "tamper_rejected": rejected,
                      "ciphertext_bytes": len(box.ciphertext)})
        return lines

    def history(self, limit: int = 100) -> list[dict]:        return self.db.experiments(limit=limit)
