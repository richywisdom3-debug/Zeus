"""Procedural interface tones.

Waveforms are synthesised on first use and cached as small WAV files, so the
application ships no third-party audio assets. Categories are independent:
muting interface ticks leaves alert tones audible, and vice versa.
"""
from __future__ import annotations

import math
import struct
import wave
from pathlib import Path

from PySide6.QtCore import QObject, QUrl

try:
    from PySide6.QtMultimedia import QSoundEffect
    HAVE_AUDIO = True
except Exception:  # pragma: no cover - headless or stripped builds
    QSoundEffect = None
    HAVE_AUDIO = False

SAMPLE_RATE = 22050

# name: (duration seconds, [(start_hz, end_hz, weight)], peak gain, category)
TONES: dict[str, tuple[float, list[tuple[float, float, float]], float, str]] = {
    "boot":       (0.70, [(110, 220, 0.5), (220, 440, 0.3), (330, 660, 0.2)], 0.30, "interface"),
    "nav":        (0.055, [(880, 920, 1.0)], 0.10, "interface"),
    "hover":      (0.030, [(1200, 1180, 1.0)], 0.05, "interface"),
    "type":       (0.018, [(1500, 1400, 1.0)], 0.04, "interface"),
    "submit":     (0.12, [(520, 780, 0.7), (780, 1170, 0.3)], 0.14, "interface"),
    "approve":    (0.24, [(523, 523, 0.5), (784, 784, 0.5)], 0.20, "approvals"),
    "reject":     (0.30, [(300, 180, 0.7), (150, 90, 0.3)], 0.24, "approvals"),
    "alert":      (0.50, [(660, 660, 0.6), (440, 440, 0.4)], 0.28, "alerts"),
    "critical":   (0.80, [(880, 880, 0.5), (587, 587, 0.3), (440, 440, 0.2)], 0.34, "alerts"),
    "complete":   (0.36, [(659, 659, 0.4), (880, 880, 0.4), (1175, 1175, 0.2)], 0.18, "alerts"),
    "error":      (0.34, [(220, 200, 0.7), (180, 140, 0.3)], 0.26, "alerts"),
    "request":    (0.22, [(740, 990, 0.6), (988, 1319, 0.4)], 0.16, "approvals"),
}

CATEGORY_KEYS = {
    "interface": "audio.interface",
    "approvals": "audio.notifications",
    "alerts": "audio.notifications",
}

# tone -> (config category flag, label used in settings)
TONE_CATEGORY = {
    "boot": ("startup", "startup"),
    "nav": ("navigation", "navigation"),
    "hover": ("navigation", "navigation"),
    "type": ("terminal", "terminal"),
    "submit": ("terminal", "terminal"),
    "approve": ("approval", "approval"),
    "reject": ("approval", "approval"),
    "alert": ("warning", "warning"),
    "critical": ("critical", "critical"),
    "complete": ("task", "task"),
    "error": ("warning", "warning"),
    "request": ("approval", "approval"),
}


def _envelope(index: int, total: int, attack: float = 0.06, release: float = 0.45) -> float:
    position = index / max(1, total - 1)
    if position < attack:
        return position / attack
    if position > 1.0 - release:
        return max(0.0, (1.0 - position) / release)
    return 1.0


def synthesise(name: str, path: Path) -> Path | None:
    spec = TONES.get(name)
    if not spec:
        return None
    duration, layers, gain, _category = spec
    total = int(SAMPLE_RATE * duration)
    frames = bytearray()
    for index in range(total):
        t = index / SAMPLE_RATE
        value = 0.0
        for start_hz, end_hz, weight in layers:
            position = index / max(1, total - 1)
            frequency = start_hz + (end_hz - start_hz) * position
            value += math.sin(2.0 * math.pi * frequency * t) * weight
        sample = value * _envelope(index, total) * gain
        sample = max(-1.0, min(1.0, sample))
        frames += struct.pack("<h", int(sample * 32767))
    path.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(path), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(SAMPLE_RATE)
        handle.writeframes(bytes(frames))
    return path


class AudioEngine(QObject):
    """Fire-and-forget tone playback with per-category gain."""

    def __init__(self, config, root: Path, parent: QObject | None = None):
        super().__init__(parent)
        self.config = config
        self.root = Path(root) / "audio"
        self._effects: dict[str, "QSoundEffect"] = {}
        self._ready = False
        self.available = HAVE_AUDIO

    def ensure(self) -> bool:
        if self._ready or not HAVE_AUDIO:
            return self._ready
        for name in TONES:
            path = self.root / f"{name}.wav"
            if not path.exists():
                synthesise(name, path)
            effect = QSoundEffect(self)
            effect.setSource(QUrl.fromLocalFile(str(path)))
            effect.setLoopCount(1)
            self._effects[name] = effect
        self._ready = True
        return True

    def muted(self) -> bool:
        return bool(self.config.get("audio.muted", False))

    def _master(self) -> float:
        try:
            return max(0.0, min(1.0, float(self.config.get("audio.master", 0.55))))
        except (TypeError, ValueError):
            return 0.55

    def enabled_for(self, name: str) -> bool:
        flag, _label = TONE_CATEGORY.get(name, ("navigation", "navigation"))
        return bool(self.config.get(f"audio.categories.{flag}", True))

    def volume_for(self, name: str) -> float:
        category = TONES.get(name, (0, [], 0, "interface"))[3]
        key = CATEGORY_KEYS.get(category, "audio.interface")
        try:
            value = float(self.config.get(key, 0.5))
        except (TypeError, ValueError):
            value = 0.5
        return max(0.0, min(1.0, value)) * self._master()

    def play(self, name: str) -> bool:
        if self.muted() or not self.enabled_for(name) or not self.ensure():
            return False
        effect = self._effects.get(name)
        if effect is None:
            return False
        gain = self.volume_for(name)
        if gain <= 0.001:
            return False
        effect.setVolume(gain)
        effect.play()
        return True

    def stop_all(self) -> None:
        for effect in self._effects.values():
            try:
                effect.stop()
            except Exception:
                pass

    def describe(self) -> list[dict]:
        return [{"name": name, "duration": spec[0], "category": spec[3],
                 "volume": round(self.volume_for(name), 2)}
                for name, spec in TONES.items()]
