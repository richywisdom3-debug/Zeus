"""Detection rule storage: a YAML catalogue plus JSON rules written by users.

Built-in rules live in ``config/rules/*.yaml`` and ``config/rules/*.json``.
Each rule has ``id``, ``title``, ``regex`` (Python syntax, searched in comment
and string-stripped source), ``severity`` (critical|high|medium|low|info),
``languages`` (list; ``any`` matches all) and ``message``. User rules go in
``$ZEUS_DATA_DIR/rules/*.yaml`` and are merged at load time; ids must be
unique — a duplicate user id replaces the built-in one.
"""
from __future__ import annotations
