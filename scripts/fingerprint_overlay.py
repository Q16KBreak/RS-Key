# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors
"""Expose the same reader rows to the static audits and to the shell."""


def runner_text(path):
    """Expand only the literal reader hook, never comments or arbitrary shell."""
    text = path.read_text()
    fragment = path.with_name(f"{path.stem}-fingerprint.sh")
    hook = f". scripts/{fragment.name}"
    if hook not in text.splitlines():
        return text
    return "".join(fragment.read_text() if line.rstrip("\n") == hook else line
                   for line in text.splitlines(keepends=True))
