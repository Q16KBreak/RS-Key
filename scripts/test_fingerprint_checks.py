# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors
"""The reader fragment must be live, fail closed and remain visible to audits."""

import os
import pathlib
import subprocess

import pytest

import matrix_gate
from fingerprint_overlay import runner_text
from test_reproduce import edit, self_test, tree  # noqa: F401 (pytest fixture)

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOOK = ". scripts/check-fingerprint.sh"


def run_reader(tmp_path, tree="firmware", fail=""):
    source = (ROOT / "scripts/check.sh").read_text().splitlines()
    assert source.count(HOOK) == 1
    cargo = tmp_path / "cargo"
    cargo.write_text('#!/bin/sh\necho "$TREE"\nexit "$TREE_RC"\n')
    cargo.chmod(0o755)
    # Run the real fragment, stubbing out the compilers and dependency tree.
    script = """
run() {
    echo "$1"
    if [[ $1 == "$FAIL" ]]; then return 17; fi
    shift
    if [[ $1 == sh ]]; then "$@"; fi
}
run_tests() { run "$@"; }
""" + source[source.index(HOOK)]
    env = dict(os.environ, HOST="test-host", PATH=f"{tmp_path}:{os.environ['PATH']}",
               TREE=tree, TREE_RC="1" if fail == "tree" else "0", FAIL=fail)
    return subprocess.run(["bash", "-euc", script], cwd=ROOT, env=env, capture_output=True, text=True)


def test_reader_uses_the_same_2m_geometry_and_both_image_checks(tmp_path):
    result = run_reader(tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "test (biometrics)", "clippy (fingerprint fw)", "build firmware (2M fingerprint)",
        "firmware stack floor (2M fingerprint)", "partition table fences the store (2M fingerprint)",
        "fingerprint code absent from default image",
    ]
    features, env, _ = matrix_gate.check_sh_rows(ROOT)["build firmware (2M fingerprint)"]
    assert features == {"fingerprint-fpm583f"}
    assert env == {"FLASH_SIZE": "2M", "KVMAIN": "896K"}


@pytest.mark.parametrize("crate", ["rsk-bio", "rsk-fpm583f"])
def test_reader_in_the_default_tree_fails_the_actual_row(tmp_path, crate):
    result = run_reader(tmp_path, tree=f"firmware -> {crate}")
    assert result.returncode == 1
    assert "fingerprint code leaked" in result.stdout


def test_a_failed_tree_query_is_not_a_clean_tree(tmp_path):
    assert run_reader(tmp_path, fail="tree").returncode == 1


def test_failed_image_build_cannot_audit_the_previous_binary(tmp_path):
    result = run_reader(tmp_path, fail="build firmware (2M fingerprint)")
    assert result.returncode == 17
    assert "stack floor" not in result.stdout


def test_commented_hook_is_not_evidence(tmp_path):
    check = tmp_path / "check.sh"
    check.write_text(f"# {HOOK}\n")
    assert runner_text(check) == check.read_text()
    check.write_text(f"{HOOK}\n")
    with pytest.raises(FileNotFoundError):
        runner_text(check)


def test_a_board_command_in_the_sourced_reader_rows_is_unclaimed(tree):
    edit(tree, 'run "clippy (fingerprint fw)"',
         'run "board smoke" python tests/10_fido_getinfo.py\nrun "clippy (fingerprint fw)"',
         path="scripts/check-fingerprint.sh")
    rc, out = self_test(tree)
    assert rc == 1
    assert 'row "board smoke"' in out
