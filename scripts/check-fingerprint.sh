#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

# Sourced after check.sh has inspected the stock 2 MiB image. Use its own
# run_tests, stack floor and partition checks on the same artifact paths.
run_tests "test (biometrics)" cargo test -p rsk-fido --features biometrics --target "$HOST" conformance::fingerprint
run "clippy (fingerprint fw)" cargo clippy -p firmware --features fingerprint-fpm583f -- -D warnings
run "build firmware (2M fingerprint)" env FLASH_SIZE=2M KVMAIN=896K bash scripts/build.sh --features fingerprint-fpm583f
run "firmware stack floor (2M fingerprint)" firmware_stack_floor
run "partition table fences the store (2M fingerprint)" partition_table_fences_the_store
run "fingerprint code absent from default image" sh -c '
  if ! out=$(cargo tree -p firmware -e normal 2>&1); then echo "$out"; exit 1; fi
  if printf "%s\n" "$out" | grep -qE "rsk-bio|rsk-fpm583f"; then
    echo "FAIL: fingerprint code leaked into the default firmware image"; exit 1
  fi'
