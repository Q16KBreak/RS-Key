#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

# Two additional harnesses and two covers in the PR and light3 tiers.
# kani_gate.py checks these literal totals against the source, not a delta.
FAST+=" rsk-fpm583f rsk-bio"
LIGHT3+=" rsk-fpm583f rsk-bio"
FLOOR_pr=77
FLOOR_all=110
FLOOR_light3=35
COVERS_pr=62
COVERS_all=91
COVERS_light3=38
