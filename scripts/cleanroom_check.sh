#!/bin/sh
# SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
# SPDX-License-Identifier: AGPL-3.0-only
#
# Clean-room tripwire: UE code must not name, quote or point into the
# srsRAN or OAI UE sources. A hit is not proof of copying, but every hit
# needs a person to look. src/ and tests/ may not name them.
set -eu
cd "$(dirname "$0")/.."
pat='srsran|srsue|srs_|openairinterface|software radio systems|(^|[^a-z])oai([^a-z]|$)'
if grep -rniE "$pat" src tests; then
    echo "cleanroom_check: FAIL - the lines above name a UE codebase this repo must not draw on"
    exit 1
fi
echo "cleanroom_check: ok (src/ tests/)"
