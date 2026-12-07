#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
# SPDX-License-Identifier: AGPL-3.0-only
"""Fail if any dependency crate carries a licence outside the allow list.

Our own package is skipped. Copyleft (GPL/LGPL/AGPL/MPL/EPL) is never
allowed in a crate: the UE is AGPL-3.0-only and Tern Labs also offers it
under other terms, which needs every crate under a permissive licence.
libzmq (MPL-2.0) is a system library, linked dynamically, not a crate; it
is reported here so the decision stays visible.
"""
import json
import re
import subprocess
import sys

ALLOWED = {
    "MIT", "MIT-0", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Zlib", "Unicode-DFS-2016", "Unicode-3.0", "0BSD", "CC0-1.0", "Unlicense",
}


def ok(expr: str) -> bool:
    """Evaluate a simple SPDX expression: OR binds looser than AND, no parentheses nesting beyond one level."""
    expr = expr.replace("/", " OR ").strip()
    expr = re.sub(r"^\((.*)\)$", r"\1", expr)
    return any(all(t.strip(" ()") in ALLOWED for t in alt.split(" AND ")) for alt in expr.split(" OR "))


def main() -> int:
    out = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked", "--offline"],
                         check=True, capture_output=True, text=True).stdout
    meta = json.loads(out)
    own = set(meta.get("workspace_members", []))
    bad = []
    n = 0
    for pkg in meta["packages"]:
        if pkg["id"] in own:
            continue
        n += 1
        lic = pkg.get("license") or ""
        if not lic or not ok(lic):
            bad.append(f"{pkg['name']} {pkg['version']}: {lic or 'no licence field'}")
    print(f"licence_check: {n} dependency crate(s)")
    print("licence_check: note: links libzmq (MPL-2.0, system library, dynamic); not a crate, not in this source tree")
    for b in bad:
        print(f"licence_check: NOT ALLOWED {b}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
