#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
# SPDX-License-Identifier: AGPL-3.0-only
"""Extract the NR-RRC-Definitions ASN.1 module from the TS 38.331 Word file.

    python3 -I scripts/spec_asn1.py <38331-xxx.docx> > src/rrc/nr-rrc.asn

The spec prints its ASN.1 as paragraphs between "-- ASN1START" and
"-- ASN1STOP" lines; blocks marked "/example/" are not part of the module.
The module runs from its DEFINITIONS line to the first END. Tabs become
spaces. Standard library only.
"""
import sys
import zipfile
from xml.etree import ElementTree as ET

NOTE = """-- Third-party text: the ASN.1 of 3GPP TS 38.331, (C) 3GPP Organizational
-- Partners (ARIB, ATIS, CCSA, ETSI, TSDSI, TTA, TTC). It is not Tern Labs
-- work and the Tern Labs licence (AGPL-3.0) does not cover it; see NOTICE.
"""

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def lines(path):
    body = ET.fromstring(zipfile.ZipFile(path).read("word/document.xml")).find(W + "body")
    for p in body.iter(W + "p"):
        out = []
        for el in p.iter():
            if el.tag == W + "t":
                out.append(el.text or "")
            elif el.tag == W + "tab":
                out.append("    ")
            elif el.tag in (W + "br", W + "cr"):
                out.append("\n")
        yield from "".join(out).split("\n")


def main():
    asn, inside, example = [], False, False
    for ln in lines(sys.argv[1]):
        s = ln.strip()
        if s.endswith("ASN1START"):
            inside, example = True, "/example/" in s
        elif s.endswith("ASN1STOP"):
            inside = False
        elif inside and not example:
            for a, b in (("\u00a0", " "), ("\u2011", "-"), ("\u2013", "-"), ("\u2014", "-")):
                ln = ln.replace(a, b)
            assert ln.isascii(), ln
            asn.append(ln.rstrip())
    start = next(i for i, ln in enumerate(asn) if "NR-RRC-Definitions" in ln and "DEFINITIONS" in ln)
    end = next(i for i in range(start, len(asn)) if asn[i].strip() == "END")
    module = asn[start:end + 1]
    assert any(ln.startswith("SIB1 ::=") for ln in module), "no SIB1"
    assert any(ln.startswith("BCCH-DL-SCH-Message ::=") for ln in module), "no BCCH-DL-SCH-Message"
    print("-- TS 38.331 NR-RRC-Definitions, extracted by scripts/spec_asn1.py from", sys.argv[1].split("/")[-1])
    print(NOTE, end="")
    print("\n".join(module))


main()
