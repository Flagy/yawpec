#!/usr/bin/env python3
"""Assemble the Yawpec parts into the single-file Yawpec.ps1.

Usage
    python3 build.py            regenerate Yawpec.ps1
    python3 build.py --check    exit 1 if Yawpec.ps1 does not match parts/

The generated file is UTF-8 with a BOM and CRLF line endings so that
powershell.exe (5.1) reads it correctly no matter how it was transferred.
"""

import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent
parts = sorted((root / 'parts').glob('0*.ps1'))
assert len(parts) == 8, 'expected 8 parts, found %d: %s' % (
    len(parts), ', '.join(p.name for p in parts))

chunks = []
for part in parts:
    text = part.read_text(encoding='utf-8-sig')
    chunks.append(text.replace('\r\n', '\n').rstrip('\n'))

body = '\n\n'.join(chunks) + '\n'

# --- sanity checks on the assembled script ---------------------------------
# 1. the catalog must only reference functions that actually exist
defined = set(re.findall(r'^\s*function\s+([A-Za-z0-9_-]+)', body, re.MULTILINE))
catalog = re.findall(r"Name\s*=\s*'(Get-YW[A-Za-z0-9]+)'", body)
missing = sorted({name for name in catalog if name not in defined})
assert not missing, 'catalog entries without a function: %s' % ', '.join(missing)
assert len(set(catalog)) == len(catalog), 'duplicate catalog entries'

# 2. keep the payload pure ASCII (the BOM is added separately)
non_ascii = sorted({ch for ch in body if ord(ch) > 126})
assert not non_ascii, 'non-ASCII characters in parts: %r' % non_ascii

body = body.replace('\r\n', '\n').replace('\n', '\r\n')
data = b'\xef\xbb\xbf' + body.encode('utf-8')

out = root / 'Yawpec.ps1'
summary = '%d bytes, %d lines, %d catalog entries in %d functions' % (
    len(data), body.count('\r\n'), len(catalog), len(defined))

if '--check' in sys.argv[1:]:
    if not out.exists():
        print('FAIL: Yawpec.ps1 is missing, run build.py')
        sys.exit(1)
    if out.read_bytes() != data:
        print('FAIL: Yawpec.ps1 is out of date, run build.py')
        sys.exit(1)
    print('OK: Yawpec.ps1 is up to date (%s)' % summary)
    sys.exit(0)

out.write_bytes(data)
print('wrote %s (%s)' % (out, summary))
