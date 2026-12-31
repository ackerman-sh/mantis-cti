from __future__ import annotations

import re

PGP_RE = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]+?-----END PGP PUBLIC KEY BLOCK-----", 
    re.MULTILINE
)

def extract_crypto_strings(text: str) -> list[str]:
    results = []
    for match in PGP_RE.finditer(text):
        results.append(match.group(0))
    return results
