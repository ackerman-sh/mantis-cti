from __future__ import annotations

import base64
import re

# Base64 string that has at least 32 characters, typical of payloads
BASE64_RE = re.compile(r"\b(?:[A-Za-z0-9+/]{4}){8,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b")

# Hex sequences (often shellcode or binary payloads)
HEX_RE = re.compile(r"\b(?:[a-fA-F0-9]{2} ?){16,}\b")

def extract_encoded_strings(text: str) -> list[str]:
    results = []
    
    for match in BASE64_RE.finditer(text):
        b64_str = match.group(0)
        results.append(f"base64:{b64_str}")
        try:
            # Let's see if we can easily decode it to legible string
            decodedBytes = base64.b64decode(b64_str)
            decodedStr = decodedBytes.decode("utf-8")
            # If it decoded without falling back to garble, maybe keep it
            if len(decodedStr) > 5 and decodedStr.isprintable():
                results.append(f"decoded_base64:{decodedStr}")
        except Exception:
            pass

    for match in HEX_RE.finditer(text):
        hex_str = match.group(0)
        results.append(f"hex:{hex_str}")
        
    return results
