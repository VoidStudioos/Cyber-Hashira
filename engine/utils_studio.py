# -*- coding: utf-8 -*-
"""
Cyber Hashira — Bug Bounty Utility Studio (Phase 5)
Offline-first security researcher workbench:
- Encoder / Decoder (Base64, URL, Hex, HTML Entities)
- JWT Decoder & Security Posture Auditor (alg=none, exp, claims inspection)
- Hash Generator & Format Identifier (MD5, SHA-1, SHA-256, SHA-512, bcrypt detection)
"""

import base64
import hashlib
import html
import json
import re
import time
import urllib.parse
from typing import Dict, Any, List


class UtilityStudio:
    """Offline encoder/decoder, JWT security inspector, and hash analyzer."""

    @staticmethod
    def transform(text: str, mode: str, operation: str = "encode") -> Dict[str, Any]:
        """Encode or decode text using Base64, URL, Hex, or HTML Entities."""
        text = text or ""
        mode = (mode or "base64").lower().strip()
        operation = (operation or "encode").lower().strip()

        try:
            if mode == "base64":
                if operation == "encode":
                    out = base64.b64encode(text.encode("utf-8")).decode("ascii")
                else:
                    padded = text.strip() + "=" * ((4 - len(text.strip()) % 4) % 4)
                    out = base64.b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
            elif mode == "base64url":
                if operation == "encode":
                    out = base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")
                else:
                    padded = text.strip() + "=" * ((4 - len(text.strip()) % 4) % 4)
                    out = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
            elif mode == "url":
                out = urllib.parse.quote(text, safe="") if operation == "encode" else urllib.parse.unquote(text)
            elif mode == "hex":
                if operation == "encode":
                    out = text.encode("utf-8").hex()
                else:
                    cleaned = re.sub(r"\s+", "", text)
                    out = bytes.fromhex(cleaned).decode("utf-8", errors="replace")
            elif mode == "html":
                out = html.escape(text, quote=True) if operation == "encode" else html.unescape(text)
            else:
                return {"success": False, "error": f"Unsupported transform mode: {mode}"}

            return {"success": True, "mode": mode, "operation": operation, "output": out}
        except Exception as exc:
            return {"success": False, "error": f"Transform error ({mode}/{operation}): {exc}"}

    @staticmethod
    def _b64url_decode_json(segment: str) -> Dict[str, Any]:
        padded = segment + "=" * ((4 - len(segment) % 4) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
        return json.loads(raw)

    def inspect_jwt(self, token: str) -> Dict[str, Any]:
        """Decode a JWT and audit header/claims security posture without network calls."""
        token = (token or "").strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()

        parts = token.split(".")
        if len(parts) != 3:
            return {"success": False, "error": "Invalid JWT format: expected 3 dot-separated segments."}

        try:
            header = self._b64url_decode_json(parts[0])
            payload = self._b64url_decode_json(parts[1])
        except Exception as exc:
            return {"success": False, "error": f"Failed to decode JWT segments: {exc}"}

        warnings: List[Dict[str, str]] = []
        alg = str(header.get("alg", "")).strip()

        if not alg or alg.lower() == "none":
            warnings.append({
                "severity": "CRITICAL",
                "issue": "Unsecured JWT Algorithm (alg=none)",
                "detail": "Token specifies 'none' algorithm, allowing signature bypass if accepted by server.",
            })
        elif alg.upper().startswith("HS"):
            warnings.append({
                "severity": "INFO",
                "issue": f"Symmetric HMAC Algorithm ({alg})",
                "detail": "Ensure the shared HMAC secret is high-entropy (>=256 bits) and not vulnerable to key confusion.",
            })

        if "kid" in header:
            warnings.append({
                "severity": "LOW",
                "issue": "Key ID (kid) Header Present",
                "detail": "Verify server validates 'kid' against an allowlist to prevent path traversal or SQLi in key lookup.",
            })

        if "jwk" in header or "jku" in header:
            warnings.append({
                "severity": "HIGH",
                "issue": "Embedded JWK / JKU Header Present",
                "detail": "Ensure server does not blindly trust caller-supplied JWK/JKU URLs for signature verification.",
            })

        now = int(time.time())
        exp = payload.get("exp")
        if exp is None:
            warnings.append({
                "severity": "MEDIUM",
                "issue": "Missing Expiration Claim (exp)",
                "detail": "Token has no 'exp' timestamp and may remain valid indefinitely.",
            })
        elif isinstance(exp, (int, float)) and exp < now:
            warnings.append({
                "severity": "INFO",
                "issue": "Token Expired",
                "detail": f"Token expired at Unix timestamp {int(exp)} (current: {now}).",
            })

        return {
            "success": True,
            "header": header,
            "payload": payload,
            "signature_present": bool(parts[2]),
            "warnings": warnings,
        }

    @staticmethod
    def analyze_hash(input_text: str) -> Dict[str, Any]:
        """Compute standard cryptographic digests and identify common hash formats."""
        raw = (input_text or "").strip()
        if not raw:
            return {"success": False, "error": "Input text or hash is required."}

        encoded = raw.encode("utf-8")
        digests = {
            "md5": hashlib.md5(encoded).hexdigest(),
            "sha1": hashlib.sha1(encoded).hexdigest(),
            "sha256": hashlib.sha256(encoded).hexdigest(),
            "sha512": hashlib.sha512(encoded).hexdigest(),
        }

        identified: List[str] = []
        if re.fullmatch(r"[a-fA-F0-9]{32}", raw):
            identified.append("MD5 (128-bit) / NTLM")
        elif re.fullmatch(r"[a-fA-F0-9]{40}", raw):
            identified.append("SHA-1 (160-bit)")
        elif re.fullmatch(r"[a-fA-F0-9]{64}", raw):
            identified.append("SHA-256 (256-bit) / BLAKE2s")
        elif re.fullmatch(r"[a-fA-F0-9]{128}", raw):
            identified.append("SHA-512 (512-bit)")
        elif raw.startswith(("$2a$", "$2b$", "$2y$")) and len(raw) == 60:
            identified.append("bcrypt")
        elif raw.startswith("$argon2"):
            identified.append("Argon2")
        elif raw.startswith("$6$"):
            identified.append("SHA-512 Crypt (Linux shadow)")
        elif raw.count(".") == 2 and raw.startswith("eyJ"):
            identified.append("JSON Web Token (JWT)")
        else:
            identified.append("Plaintext / Unknown Format")

        return {
            "success": True,
            "input_length": len(raw),
            "identified_formats": identified,
            "digests": digests,
        }
