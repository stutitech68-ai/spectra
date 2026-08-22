"""
PII Sentinel - Reversible Tokenization & Key Vault
Provides format-preserving tokenization surrogates (e.g., [PERSON_1], [AADHAAR_A4]),
cryptographic key generation, and secure document reversal/de-tokenization.
"""

import json
import hashlib
import time
from typing import List, Dict, Any, Tuple

CATEGORY_PREFIXES = {
    "PERSON_NAME": "PERSON",
    "EMAIL": "EMAIL",
    "PHONE": "PHONE",
    "AADHAAR": "AADHAAR",
    "PAN": "PAN",
    "CREDIT_CARD": "CARD",
    "BANK_ACCOUNT": "BANK",
    "ADDRESS": "ADDR",
    "IP_ADDRESS": "IP",
    "DATE_OF_BIRTH": "DOB",
    "SSN": "SSN",
    "PASSPORT_IN": "PASSPORT",
    "VOTER_ID": "VOTER",
    "DRIVING_LICENSE": "DL",
    "GSTIN": "GSTIN",
    "IFSC": "IFSC",
    "UPI_ID": "UPI",
    "BLOOD_GROUP": "BLOOD",
    "MEDICAL_DIAGNOSIS": "MED",
    "INDIRECT_QUASI_ID": "INDIRECT"
}

class TokenizerVault:
    def __init__(self):
        pass

    def create_token_mapping(self, findings: List[Dict[str, Any]]) -> Tuple[Dict[str, str], Dict[str, Any]]:
        """
        Creates consistent surrogate tokens for detected PII entities.
        Returns:
            (value_to_token_map, vault_export_dict)
        """
        value_to_token: Dict[str, str] = {}
        token_to_value: Dict[str, Dict[str, Any]] = {}
        category_counters: Dict[str, int] = {}

        for item in findings:
            val = item["value"]
            if val in value_to_token:
                continue

            ptype = item.get("type", "TOKEN")
            prefix = CATEGORY_PREFIXES.get(ptype, "TOKEN")
            count = category_counters.get(prefix, 0) + 1
            category_counters[prefix] = count

            token = f"[{prefix}_{count}]"
            value_to_token[val] = token
            token_to_value[token] = {
                "original_value": val,
                "type": ptype,
                "category": item.get("category", "OTHER"),
                "severity": item.get("severity", "MEDIUM")
            }

        # Generate cryptographic vault record
        vault_payload = {
            "version": "1.0",
            "vault_id": hashlib.sha256(f"{time.time()}_{len(value_to_token)}".encode()).hexdigest()[:16],
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "token_count": len(token_to_value),
            "tokens": token_to_value,
            "security_hash": hashlib.sha256(json.dumps(token_to_value, sort_keys=True).encode()).hexdigest()
        }

        return value_to_token, vault_payload

    def detokenize(self, tokenized_text: str, vault_payload: Dict[str, Any]) -> str:
        """
        Restores tokenized text back to original values using the vault key map.
        """
        if not vault_payload or "tokens" not in vault_payload:
            raise ValueError("Invalid Vault Key format.")

        restored = tokenized_text
        tokens_map = vault_payload["tokens"]

        # Sort tokens by length descending so longer tokens don't get partially replaced
        sorted_tokens = sorted(tokens_map.keys(), key=lambda t: len(t), reverse=True)

        for token in sorted_tokens:
            entry = tokens_map[token]
            orig = entry.get("original_value", "")
            if orig:
                restored = restored.replace(token, orig)

        return restored
