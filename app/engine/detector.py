"""
PII Sentinel - Hybrid Detection Engine (Deterministic Patterns + Contextual NLP / Heuristics)
"""

import re
import uuid
from typing import List, Dict, Any, Tuple
from .patterns import (
    PII_PATTERNS,
    HONORIFICS,
    NAME_PREFIX_LABELS,
    ADDRESS_KEYWORDS,
    INDIAN_CITIES_STATES
)

CATEGORY_COLORS = {
    "GOVERNMENT_ID": "#EF4444",  # Red
    "FINANCIAL": "#F59E0B",      # Amber
    "CONTACT": "#3B82F6",        # Blue
    "DEMOGRAPHIC": "#8B5CF6",    # Purple
    "TECHNICAL": "#10B981",      # Emerald
    "CONTEXTUAL": "#EC4899",     # Pink
    "MEDICAL": "#14B8A6",        # Teal
    "INDIRECT_PII": "#F97316"    # Orange
}

STOP_WORDS = {"and", "my", "is", "email", "phone", "at", "the", "in", "of", "to", "for", "with", "from"}

class PIIDetector:
    def __init__(self):
        self.patterns = PII_PATTERNS
        self._compile_context_regexes()

    def _compile_context_regexes(self):
        # 1. Honorific name pattern e.g. Dr. Mehta, Mr. Rahul Sharma
        hon_pattern = r'\b(?:' + '|'.join([re.escape(h) for h in HONORIFICS]) + r')\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,3})\b'
        self.hon_regex = re.compile(hon_pattern)

        # 2. Key-value label pattern e.g. Name: Rahul Sharma, Patient Name: Priya Nair
        label_pattern = r'(?i)\b(?:' + '|'.join([re.escape(l) for l in NAME_PREFIX_LABELS]) + r')\s*[:\.\-]\s*([A-Z][a-zA-Z\.\'\-]+(?:\s+[A-Z][a-zA-Z\.\'\-]+){0,4})\b'
        self.label_name_regex = re.compile(label_pattern)

        # 3. Conversational name introductions e.g. "My name is Rahul Sharma", "I am Priya Nair"
        conv_name_pattern = r'(?i)\b(?:my\s+name\s+is|name\s+is|i\s+am|myself|this\s+is)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b'
        self.conv_name_regex = re.compile(conv_name_pattern)

        # 4. Pin code pattern: 6-digit Indian PIN code e.g., 411038, 110001
        self.pincode_regex = re.compile(r'\b(?:pin|pincode|pin code|postal code)?\s*([1-9][0-9]{5})\b', re.IGNORECASE)

        # 5. Indian Address multi-token pattern e.g., 12 MG Road, Kothrud, Pune - 411038
        addr_kw = '|'.join([re.escape(k) for k in ADDRESS_KEYWORDS])
        cities = '|'.join([re.escape(c) for c in INDIAN_CITIES_STATES])
        self.address_regex = re.compile(
            rf'(?i)(?:\b(?:address|residence|loc)\s*[:\.\-]\s*)?(\d+[\w\s,\.\-\/]+(?:{addr_kw})[\w\s,\.\-\/]+(?:{cities})?(?:[\s,\.\-]+[1-9][0-9]{{5}})?)'
        )

        # 6. Medical Data Patterns e.g. Blood Group: O+ve, Diagnosis: Type 2 Diabetes
        self.blood_group_regex = re.compile(r'(?i)\b(?:blood\s*group|blood\s*type)\s*[:\.\-]?\s*([ABOabco][+-](?:ve)?)\b')
        self.medical_cond_regex = re.compile(r'(?i)\b(?:diagnosis|prescribed|patient\s*condition|rx)\s*[:\.\-]\s*([a-zA-Z0-9\s,\-\(\)]{4,40})\b')

        # 7. Indirect PII & Quasi-Identifiers (Role + Unique Location / Biometric / Vehicle)
        self.indirect_pii_regexes = [
            re.compile(r'(?i)\b(?:the\s+only|sole)\s+[a-zA-Z0-9\s]+(?:office|department|branch|team)\s+(?:who|that)\s+[a-zA-Z0-9\s,\.\-]+(?=[\.\n,]|$)'),
            re.compile(r'(?i)\b(?:employee\s*id|emp\s*id|staff\s*no|badge\s*no)\s*[:\.\-]?\s*([A-Z0-9\-]{4,15})\b'),
            re.compile(r'(?i)\b(?:biometric\s*data|fingerprint\s*scan|retina\s*id|face\s*embedding)\s*[:\.\-]?\s*([a-zA-Z0-9\-_]{6,40})\b')
        ]

    def _clean_name(self, name_str: str) -> str:
        words = name_str.strip().split()
        valid_words = []
        for w in words:
            if w.lower() in STOP_WORDS:
                break
            if w and w[0].isupper():
                valid_words.append(w)
            else:
                break
        return " ".join(valid_words)

    def detect(self, text: str, selected_categories: List[str] = None) -> List[Dict[str, Any]]:
        """
        Runs hybrid detection on text:
        1. Deterministic regex & checksum validation
        2. Contextual NLP & heuristic entity extraction
        3. Conflict resolution & deduplication
        """
        if not text:
            return []

        findings: List[Dict[str, Any]] = []

        # --- Step 1: Deterministic Pattern Scanning ---
        for pii_type, config in self.patterns.items():
            if selected_categories and config["category"] not in selected_categories:
                continue

            for pattern in config["regex"]:
                for match in pattern.finditer(text):
                    if match.lastindex and match.lastindex >= 1:
                        val = match.group(1)
                        start, end = match.span(1)
                    else:
                        val = match.group(0)
                        start, end = match.span()

                    val = val.strip()
                    if not val:
                        continue

                    conf = 0.95
                    if config["validator"]:
                        is_valid = config["validator"](val)
                        if is_valid:
                            conf = 0.99
                        else:
                            conf = 0.91
                    elif config.get("requires_context", False):
                        window_start = max(0, start - 40)
                        window_end = min(len(text), end + 40)
                        context_window = text[window_start:window_end].lower()
                        has_hint = any(hint in context_window for hint in config.get("context_hints", []))
                        if not has_hint:
                            continue
                        conf = 0.88

                    findings.append({
                        "id": str(uuid.uuid4())[:8],
                        "type": pii_type,
                        "category": config["category"],
                        "label": config["label"],
                        "value": val,
                        "start": start,
                        "end": end,
                        "severity": config["severity"],
                        "weight": config["weight"],
                        "confidence": conf,
                        "method": "REGEX_CHECKSUM" if config["validator"] else "REGEX_PATTERN",
                        "color": CATEGORY_COLORS.get(config["category"], "#64748B"),
                        "icon": config["icon"],
                        "selected_for_redaction": True
                    })

        # --- Step 2: Contextual NLP & Heuristic Entity Extraction ---

        # 2a. Honorific Names (e.g. Dr. Mehta, Mr. Rahul Sharma)
        if not selected_categories or "CONTACT" in selected_categories or "CONTEXTUAL" in selected_categories:
            for match in self.hon_regex.finditer(text):
                full_val = match.group(0)
                start, end = match.span()
                findings.append({
                    "id": str(uuid.uuid4())[:8],
                    "type": "PERSON_NAME",
                    "category": "CONTACT",
                    "label": "Person Name (Honorific)",
                    "value": full_val,
                    "start": start,
                    "end": end,
                    "severity": "HIGH",
                    "weight": 18,
                    "confidence": 0.94,
                    "method": "CONTEXTUAL_NLP",
                    "color": CATEGORY_COLORS["CONTACT"],
                    "icon": "👤",
                    "selected_for_redaction": True
                })

        # 2b. Label-based Names (e.g. Name: Rahul Sharma, Applicant: Rahul Sharma)
        if not selected_categories or "CONTACT" in selected_categories or "CONTEXTUAL" in selected_categories:
            for match in self.label_name_regex.finditer(text):
                raw_val = match.group(1).strip()
                val = self._clean_name(raw_val)
                if val and len(val) >= 2 and not any(kw in val.lower() for kw in ["invoice", "receipt", "document", "statement", "report", "details"]):
                    start = match.start(1)
                    end = start + len(val)
                    findings.append({
                        "id": str(uuid.uuid4())[:8],
                        "type": "PERSON_NAME",
                        "category": "CONTACT",
                        "label": "Person Name (Field)",
                        "value": val,
                        "start": start,
                        "end": end,
                        "severity": "HIGH",
                        "weight": 18,
                        "confidence": 0.92,
                        "method": "CONTEXTUAL_NLP",
                        "color": CATEGORY_COLORS["CONTACT"],
                        "icon": "👤",
                        "selected_for_redaction": True
                    })

        # 2c. Conversational Introductions (e.g. "My name is Rahul Sharma")
        if not selected_categories or "CONTACT" in selected_categories or "CONTEXTUAL" in selected_categories:
            for match in self.conv_name_regex.finditer(text):
                raw_val = match.group(1).strip()
                val = self._clean_name(raw_val)
                if val and len(val) >= 2:
                    start = match.start(1)
                    end = start + len(val)
                    findings.append({
                        "id": str(uuid.uuid4())[:8],
                        "type": "PERSON_NAME",
                        "category": "CONTACT",
                        "label": "Person Name (Context)",
                        "value": val,
                        "start": start,
                        "end": end,
                        "severity": "HIGH",
                        "weight": 18,
                        "confidence": 0.93,
                        "method": "CONTEXTUAL_NLP",
                        "color": CATEGORY_COLORS["CONTACT"],
                        "icon": "👤",
                        "selected_for_redaction": True
                    })

        # 2d. Addresses (e.g. 12 MG Road, Pune, Maharashtra 411038)
        if not selected_categories or "CONTACT" in selected_categories or "DEMOGRAPHIC" in selected_categories:
            for match in self.address_regex.finditer(text):
                val = match.group(1).strip()
                if len(val) > 10:
                    start, end = match.span(1)
                    findings.append({
                        "id": str(uuid.uuid4())[:8],
                        "type": "ADDRESS",
                        "category": "CONTACT",
                        "label": "Physical Address",
                        "value": val,
                        "start": start,
                        "end": end,
                        "severity": "HIGH",
                        "weight": 16,
                        "confidence": 0.89,
                        "method": "CONTEXTUAL_NLP",
                        "color": CATEGORY_COLORS["CONTACT"],
                        "icon": "🏠",
                        "selected_for_redaction": True
                    })

        # 2e. Medical & Health PII
        if not selected_categories or "MEDICAL" in selected_categories:
            for match in self.blood_group_regex.finditer(text):
                val = match.group(1).strip()
                start, end = match.span(1)
                findings.append({
                    "id": str(uuid.uuid4())[:8],
                    "type": "BLOOD_GROUP",
                    "category": "MEDICAL",
                    "label": "Blood Group",
                    "value": val,
                    "start": start,
                    "end": end,
                    "severity": "MEDIUM",
                    "weight": 12,
                    "confidence": 0.95,
                    "method": "CONTEXTUAL_NLP",
                    "color": CATEGORY_COLORS["MEDICAL"],
                    "icon": "🩸",
                    "selected_for_redaction": True
                })

            for match in self.medical_cond_regex.finditer(text):
                val = match.group(1).strip()
                if len(val) > 3:
                    start, end = match.span(1)
                    findings.append({
                        "id": str(uuid.uuid4())[:8],
                        "type": "MEDICAL_DIAGNOSIS",
                        "category": "MEDICAL",
                        "label": "Medical Diagnosis/Rx",
                        "value": val,
                        "start": start,
                        "end": end,
                        "severity": "HIGH",
                        "weight": 20,
                        "confidence": 0.90,
                        "method": "CONTEXTUAL_NLP",
                        "color": CATEGORY_COLORS["MEDICAL"],
                        "icon": "🏥",
                        "selected_for_redaction": True
                    })

        # 2f. Indirect & Quasi-Identifiers
        if not selected_categories or "INDIRECT_PII" in selected_categories or "CONTEXTUAL" in selected_categories:
            for reg in self.indirect_pii_regexes:
                for match in reg.finditer(text):
                    if match.lastindex and match.lastindex >= 1:
                        val = match.group(1)
                        start, end = match.span(1)
                    else:
                        val = match.group(0)
                        start, end = match.span()
                    val = val.strip()
                    if len(val) >= 3:
                        findings.append({
                            "id": str(uuid.uuid4())[:8],
                            "type": "INDIRECT_QUASI_ID",
                            "category": "INDIRECT_PII",
                            "label": "Indirect / Quasi-Identifier",
                            "value": val,
                            "start": start,
                            "end": end,
                            "severity": "HIGH",
                            "weight": 18,
                            "confidence": 0.87,
                            "method": "INDIRECT_AI_NLP",
                            "color": CATEGORY_COLORS["INDIRECT_PII"],
                            "icon": "🕵️",
                            "selected_for_redaction": True
                        })

        # --- Step 3: Conflict Resolution & Deduplication ---
        resolved = self._resolve_overlaps(findings)
        resolved.sort(key=lambda x: x["start"])
        return resolved

    def _resolve_overlaps(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not findings:
            return []

        sorted_findings = sorted(
            findings,
            key=lambda x: (x["start"], -(x["end"] - x["start"]), -x["confidence"])
        )

        resolved: List[Dict[str, Any]] = []
        for curr in sorted_findings:
            overlap = False
            for prev in list(resolved):
                if not (curr["end"] <= prev["start"] or curr["start"] >= prev["end"]):
                    overlap = True
                    if curr["weight"] > prev["weight"] + 5:
                        resolved.remove(prev)
                        resolved.append(curr)
                    break
            if not overlap:
                resolved.append(curr)

        return resolved
