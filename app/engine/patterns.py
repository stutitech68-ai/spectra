"""
PII Sentinel - Detection Patterns & Checksum Validators
Supports Indian IDs (Aadhaar, PAN, Voter ID, Driving License, Passport, GSTIN),
Global IDs (SSN, NIN, IBAN), Financials (Cards with Luhn, Bank Accounts, IFSC, UPI),
Communications (Emails, Phone numbers, IPs, MACs), and Contextual Indicators.
"""

import re
from typing import Dict, Any, List

# ---------------------------------------------------------------------------
# Checksum Algorithms: Verhoeff (Aadhaar) and Luhn (Credit/Debit Cards)
# ---------------------------------------------------------------------------

VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
]

VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]
]

def validate_verhoeff(number_str: str) -> bool:
    """Validate 12-digit Aadhaar number with Verhoeff checksum algorithm."""
    clean = re.sub(r'[\s-]', '', str(number_str))
    if not clean.isdigit() or len(clean) != 12:
        return False
    c = 0
    for i, digit in enumerate(reversed(clean)):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][int(digit)]]
    return c == 0

def validate_luhn(card_number: str) -> bool:
    """Validate credit/debit card number using Luhn algorithm."""
    clean = re.sub(r'[\s-]', '', str(card_number))
    if not clean.isdigit() or len(clean) < 12 or len(clean) > 19:
        return False
    digits = [int(d) for d in clean]
    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = d * 2
            checksum += (doubled - 9) if doubled > 9 else doubled
        else:
            checksum += d
    return checksum % 10 == 0

# ---------------------------------------------------------------------------
# PII Categories, Severity, and Regex Patterns
# ---------------------------------------------------------------------------

PII_PATTERNS: Dict[str, Dict[str, Any]] = {
    # Indian Government Identifiers
    "AADHAAR": {
        "category": "GOVERNMENT_ID",
        "label": "Aadhaar Card",
        "severity": "CRITICAL",
        "weight": 25,
        "icon": "🪪",
        "regex": [
            re.compile(r'\b[1-9]{1}[0-9]{3}[ -][0-9]{4}[ -][0-9]{4}\b'),
            re.compile(r'\b[1-9]{1}[0-9]{11}\b')
        ],
        "validator": validate_verhoeff,
        "context_hints": ["aadhaar", "uidai", "unique identification", "aadhar", "uid", "mera aadhaar"]
    },
    "PAN": {
        "category": "GOVERNMENT_ID",
        "label": "PAN Card Number",
        "severity": "CRITICAL",
        "weight": 25,
        "icon": "🆔",
        "regex": [
            re.compile(r'\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b')
        ],
        "validator": None,
        "context_hints": ["pan", "permanent account number", "income tax", "nsdl", "utiitsl"]
    },
    "PASSPORT_IN": {
        "category": "GOVERNMENT_ID",
        "label": "Indian Passport",
        "severity": "HIGH",
        "weight": 20,
        "icon": "🛂",
        "regex": [
            re.compile(r'\b[A-Z]{1}[0-9]{7}\b'),
            re.compile(r'\b[A-Z]{1}[0-9]{1}[0-9]{6}\b')
        ],
        "validator": None,
        "context_hints": ["passport", "passport no", "republic of india", "travel document"]
    },
    "VOTER_ID": {
        "category": "GOVERNMENT_ID",
        "label": "Voter ID (EPIC)",
        "severity": "HIGH",
        "weight": 20,
        "icon": "🗳️",
        "regex": [
            re.compile(r'\b[A-Z]{3}[0-9]{7}\b')
        ],
        "validator": None,
        "context_hints": ["voter", "epic", "election commission", "elector"]
    },
    "DRIVING_LICENSE": {
        "category": "GOVERNMENT_ID",
        "label": "Driving License",
        "severity": "HIGH",
        "weight": 20,
        "icon": "🚗",
        "regex": [
            re.compile(r'\b[A-Z]{2}[0-9]{2}[ -]?[0-9]{4}[ -]?[0-9]{7}\b'),
            re.compile(r'\b[A-Z]{2}[0-9]{13,15}\b')
        ],
        "validator": None,
        "context_hints": ["driving license", "dl no", "transport department", "sarathi", "licence"]
    },
    "GSTIN": {
        "category": "GOVERNMENT_ID",
        "label": "GSTIN (Tax ID)",
        "severity": "MEDIUM",
        "weight": 15,
        "icon": "🏢",
        "regex": [
            re.compile(r'\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}\b')
        ],
        "validator": None,
        "context_hints": ["gst", "gstin", "goods and services tax", "tax invoice"]
    },

    # Global IDs
    "SSN": {
        "category": "GOVERNMENT_ID",
        "label": "US Social Security Number",
        "severity": "CRITICAL",
        "weight": 25,
        "icon": "🛡️",
        "regex": [
            re.compile(r'\b(?!000|666|9\d{2})\d{3}[ -]?(?!00)\d{2}[ -]?(?!0000)\d{4}\b')
        ],
        "validator": None,
        "context_hints": ["ssn", "social security", "social security number"]
    },

    # Financial PII
    "CREDIT_CARD": {
        "category": "FINANCIAL",
        "label": "Credit/Debit Card",
        "severity": "CRITICAL",
        "weight": 25,
        "icon": "💳",
        "regex": [
            re.compile(r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|6(?:011|5[0-9][0-9])[0-9]{12}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|7[0-9]{15})\b'),
            re.compile(r'\b(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4})\b'),
            re.compile(r'\b(?:\d{4}[ -]\d{6}[ -]\d{5})\b'),
            re.compile(r'\b[X\*\d]{4}[ -][X\*\d]{4}[ -][X\*\d]{4}[ -]\d{4}\b')
        ],
        "validator": validate_luhn,
        "context_hints": ["card", "visa", "mastercard", "amex", "rupay", "debit", "credit", "cvv", "expiry"]
    },
    "BANK_ACCOUNT": {
        "category": "FINANCIAL",
        "label": "Bank Account Number",
        "severity": "HIGH",
        "weight": 20,
        "icon": "🏦",
        "regex": [
            re.compile(r'(?i)(?:a/c|account|acct|acc|saving|current)\s*(?:no|num|number)?\s*[:\.\-]?\s*([0-9]{9,18})\b'),
            re.compile(r'\b[0-9]{9,18}\b')
        ],
        "validator": None,
        "requires_context": True,
        "context_hints": ["account number", "a/c no", "bank", "savings a/c", "current a/c", "beneficiary", "sbi", "hdfc", "icici", "axis", "account holder"]
    },
    "IFSC": {
        "category": "FINANCIAL",
        "label": "IFSC Code",
        "severity": "MEDIUM",
        "weight": 12,
        "icon": "🏛️",
        "regex": [
            re.compile(r'\b[A-Z]{4}0[A-Z0-9]{6}\b')
        ],
        "validator": None,
        "context_hints": ["ifsc", "ifsc code", "rtgs", "neft", "branch code"]
    },
    "UPI_ID": {
        "category": "FINANCIAL",
        "label": "UPI Virtual ID",
        "severity": "HIGH",
        "weight": 18,
        "icon": "⚡",
        "regex": [
            re.compile(r'\b[a-zA-Z0-9.\-_]{2,256}@(okaxis|okhdfcbank|okicici|oksbi|paytm|ybl|apl|ibl|upi|axl)\b'),
            re.compile(r'\b[a-zA-Z0-9.\-_]{3,49}@[a-zA-Z]{3,}\b')
        ],
        "validator": None,
        "context_hints": ["upi", "gpay", "phonepe", "paytm", "bhim", "vpa"]
    },

    # Communications & Personal Contact
    "EMAIL": {
        "category": "CONTACT",
        "label": "Email Address",
        "severity": "HIGH",
        "weight": 15,
        "icon": "📧",
        "regex": [
            re.compile(r'\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b')
        ],
        "validator": None,
        "context_hints": ["email", "mail", "e-mail", "contact", "reach me at"]
    },
    "PHONE": {
        "category": "CONTACT",
        "label": "Phone Number",
        "severity": "HIGH",
        "weight": 15,
        "icon": "📱",
        "regex": [
            re.compile(r'(?:\+91[\-\s]?)?[6-9]\d{9}\b'),
            re.compile(r'\b(?:\+1[\-\s]?)?\(?\d{3}\)?[\-\s]?\d{3}[\-\s]?\d{4}\b'),
            re.compile(r'\b(?:\+44[\-\s]?)?\(?0?\d{2,4}\)?[\-\s]?\d{3,4}[\-\s]?\d{3,4}\b'),
            re.compile(r'\b(?:tel|mob|mobile|phone|contact)\s*[:\.\-]?\s*(\+?[\d\s\-\(\)]{8,16})\b', re.IGNORECASE)
        ],
        "validator": None,
        "context_hints": ["phone", "mobile", "tel", "contact", "call", "whatsapp"]
    },
    "IP_ADDRESS": {
        "category": "TECHNICAL",
        "label": "IP Address",
        "severity": "MEDIUM",
        "weight": 10,
        "icon": "🌐",
        "regex": [
            re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'),
            re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b')
        ],
        "validator": None,
        "context_hints": ["ip", "ip address", "server", "host", "client ip", "remote host"]
    },
    "MAC_ADDRESS": {
        "category": "TECHNICAL",
        "label": "MAC Address",
        "severity": "LOW",
        "weight": 8,
        "icon": "💻",
        "regex": [
            re.compile(r'\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b')
        ],
        "validator": None,
        "context_hints": ["mac", "mac address", "hardware id", "ethernet adapter"]
    },

    # Demographics & Dates
    "DATE_OF_BIRTH": {
        "category": "DEMOGRAPHIC",
        "label": "Date of Birth",
        "severity": "MEDIUM",
        "weight": 10,
        "icon": "📅",
        "regex": [
            re.compile(r'(?i)(?:dob|date of birth|birth date|born on|b\'day)\s*[:\.\-]?\s*(\d{1,2}[\/\-\.]\d{1,2}[\/\-\.]\d{2,4})\b'),
            re.compile(r'(?i)(?:dob|date of birth|birth date)\s*[:\.\-]?\s*(\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{2,4})\b'),
            re.compile(r'\b(?:0[1-9]|[12][0-9]|3[01])[\/\-.](?:0[1-9]|1[012])[\/\-.](?:19|20)\d\d\b')
        ],
        "validator": None,
        "context_hints": ["dob", "date of birth", "born", "birthday", "birth", "age"]
    }
}

HONORIFICS = [
    "Mr", "Mr.", "Mrs", "Mrs.", "Ms", "Ms.", "Miss", "Dr", "Dr.", "Prof", "Prof.",
    "Shri", "Shree", "Smt", "Kumari", "Master", "Er", "Er.", "Adv", "Adv.", "Capt", "Capt.",
    "Lt", "Col", "Major", "Hon", "Justice", "Sir", "Madam", "Swami", "Father", "Sister"
]

NAME_PREFIX_LABELS = [
    "name", "full name", "candidate name", "patient name", "employee name", "cardholder name",
    "account holder", "authorized signatory", "applicant name", "father's name", "mother's name",
    "spouse name", "customer name", "doctor name", "physician", "manager", "ceo", "director", "applicant"
]

ADDRESS_KEYWORDS = [
    "flat", "apartment", "apt", "plot", "house no", "h.no", "building", "floor", "tower",
    "street", "road", "rd", "cross", "main road", "avenue", "lane", "gali", "marg",
    "nagar", "colony", "society", "layout", "enclave", "vihar", "puram", "baug", "wadi",
    "sector", "block", "phase", "taluk", "tehsil", "district", "dist", "state", "pincode",
    "pin code", "pin", "zip", "zip code", "post office", "near", "opposite", "behind", "opp"
]

INDIAN_CITIES_STATES = [
    "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar", "Chhattisgarh", "Goa", "Gujarat",
    "Haryana", "Himachal Pradesh", "Jharkhand", "Karnataka", "Kerala", "Madhya Pradesh",
    "Maharashtra", "Manipur", "Meghalaya", "Mizoram", "Nagaland", "Odisha", "Punjab",
    "Rajasthan", "Sikkim", "Tamil Nadu", "Telangana", "Tripura", "Uttar Pradesh",
    "Uttarakhand", "West Bengal", "Delhi", "Jammu and Kashmir", "Ladakh", "Chandigarh",
    "Puducherry", "Pune", "Mumbai", "Bangalore", "Bengaluru", "Hyderabad", "Chennai",
    "Kolkata", "Ahmedabad", "Jaipur", "Surat", "Lucknow", "Kanpur", "Nagpur", "Indore", "Thane",
    "Bhopal", "Visakhapatnam", "Patna", "Vadodara", "Ghaziabad", "Ludhiana", "Agra", "Nashik",
    "Faridabad", "Meerut", "Rajkot", "Varanasi", "Srinagar", "Aurangabad", "Dhanbad", "Amritsar",
    "Navi Mumbai", "Allahabad", "Prayagraj", "Ranchi", "Howrah", "Coimbatore", "Jabalpur", "Gwalior",
    "Noida", "Gurgaon", "Gurugram", "Paris", "London", "New York", "San Francisco", "Berlin", "Tokyo"
]
