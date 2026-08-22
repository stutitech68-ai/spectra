"""
PII Sentinel - Risk & Compliance Scoring Engine
Calculates Privacy Risk Score (0-100), Compliance violation status (GDPR, DPDP Act 2023, HIPAA, PCI-DSS),
and generates audit metrics.
"""

from typing import List, Dict, Any

class RiskScorer:
    def calculate_risk(self, findings: List[Dict[str, Any]], text_length: int = 1000) -> Dict[str, Any]:
        """
        Computes privacy risk score, breakdown by category, severity distribution,
        and legal compliance status.
        """
        if not findings:
            return {
                "score": 0,
                "level": "SAFE",
                "color": "#10B981", # Green
                "total_pii_count": 0,
                "category_breakdown": {},
                "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "compliance": {
                    "dpdp_act_2023": {"compliant": True, "badge": "COMPLIANT", "details": "No Indian citizen PII exposed."},
                    "gdpr": {"compliant": True, "badge": "COMPLIANT", "details": "No personal data exposed."},
                    "hipaa": {"compliant": True, "badge": "COMPLIANT", "details": "No Protected Health Information (PHI) found."},
                    "pci_dss": {"compliant": True, "badge": "COMPLIANT", "details": "No Payment Card data detected."}
                },
                "summary_text": "Zero sensitive PII detected. Document is safe for public distribution."
            }

        total_count = len(findings)
        category_breakdown: Dict[str, int] = {}
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        total_weight = 0

        has_gov_id = False
        has_card = False
        has_medical = False
        has_indian_id = False
        has_contact = False

        for item in findings:
            cat = item.get("category", "OTHER")
            category_breakdown[cat] = category_breakdown.get(cat, 0) + 1

            sev = item.get("severity", "MEDIUM")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            total_weight += item.get("weight", 10)

            # Check compliance triggers
            ptype = item.get("type", "")
            if cat == "GOVERNMENT_ID":
                has_gov_id = True
                if ptype in ["AADHAAR", "PAN", "VOTER_ID", "DRIVING_LICENSE", "PASSPORT_IN"]:
                    has_indian_id = True
            if ptype == "CREDIT_CARD" or cat == "FINANCIAL":
                has_card = True
            if cat == "MEDICAL" or ptype in ["BLOOD_GROUP", "MEDICAL_DIAGNOSIS"]:
                has_medical = True
            if cat == "CONTACT":
                has_contact = True

        # Compute normalized score between 0 and 100
        # Base formula: combination of max severity + total weight density
        critical_count = severity_counts.get("CRITICAL", 0)
        high_count = severity_counts.get("HIGH", 0)

        # Baseline score calculation
        base_score = 0
        if critical_count > 0:
            base_score = 70 + min(25, critical_count * 8)
        elif high_count > 0:
            base_score = 45 + min(35, high_count * 6)
        else:
            base_score = min(50, total_weight)

        # Cap between 10 and 100
        final_score = min(100, max(15, base_score + min(15, total_count * 2)))

        if final_score >= 80:
            level = "CRITICAL"
            color = "#EF4444" # Red
        elif final_score >= 60:
            level = "HIGH"
            color = "#F97316" # Orange
        elif final_score >= 35:
            level = "MEDIUM"
            color = "#F59E0B" # Amber
        else:
            level = "LOW"
            color = "#3B82F6" # Blue

        # Compliance Status Determination
        dpdp_compliant = not (has_indian_id or (has_contact and total_count > 3))
        gdpr_compliant = total_count == 0
        hipaa_compliant = not has_medical
        pci_compliant = not (has_card and any(f.get("type") == "CREDIT_CARD" for f in findings))

        compliance = {
            "dpdp_act_2023": {
                "compliant": dpdp_compliant,
                "badge": "COMPLIANT" if dpdp_compliant else "VIOLATION RISK",
                "details": "Indian Digital Personal Data Protection Act: " + ("Aadhaar/PAN or high-density citizen data detected without consent masking." if not dpdp_compliant else "No direct violation detected.")
            },
            "gdpr": {
                "compliant": gdpr_compliant,
                "badge": "COMPLIANT" if gdpr_compliant else "VIOLATION RISK",
                "details": "EU General Data Protection Regulation (GDPR Art. 4/9): " + (f"{total_count} unencrypted personal data instances." if not gdpr_compliant else "Clear.")
            },
            "hipaa": {
                "compliant": hipaa_compliant,
                "badge": "COMPLIANT" if hipaa_compliant else "VIOLATION RISK",
                "details": "Health Insurance Portability and Accountability Act: " + ("Contains unmasked PHI (Protected Health Information)." if not hipaa_compliant else "No medical PHI.")
            },
            "pci_dss": {
                "compliant": pci_compliant,
                "badge": "COMPLIANT" if pci_compliant else "VIOLATION RISK",
                "details": "Payment Card Industry DSS (Req. 3.4): " + ("Primary Account Number (PAN) / Cardholder data exposed unencrypted." if not pci_compliant else "No payment card exposure.")
            }
        }

        summary = f"Privacy Risk: {final_score}/100 — {level}. Found {total_count} PII items ({critical_count} critical, {high_count} high-severity)."

        return {
            "score": final_score,
            "level": level,
            "color": color,
            "total_pii_count": total_count,
            "category_breakdown": category_breakdown,
            "severity_counts": severity_counts,
            "compliance": compliance,
            "summary_text": summary
        }
