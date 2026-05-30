import re

suspicious_keywords = [
    "urgent", "verify", "login", "password",
    "bank", "winner", "claim", "security alert",
    "account suspended", "click here"
]

suspicious_tlds = [
    ".xyz", ".tk", ".top", ".biz", ".club"
]

def detect_phishing(email):

    score = 0

    # Keyword check
    for word in suspicious_keywords:
        if word.lower() in email.lower():
            score += 2

    # URL detection
    urls = re.findall(r'https?://[^\s]+', email)

    score += len(urls)

    # Suspicious domains
    for tld in suspicious_tlds:
        if tld in email.lower():
            score += 3

    # Exclamation marks
    score += email.count("!")

    # ALL CAPS words
    caps = re.findall(r'\b[A-Z]{3,}\b', email)
    score += len(caps)

    return score

print("===== PHISHING EMAIL DETECTOR =====")

email = input("\nPaste Email Content:\n")

risk_score = detect_phishing(email)

print("\nRisk Score:", risk_score)

if risk_score >= 10:
    print("⚠ HIGH RISK PHISHING EMAIL")

elif risk_score >= 5:
    print("⚠ SUSPICIOUS EMAIL")

else:
    print("✅ SAFE EMAIL")