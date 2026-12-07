import re
import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure",
    "account", "password", "banking",
    "signin", "confirm", "wallet"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly"
]

def check_url(url):

    url = url.strip()

    result = {
        "url": url,
        "domain": "",
        "protocol": "",
        "score": 0,
        "risk": "",
        "reasons": []
    }

    if not url:
        result["risk"] = "Invalid"
        result["reasons"].append("Empty URL")
        return result

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname

    if not domain or "." not in domain:
        result["risk"] = "Invalid"
        result["reasons"].append("Invalid domain")
        return result

    result["domain"] = domain
    result["protocol"] = parsed.scheme.upper()

    score = 0
    reasons = []

    # HTTPS check
    if parsed.scheme != "https":
        score += 15
        reasons.append("HTTPS is not used")

    # IP address check
    try:
        ipaddress.ip_address(domain)
        score += 25
        reasons.append("IP address used instead of domain")
    except ValueError:
        pass

    # URL length
    if len(url) > 75:
        score += 15
        reasons.append("Unusually long URL")

    # @ symbol
    if "@" in url:
        score += 20
        reasons.append("Contains @ symbol")

    # Suspicious keywords
    found_words = [
        word for word in SUSPICIOUS_WORDS
        if word in url.lower()
    ]

    if found_words:
        score += 10
        reasons.append(
            "Suspicious keywords: " + ", ".join(found_words)
        )

    # Domain hyphens
    if domain.count("-") >= 2:
        score += 15
        reasons.append("Multiple hyphens in domain")

    # URL shorteners
    if domain.lower() in SHORTENERS:
        score += 20
        reasons.append("URL shortening service detected")

    score = min(score, 100)

    if score >= 50:
        risk = "HIGH RISK"
    elif score >= 25:
        risk = "MEDIUM RISK"
    else:
        risk = "LOW RISK"

    if not reasons:
        reasons.append("No suspicious indicators detected")

    result["score"] = score
    result["risk"] = risk
    result["reasons"] = reasons

    return result