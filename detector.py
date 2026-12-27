
import re
import ipaddress
from urllib.parse import urlparse


def analyze_email(email):

    email_lower = email.lower()

    suspicious_words = {
        "urgent": 15,
        "immediately": 15,
        "verify your account": 25,
        "account suspended": 25,
        "free prize": 20,
        "winner": 15,
        "lottery": 20,
        "click here": 15,
        "password": 20,
        "bank details": 25,
        "claim your prize": 20
    }

    risk_score = 0
    detected_words = []
    detected_urls = []
    url_warnings = []

    # Check suspicious words
    for word, points in suspicious_words.items():

        if word in email_lower:
            risk_score += points
            detected_words.append(word)

    # Find URLs
    url_pattern = r'https?://[^\s]+|www\.[^\s]+'
    urls = re.findall(url_pattern, email, re.IGNORECASE)

    for original_url in urls:

        url = original_url.rstrip(".,!?;:)']\"")

        detected_urls.append(url)

        if url.lower().startswith("www."):
            url = "http://" + url

        parsed_url = urlparse(url)
        hostname = parsed_url.hostname or ""

        if parsed_url.scheme == "http":
            risk_score += 10
            url_warnings.append(
                f"{original_url}: Uses HTTP"
            )

        if "@" in parsed_url.netloc:
            risk_score += 30
            url_warnings.append(
                f"{original_url}: Contains @ symbol"
            )

        try:
            ipaddress.ip_address(hostname)
            risk_score += 25
            url_warnings.append(
                f"{original_url}: Uses an IP address"
            )
        except ValueError:
            pass

        suspicious_url_words = [
            "login", "verify", "secure", "account"
        ]

        if any(word in hostname.lower()
               for word in suspicious_url_words):

            risk_score += 10
            url_warnings.append(
                f"{original_url}: Suspicious hostname wording"
            )

        if len(url) > 75:
            risk_score += 10
            url_warnings.append(
                f"{original_url}: Unusually long URL"
            )

    # Limit score
    risk_score = min(risk_score, 100)

    # Determine risk level
    if risk_score >= 50:
        risk_level = "HIGH RISK"

    elif risk_score >= 20:
        risk_level = "SUSPICIOUS"

    else:
        risk_level = "LOW RISK"

    return {
        "score": risk_score,
        "level": risk_level,
        "words": detected_words,
        "urls": detected_urls,
        "warnings": url_warnings
    }
