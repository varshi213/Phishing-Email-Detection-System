
import re
import ipaddress
from urllib.parse import urlparse

print("========================================")
print("   PHISHING EMAIL DETECTION SYSTEM")
print("========================================")

# Get email from user
email = input("\nEnter an email message: ")
email_lower = email.lower()

# Suspicious words and risk points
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

# Find URLs in the email
url_pattern = r'https?://[^\s]+|www\.[^\s]+'
urls = re.findall(url_pattern, email, re.IGNORECASE)

# Examine each URL
for url in urls:

    # Remove punctuation at the end
    url = url.rstrip(".,!?;:)']\"")

    detected_urls.append(url)

    # Add scheme if URL starts with www
    if url.lower().startswith("www."):
        url = "http://" + url

    parsed_url = urlparse(url)
    hostname = parsed_url.hostname or ""

    # Check HTTP connection
    if parsed_url.scheme == "http":
        risk_score += 10
        url_warnings.append("URL uses HTTP instead of HTTPS")

    # Check for @ symbol
    if "@" in parsed_url.netloc:
        risk_score += 30
        url_warnings.append("URL contains an @ symbol")

    # Check whether hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        risk_score += 25
        url_warnings.append("URL uses an IP address")
    except ValueError:
        pass

    # Check suspicious words in hostname
    suspicious_url_words = ["login", "verify", "secure", "account"]

    if any(word in hostname.lower()
           for word in suspicious_url_words):
        risk_score += 10
        url_warnings.append(
            "URL contains suspicious words in its hostname"
        )

    # Check URL length
    if len(url) > 75:
        risk_score += 10
        url_warnings.append("URL is unusually long")

# Limit total risk score
risk_score = min(risk_score, 100)

# Display results
print("\n========== ANALYSIS RESULT ==========")

print("Risk Score:", risk_score, "/ 100")

if risk_score >= 50:
    print("Risk Level: HIGH RISK")
elif risk_score >= 20:
    print("Risk Level: SUSPICIOUS")
else:
    print("Risk Level: LOW RISK")

# Display suspicious words
print("\nSuspicious words found:")

if detected_words:
    for word in detected_words:
        print("-", word)
else:
    print("No known suspicious words found.")

# Display URLs
print("\nURLs found:")

if detected_urls:
    for url in detected_urls:
        print("-", url)
else:
    print("No URLs found.")

# Display URL warnings
print("\nURL Security Warnings:")

if url_warnings:
    for warning in url_warnings:
        print("-", warning)
else:
    print("No URL warning indicators found.")

print("\n====================================")
print("       EMAIL ANALYSIS COMPLETED")
print("====================================")
