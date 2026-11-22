
from flask import Flask, request, jsonify
from flask_cors import CORS
import re
import ipaddress
from urllib.parse import urlparse

app = Flask(__name__)
CORS(app)


# ==============================
# Community Reports Storage
# ==============================

reports = []


# ==============================
# Weighted Scam Indicators
# ==============================

SCAM_INDICATORS = {

    # Account Phishing
    "verify password": 25,
    "confirm password": 25,
    "verify account": 20,
    "account suspended": 20,
    "unusual activity": 15,
    "verify credentials": 20,
    "unusual login attempt": 20,
    "unauthorized login": 20,
    "account will be suspended": 20,
    "account will be locked": 20,
    "suspended in 24 hours": 20,
    "verify now": 15,
    "keep your account active": 15,
    "confirm your identity": 15,

    # Urgency Tactics
    "urgent": 10,
    "immediately": 10,
    "act now": 15,
    "limited time": 10,
    "within 24 hours": 10,
    "right away": 10,
    "expires today": 10,

    # Financial Scams
    "gift card": 30,
    "wire money": 30,
    "western union": 25,
    "bitcoin": 20,
    "free money": 25,

    # Government Scams
    "irs": 20,
    "social security": 20,
    "tax refund": 20,

    # Social Engineering
    "dear customer": 10,
    "dear user": 10,
    "claim prize": 20,
    "winner": 15,
    "reply yes": 10,
    "reply with yes": 10,

    # Suspicious Links
    "click here": 15,
    "click link": 15,
    "verify at": 10,
    "verification link": 15
}


# ==============================
# Regex Detection
# ==============================

PHONE_PATTERN = r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b'

EMAIL_PATTERN = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'

URL_PATTERN = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'


# ==============================
# URL Detection Settings
# ==============================

URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "buff.ly"
]


# ==============================
# Analyze URL Structure
# ==============================

def analyze_urls(message):

    urls = re.findall(URL_PATTERN, message)

    url_results = []
    total_url_points = 0

    for raw_url in urls:

        # Remove punctuation attached to the URL
        url = raw_url.rstrip(".,!?;:)]}")

        # Add a scheme to www links so Python can parse them
        if url.startswith("www."):
            url = "http://" + url

        parsed = urlparse(url)
        hostname = parsed.hostname

        findings = []
        url_points = 0

        if not hostname:
            continue

        hostname = hostname.lower()

        # IP address instead of a domain name
        try:
            ipaddress.ip_address(hostname)

            findings.append(
                "Website uses an IP address instead of a domain name"
            )
            url_points += 15

        except ValueError:
            pass

        # URL shortening service
        if hostname in URL_SHORTENERS:

            findings.append(
                "Uses a URL shortening service"
            )
            url_points += 15

        # HTTP instead of HTTPS
        if parsed.scheme.lower() == "http":

            findings.append(
                "Link does not use HTTPS"
            )
            url_points += 5

        # Username or password embedded in URL
        if parsed.username is not None or parsed.password is not None:

            findings.append(
                "URL contains unexpected login information formatting"
            )
            url_points += 20

        # Encoded domain characters
        if "xn--" in hostname:

            findings.append(
                "Domain contains encoded characters"
            )
            url_points += 10

        # Large subdomain structure
        domain_parts = hostname.split(".")

        if len(domain_parts) >= 5:

            findings.append(
                "Domain has an unusually long subdomain structure"
            )
            url_points += 10

        # Unusual port number
        try:
            port = parsed.port

            if port is not None and port not in [80, 443]:

                findings.append(
                    "URL uses a non-standard port"
                )
                url_points += 10

        except ValueError:

            findings.append(
                "URL contains an invalid port format"
            )
            url_points += 10

        # Unusually long URL
        if len(url) > 150:

            findings.append(
                "URL is unusually long"
            )
            url_points += 5

        # Limit the score for each URL
        url_points = min(url_points, 35)

        total_url_points += url_points

        url_results.append({

            "url": url,
            "risk_score": url_points,
            "findings": findings

        })

    # Limit total URL contribution to the message score
    total_url_points = min(total_url_points, 40)

    return url_results, total_url_points


# ==============================
# Analyze Messages
# ==============================

@app.route('/api/analyze', methods=['POST'])
def analyze():

    data = request.get_json(silent=True)

    if not data:

        return jsonify({
            "error": "No message received"
        }), 400

    message = data.get("message", "")

    if not isinstance(message, str):

        return jsonify({
            "error": "Message must be text"
        }), 400

    message = message.strip().lower()

    if not message:

        return jsonify({
            "error": "Please enter a message to analyze"
        }), 400

    risk_score = 0
    detected_keywords = []
    reasons = []

    # ------------------------------
    # Weighted Keyword Analysis
    # ------------------------------

    for indicator, points in SCAM_INDICATORS.items():

        if indicator in message:

            risk_score += points
            detected_keywords.append(indicator)

            reasons.append(
                f"{indicator} detected (+ {points})"
            )

    # ------------------------------
    # Phone Detection
    # ------------------------------

    if re.search(PHONE_PATTERN, message):

        risk_score += 5

        reasons.append(
            "Contains phone number (+5)"
        )

    # ------------------------------
    # Email Detection
    # ------------------------------

    if re.search(EMAIL_PATTERN, message):

        risk_score += 5

        reasons.append(
            "Contains email address (+5)"
        )

    # ------------------------------
    # URL Detection
    # ------------------------------

    url_results, url_points = analyze_urls(message)

    has_url = len(url_results) > 0

    if has_url:

        risk_score += url_points

        reasons.append(
            f"URL analysis detected warning signs (+{url_points})"
        )

        for url_result in url_results:

            for finding in url_result["findings"]:

                reasons.append(
                    f"URL warning: {finding}"
                )

    # ==============================
    # Behavioral Scam Detection
    # ==============================

    # Verification request + link
    if (
        has_url
        and (
            "verify" in message
            or "verification" in message
            or "confirm your identity" in message
        )
    ):

        risk_score += 20

        reasons.append(
            "Website link combined with a verification request (+20)"
        )

    # Account threat + urgency
    account_threat = (
        "suspend" in message
        or "locked" in message
        or "lock your account" in message
        or "account will be closed" in message
    )

    urgency = (
        "24 hours" in message
        or "urgent" in message
        or "immediately" in message
        or "act now" in message
        or "right away" in message
        or "today" in message
    )

    if account_threat and urgency:

        risk_score += 15

        reasons.append(
            "Account threat combined with urgency (+15)"
        )

    # Login alert + verification + link
    login_alert = (
        "login attempt" in message
        or "sign in attempt" in message
        or "unusual login" in message
        or "unusual sign in" in message
    )

    verification_request = (
        "verify" in message
        or "verification" in message
        or "confirm your identity" in message
    )

    if login_alert and verification_request and has_url:

        risk_score += 20

        reasons.append(
            "Login alert, verification request, and link combined (+20)"
        )

    # Money + urgency
    if (
        "money" in message
        and (
            "urgent" in message
            or "immediately" in message
        )
    ):

        risk_score += 25

        reasons.append(
            "Urgent money request pattern detected (+25)"
        )

    # Gift card payment pattern
    if (
        "gift card" in message
        and (
            "send" in message
            or "buy" in message
        )
    ):

        risk_score += 30

        reasons.append(
            "Gift card payment scam pattern detected (+30)"
        )

    # ------------------------------
    # Cap Risk Score
    # ------------------------------

    risk_score = min(risk_score, 100)

    # ==============================
    # Risk Level
    # ==============================

    if risk_score >= 50:

        risk_level = "High Risk"

    elif risk_score >= 20:

        risk_level = "Medium Risk"

    else:

        risk_level = "Low Risk"

    # ==============================
    # Scam Category
    # ==============================

    category = "Unknown"

    if "gift card" in message:

        category = "Gift Card Scam"

    elif "bitcoin" in message or "cryptocurrency" in message:

        category = "Cryptocurrency Scam"

    elif (
        "irs" in message
        or "tax refund" in message
        or "social security" in message
    ):

        category = "Government Scam"

    elif (
        "verify" in message
        or "password" in message
        or "login attempt" in message
        or "account suspended" in message
        or "suspend" in message
    ):

        category = "Phishing Scam"

    elif "free money" in message:

        category = "Money Scam"

    # ==============================
    # Recommendation
    # ==============================

    if risk_score >= 50:

        recommendation = (
            "This message shows multiple scam warning signs. "
            "Do not click links, send money, or share personal information. "
            "Verify the message using the company's official website or phone number."
        )

    elif risk_score >= 20:

        recommendation = (
            "This message has suspicious characteristics. "
            "Verify the sender independently before taking any action."
        )

    else:

        recommendation = (
            "Few scam indicators were detected, but this does not prove "
            "the message is safe. Be cautious with unexpected messages and links."
        )

    # ==============================
    # Confidence Estimate
    # ==============================

    confidence = min(risk_score + 20, 99)

    # ==============================
    # Return Results
    # ==============================

    return jsonify({

        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence": confidence,
        "category": category,
        "detected_keywords": detected_keywords,
        "reasons": reasons,
        "recommendation": recommendation,
        "url_results": url_results,
        "url_points": url_points

    })


# ==============================
# Submit Community Scam Report
# ==============================

@app.route('/api/report', methods=['POST'])
def report():

    data = request.get_json(silent=True)

    if not data:

        return jsonify({
            "error": "No report data received"
        }), 400

    scam_type = data.get("scam_type") or data.get("type") or ""
    description = data.get("description", "")

    scam_type = scam_type.strip() if isinstance(scam_type, str) else ""
    description = description.strip() if isinstance(description, str) else ""

    if not scam_type or not description:

        return jsonify({
            "error": "Please provide a scam type and description"
        }), 400

    reports.append({

        "type": scam_type,
        "description": description

    })

    return jsonify({

        "message": "Thank you for helping protect the community."

    }), 200


# ==============================
# Community Dashboard
# ==============================

@app.route('/api/dashboard')
def dashboard():

    categories = {}

    for report in reports:

        scam_type = report["type"]

        categories[scam_type] = (
            categories.get(scam_type, 0) + 1
        )

    return jsonify({

        "total_reports": len(reports),
        "categories": categories

    })


# ==============================
# Run Server
# ==============================

import os

if __name__ == "__main__":

    port = int(os.environ.get("PORT", 5000))

    app.run(
        host="0.0.0.0",
        port=port
    )

# Had some help with chatgpt. But Overall logic and code was made by Krish