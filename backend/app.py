from flask import Flask, request, jsonify
from flask_cors import CORS
import re
import ipaddress
from urllib.parse import urlparse
from difflib import SequenceMatcher
import os

app = Flask(__name__)
CORS(app)

# Community reports are stored in memory. They reset when the service restarts.
reports = []

# Weighted message indicators. These are heuristic points, not probabilities.
SCAM_INDICATORS = {
    # Account phishing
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

    # Urgency
    "urgent": 10,
    "immediately": 10,
    "act now": 15,
    "limited time": 10,
    "within 24 hours": 10,
    "right away": 10,
    "expires today": 10,

    # Financial scams
    "gift card": 30,
    "wire money": 30,
    "western union": 25,
    "bitcoin": 20,
    "free money": 25,

    # Government scams
    "irs": 20,
    "social security": 20,
    "tax refund": 20,

    # Social engineering
    "dear customer": 10,
    "dear user": 10,
    "claim prize": 20,
    "winner": 15,
    "reply yes": 10,
    "reply with yes": 10,

    # Link phrases
    "click here": 15,
    "click link": 15,
    "verify at": 10,
    "verification link": 15,
}

PHONE_PATTERN = r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b"

EMAIL_PATTERN = (
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

URL_PATTERN = r"https?://[^\s<>\"']+|www\.[^\s<>\"']+"

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "buff.ly",
}


# ==========================================
# Trusted Organization Reference Database
# ==========================================
# These are manually maintained reference domains.
# They are not a live verified list of website ownership.

TRUSTED_ORGANIZATIONS = {
    "paypal.com": {
        "name": "PayPal",
        "category": "Payments"
    },
    "bankofamerica.com": {
        "name": "Bank of America",
        "category": "Bank"
    },
    "chase.com": {
        "name": "Chase",
        "category": "Bank"
    },
    "wellsfargo.com": {
        "name": "Wells Fargo",
        "category": "Bank"
    },
    "capitalone.com": {
        "name": "Capital One",
        "category": "Bank"
    },
    "citibank.com": {
        "name": "Citi",
        "category": "Bank"
    },
    "usbank.com": {
        "name": "U.S. Bank",
        "category": "Bank"
    },
    "pnc.com": {
        "name": "PNC",
        "category": "Bank"
    },
    "discover.com": {
        "name": "Discover",
        "category": "Bank/Financial"
    },
    "americanexpress.com": {
        "name": "American Express",
        "category": "Financial"
    },
    "visa.com": {
        "name": "Visa",
        "category": "Payments"
    },
    "mastercard.com": {
        "name": "Mastercard",
        "category": "Payments"
    },
    "microsoft.com": {
        "name": "Microsoft",
        "category": "Technology"
    },
    "google.com": {
        "name": "Google",
        "category": "Technology"
    },
    "apple.com": {
        "name": "Apple",
        "category": "Technology"
    },
    "amazon.com": {
        "name": "Amazon",
        "category": "Retail"
    },
    "irs.gov": {
        "name": "IRS",
        "category": "Government"
    },
    "ssa.gov": {
        "name": "Social Security Administration",
        "category": "Government"
    },
}

BANK_DOMAINS = {
    domain
    for domain, info in TRUSTED_ORGANIZATIONS.items()
    if info["category"] in {
        "Bank",
        "Bank/Financial",
        "Financial",
        "Payments"
    }
}


# ==========================================
# Domain Helper Functions
# ==========================================

def normalize_domain_name(hostname):
    """Lowercase a hostname and remove a trailing dot."""
    return (hostname or "").strip().lower().rstrip(".")


def trusted_domain_match(hostname, trusted_domain):
    """Match an exact domain or a valid subdomain."""
    return (
        hostname == trusted_domain
        or hostname.endswith("." + trusted_domain)
    )


def closest_trusted_brand(hostname):
    """
    Find the closest reference organization name.

    This is a similarity heuristic, not proof of impersonation.
    """
    host_parts = hostname.split(".")

    candidate = (
        ".".join(host_parts[-2:])
        if len(host_parts) >= 2
        else hostname
    )

    candidate_label = candidate.split(".")[0]

    best = None
    best_ratio = 0.0

    for trusted_domain, info in TRUSTED_ORGANIZATIONS.items():
        trusted_label = trusted_domain.split(".")[0]

        ratio = SequenceMatcher(
            None,
            candidate_label,
            trusted_label
        ).ratio()

        token_in_host = trusted_label in hostname.replace("-", "")

        if token_in_host and ratio < 0.70:
            ratio = 0.70

        if ratio > best_ratio:
            best_ratio = ratio
            best = (
                trusted_domain,
                info,
                ratio,
                token_in_host
            )

    return best


# ==========================================
# Domain Impersonation Analysis
# ==========================================

def analyze_domain(hostname):
    """Check a hostname for trusted-domain matches and lookalikes."""

    hostname = normalize_domain_name(hostname)

    findings = []
    domain_points = 0
    matched_brand = None
    brand_category = None
    impersonation = False
    match_type = "No trusted organization match"

    if not hostname:
        return {
            "domain": hostname,
            "domain_risk": 0,
            "findings": findings,
            "matched_brand": matched_brand,
            "brand_category": brand_category,
            "impersonation": impersonation,
            "match_type": match_type
        }

    # Check if the hostname belongs to an exact reference domain
    # or a subdomain of that reference domain.
    for trusted_domain, info in TRUSTED_ORGANIZATIONS.items():

        if trusted_domain_match(hostname, trusted_domain):

            matched_brand = info["name"]
            brand_category = info["category"]

            match_type = "Exact trusted domain or subdomain match"

            findings.append(
                f"Hostname matches the reference domain for {info['name']}"
            )

            break

    # If there was no official-domain match, look for brand similarity.
    if matched_brand is None:

        best = closest_trusted_brand(hostname)

        if best:

            trusted_domain, info, similarity, token_in_host = best

            trusted_label = trusted_domain.split(".")[0]

            host_label = hostname.replace("-", "").replace(".", "")

            compact_trusted_label = trusted_label.replace("-", "")

            direct_brand_mention = (
                compact_trusted_label in host_label
            )

            if similarity >= 0.78 or direct_brand_mention:

                matched_brand = info["name"]
                brand_category = info["category"]
                impersonation = True

                match_type = "Possible brand/domain impersonation"

                findings.append(
                    f"Hostname resembles {info['name']}, but does not "
                    f"match its reference domain ({trusted_domain})"
                )

                if info["category"] in {
                    "Bank",
                    "Bank/Financial",
                    "Financial",
                    "Payments"
                }:
                    domain_points += 30
                else:
                    domain_points += 25

            elif similarity >= 0.72:

                findings.append(
                    f"Hostname is somewhat similar to a reference "
                    f"domain for {info['name']}"
                )

                domain_points += 10

    # Give financial-service impersonation an additional warning.
    if impersonation and brand_category in {
        "Bank",
        "Bank/Financial",
        "Financial",
        "Payments"
    }:

        findings.append(
            "Possible financial-service impersonation: "
            "treat this link with extra caution"
        )

        domain_points += 10

    # Internationalized/encoded hostname warning.
    if "xn--" in hostname:

        findings.append(
            "Hostname contains encoded internationalized-domain labels; "
            "visual characters may be deceptive"
        )

        domain_points += 5

    return {
        "domain": hostname,
        "domain_risk": min(domain_points, 45),
        "findings": findings,
        "matched_brand": matched_brand,
        "brand_category": brand_category,
        "impersonation": impersonation,
        "match_type": match_type,
    }


# ==========================================
# URL Analysis
# ==========================================

def analyze_urls(message):

    urls = re.findall(
        URL_PATTERN,
        message,
        flags=re.IGNORECASE
    )

    url_results = []
    total_url_points = 0

    for raw_url in urls:

        # Remove punctuation attached to the end of a URL.
        url = raw_url.rstrip(".,!?;:)]}")

        # Allow www links to be parsed.
        if url.lower().startswith("www."):
            url = "http://" + url

        parsed = urlparse(url)

        hostname = normalize_domain_name(parsed.hostname)

        if not hostname:
            continue

        findings = []
        url_points = 0

        # Domain impersonation analysis
        domain_info = analyze_domain(hostname)

        findings.extend(domain_info["findings"])

        url_points += domain_info["domain_risk"]

        # IP address instead of a normal domain
        try:

            ipaddress.ip_address(hostname)

            findings.append(
                "Website uses an IP address instead of a domain name"
            )

            url_points += 15

        except ValueError:
            pass

        # URL shortener detection
        if hostname in URL_SHORTENERS:

            findings.append(
                "Uses a URL shortening service; final destination is hidden"
            )

            url_points += 10

        # HTTP instead of HTTPS
        if parsed.scheme.lower() == "http":

            findings.append(
                "Link does not use HTTPS"
            )

            url_points += 5

        # Embedded username/password
        if parsed.username is not None or parsed.password is not None:

            findings.append(
                "URL contains unexpected login-information formatting"
            )

            url_points += 20

        # Long subdomain structure
        if len(hostname.split(".")) >= 5:

            findings.append(
                "Domain has an unusually long subdomain structure"
            )

            url_points += 5

        # Nonstandard port
        try:

            port = parsed.port

            if port is not None and port not in (80, 443):

                findings.append(
                    "URL uses a non-standard port"
                )

                url_points += 5

        except ValueError:

            findings.append(
                "URL contains an invalid port format"
            )

            url_points += 5

        # Unusually long URL
        if len(url) > 150:

            findings.append(
                "URL is unusually long"
            )

            url_points += 3

        # Limit each URL score
        url_points = min(url_points, 45)

        total_url_points += url_points

        url_results.append({
            "url": url,
            "domain": domain_info["domain"],
            "risk_score": url_points,
            "domain_risk": domain_info["domain_risk"],
            "findings": findings,
            "matched_brand": domain_info["matched_brand"],
            "brand_category": domain_info["brand_category"],
            "impersonation": domain_info["impersonation"],
            "match_type": domain_info["match_type"],
        })

    # Limit total URL contribution to the message score
    total_url_points = min(total_url_points, 45)

    return url_results, total_url_points


# ==========================================
# Analyze Messages
# ==========================================

@app.route("/api/analyze", methods=["POST"])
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
                f"{indicator} detected (+{points})"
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

    has_url = bool(url_results)

    if has_url and url_points:

        risk_score += url_points

        reasons.append(
            f"URL analysis detected warning signs (+{url_points})"
        )

    for url_result in url_results:

        for finding in url_result["findings"]:

            reasons.append(
                f"URL warning: {finding}"
            )

    # ==================================
    # Behavioral Scam Detection
    # ==================================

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

    # ==================================
    # Risk Level
    # ==================================

    if risk_score >= 50:
        risk_level = "High Risk"

    elif risk_score >= 20:
        risk_level = "Medium Risk"

    else:
        risk_level = "Low Risk"

    # ==================================
    # Scam Category
    # ==================================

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

    # ==================================
    # Recommendation
    # ==================================

    if risk_score >= 50:

        recommendation = (
            "This message shows multiple scam warning signs. "
            "Do not click links, send money, or share personal information. "
            "Verify independently using the organization's official app, "
            "website address, or phone number you already trust."
        )

    elif risk_score >= 20:

        recommendation = (
            "This message has suspicious characteristics. "
            "Verify the sender independently before taking any action."
        )

    else:

        recommendation = (
            "Few scam indicators were detected, but that does not prove "
            "the message or link is safe. Be cautious with unexpected links."
        )

    # This is not a statistical confidence probability.
    indicator_strength = min(risk_score + 20, 99)

    # ==================================
    # Return Results
    # ==================================

    return jsonify({

        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence": indicator_strength,
        "indicator_strength": indicator_strength,
        "confidence_note": (
            "Indicator-strength estimate only; "
            "not a statistical confidence probability."
        ),
        "category": category,
        "detected_keywords": detected_keywords,
        "reasons": reasons,
        "recommendation": recommendation,
        "url_results": url_results,
        "url_points": url_points,

    })


# ==========================================
# Submit Community Scam Report
# ==========================================

@app.route("/api/report", methods=["POST"])
def report():

    data = request.get_json(silent=True)

    if not data:
        return jsonify({
            "error": "No report data received"
        }), 400

    scam_type = data.get("scam_type") or data.get("type") or ""

    description = data.get("description", "")

    scam_type = (
        scam_type.strip()
        if isinstance(scam_type, str)
        else ""
    )

    description = (
        description.strip()
        if isinstance(description, str)
        else ""
    )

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


# ==========================================
# Community Dashboard
# ==========================================

@app.route("/api/dashboard")
def dashboard():

    categories = {}

    for community_report in reports:

        scam_type = community_report["type"]

        categories[scam_type] = (
            categories.get(scam_type, 0) + 1
        )

    return jsonify({

        "total_reports": len(reports),
        "categories": categories

    })


# ==========================================
# Run Server
# ==========================================

if __name__ == "__main__":

    port = int(os.environ.get("PORT", 5000))

    app.run(
        host="0.0.0.0",
        port=port
    )


# Had some help with ChatGPT. Overall project logic
# and implementation were made by Krish.