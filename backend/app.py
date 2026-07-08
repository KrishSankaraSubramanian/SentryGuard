from flask import Flask, request, jsonify
from flask_cors import CORS
import re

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

    # Urgency Tactics
    "urgent": 10,
    "immediately": 10,
    "act now": 15,
    "limited time": 10,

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

    # Suspicious Links
    "click here": 15,
    "click link": 15

}


# ==============================
# Regex Detection
# ==============================

PHONE_PATTERN = r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b'

EMAIL_PATTERN = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'



# ==============================
# Analyze Messages
# ==============================

@app.route('/api/analyze', methods=['POST'])
def analyze():

    data = request.json


    if not data:
        return jsonify({
            "error":"No message received"
        }),400



    message = data.get(
        "message",
        ""
    ).lower()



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

    if re.search(PHONE_PATTERN,message):

        risk_score += 5

        reasons.append(
            "Contains phone number (+5)"
        )



    # ------------------------------
    # Email Detection
    # ------------------------------

    if re.search(EMAIL_PATTERN,message):

        risk_score += 5

        reasons.append(
            "Contains email address (+5)"
        )



    # ==============================
    # Behavioral Scam Detection
    # ==============================


    # Link + Verification Scam

    if "click" in message and "verify" in message:

        risk_score += 25

        reasons.append(
            "Suspicious link combined with verification request (+25)"
        )



    # Money + Urgency Scam

    if (
        "money" in message
        and
        (
        "urgent" in message
        or
        "immediately" in message
        )
    ):

        risk_score += 25

        reasons.append(
            "Urgent money request pattern detected (+25)"
        )



    # Gift Card Scam

    if (
        "gift card" in message
        and
        (
        "send" in message
        or
        "buy" in message
        )
    ):

        risk_score += 30

        reasons.append(
            "Gift card payment scam pattern detected (+30)"
        )



    # Cap score

    risk_score = min(
        risk_score,
        100
    )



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


    elif "bitcoin" in message:

        category = "Cryptocurrency Scam"


    elif (
        "irs" in message
        or
        "tax refund" in message
    ):

        category = "Government Scam"


    elif (
        "verify" in message
        or
        "password" in message
    ):

        category = "Phishing Scam"


    elif (
        "free money" in message
    ):

        category = "Money Scam"



    # ==============================
    # Recommendation
    # ==============================


    if risk_score >= 50:

        recommendation = (
            "This message shows strong scam indicators. "
            "Do not click links, send money, or share personal information."
        )


    elif risk_score >=20:

        recommendation = (
            "This message has suspicious characteristics. "
            "Verify the sender before taking any action."
        )


    else:

        recommendation = (
            "This message appears low risk, but always remain cautious online."
        )



    # Confidence score

    confidence = min(
        risk_score + 20,
        99
    )



    return jsonify({

        "risk_score": risk_score,

        "risk_level": risk_level,

        "confidence": confidence,

        "category": category,

        "detected_keywords": detected_keywords,

        "reasons": reasons,

        "recommendation": recommendation

    })



# ==============================
# Submit Community Scam Report
# ==============================


@app.route('/api/report', methods=['POST'])
def report():

    data = request.json


    reports.append({

        "type": data.get("type"),

        "description": data.get("description")

    })


    return jsonify({

        "message":
        "Thank you for helping protect the community."

    })



# ==============================
# Community Dashboard
# ==============================


@app.route('/api/dashboard')
def dashboard():

    categories = {}


    for report in reports:

        scam_type = report["type"]


        categories[scam_type] = (
            categories.get(
                scam_type,
                0
            )
            +
            1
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
    app.run(host="0.0.0.0", port=port)