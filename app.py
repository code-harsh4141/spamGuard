"""
Flask Backend for Spam Email Checker
"""

from flask import Flask, render_template, request, jsonify
from spam_detector import check_spam

app = Flask(__name__)

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/api/check", methods=["POST"])
def check_email():
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400
    
    subject = data.get("subject", "")
    body = data.get("body", "")
    
    result = check_spam(subject, body)
    return jsonify(result)

@app.route("/api/analyze-samples", methods=["GET"])
def analyze_samples():
    """Analyze built-in sample emails and return results."""
    samples = [
        {
            "name": "Lottery Scam",
            "subject": "CONGRATULATIONS! You Won $5,000,000 Lottery Prize!",
            "body": "Dear Friend, We are pleased to inform you that your email address has won $5,000,000 in our international lottery. Click here to claim your prize immediately! Act now before it expires! Contact our agent with your bank account details."
        },
        {
            "name": "Normal Work Email",
            "subject": "Project Status Update - Q4 Roadmap",
            "body": "Hi Team,\n\nPlease find attached the updated Q4 roadmap. We need to review the milestones before Friday's meeting.\n\nLet me know if you have any questions.\n\nBest regards,\nSarah"
        },
        {
            "name": "Phishing Attempt",
            "subject": "Security Alert: Your Account Will Be Suspended",
            "body": "Dear valued customer, we detected unauthorized access to your account. Please verify your account by clicking below and update your information within 24 hours or your account will be suspended."
        },
    ]
    
    results = []
    for sample in samples:
        result = check_spam(sample["subject"], sample["body"])
        result["name"] = sample["name"]
        result["subject"] = sample["subject"]
        results.append(result)
    
    return jsonify(results)

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)

