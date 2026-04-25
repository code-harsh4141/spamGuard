"""
Advanced Spam Email Detection Engine
Uses rule-based scoring with multiple heuristics.
"""

import re
from typing import Dict, List, Tuple

# High-risk spam keywords with weights
SPAM_KEYWORDS = {
    # Financial scams
    "urgent": 15, "free money": 30, "win": 15, "winner": 20, "lottery": 25,
    "jackpot": 25, "prize": 15, "cash prize": 25, "million dollars": 30,
    "inheritance": 25, "wire transfer": 20, "bank account": 10,
    "credit card": 10, "debit card": 10, "ssn": 25, "social security": 25,
    "tax refund": 20, "irs": 15, "lottery winner": 35,
    # Phishing
    "verify your account": 25, "account suspended": 20, "security alert": 15,
    "unauthorized access": 20, "confirm your": 15, "update your information": 15,
    "click here": 15, "click below": 10, "login to": 10, "sign in": 5,
    "password expired": 20, "reset password": 10,
    # Nigerian prince / advance fee
    "nigerian": 25, "prince": 15, "dear friend": 15, "business proposal": 20,
    "mutual benefit": 20, "foreign partner": 20, "next of kin": 20,
    "offshore account": 20, "fund transfer": 15, "transaction": 5,
    # Medical / Health scams
    "lose weight": 15, "weight loss": 15, "miracle cure": 25, "viagra": 20,
    "cialis": 20, "no prescription": 25, "cheap meds": 20, "act now": 20,
    "limited time": 15, "exclusive deal": 15,
    # Urgency / pressure
    "act immediately": 25, "expires today": 20, "24 hours": 15, "hurry": 15,
    "dont wait": 15, "last chance": 20, "final notice": 20, "warning": 10,
    "alert": 5, "important": 5,
    # Misc scams
    "earn extra cash": 20, "work from home": 15, "make money fast": 25,
    "double your": 20, "guaranteed": 15, "no risk": 20, "100% free": 15,
    "click here now": 20, "call now": 15, "order now": 10,
    "not junk": 20, "this is not spam": 30, "not a scam": 25,
    "confidential": 10, "top secret": 15, "hidden charges": 15,
    "pre-approved": 15, "no obligation": 10, "risk free": 15,
    "investment opportunity": 20, "get rich": 25, "fast cash": 20,
}

SUSPICIOUS_PATTERNS = [
    (r"\$\d+[\d,]*(?:\.\d+)?", "Large dollar amounts", 10),
    (r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", "Credit card number pattern", 25),
    (r"https?://\S+", "Contains links", 5),
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "Contains email address", 5),
    (r"\b\d{3}[\s-]?\d{3}[\s-]?\d{4}\b", "Phone number pattern", 10),
    (r"\b[A-Z]{5,}\b", "All caps words", 3),
    (r"[!]{2,}", "Multiple exclamation marks", 10),
    (r"[?]{2,}", "Multiple question marks", 5),
    (r"\$\$+", "Multiple dollar signs", 10),
    (r"\b(?:https?://|www\.)[^\s]+", "URL in text", 5),
]

LEGITIMATE_INDICATORS = {
    "meeting": -5, "schedule": -5, "agenda": -5, "minutes": -5,
    "project": -3, "deadline": -3, "report": -3, "team": -3,
    "regards": -5, "sincerely": -5, "best regards": -5,
    "hello": -2, "hi": -2, "thank you": -3, "thanks": -2,
    "please find attached": -5, "attached": -3,
    "follow up": -3, "following up": -3, "touching base": -3,
    "contract": -3, "invoice": -3, "proposal": -3, "quotation": -3,
    "interview": -3, "offer letter": -5, "onboarding": -5,
    "unsubscribe": -10, "privacy policy": -5, "terms of service": -5,
}


def _keyword_findings(text: str) -> Tuple[int, List[Tuple[str, int]]]:
    delta = 0
    findings: List[Tuple[str, int]] = []

    for keyword, weight in SPAM_KEYWORDS.items():
        if keyword in text:
            count = text.count(keyword)
            added = weight * min(count, 3)
            delta += added
            findings.append((f"Spam keyword detected: '{keyword}'", added))

    return delta, findings


def _pattern_findings(text_original: str) -> Tuple[int, List[Tuple[str, int]]]:
    delta = 0
    findings: List[Tuple[str, int]] = []

    for pattern, description, weight in SUSPICIOUS_PATTERNS:
        matches = re.findall(pattern, text_original, re.IGNORECASE)
        if matches:
            count = len(matches)
            added = weight * min(count, 5)
            delta += added
            findings.append((f"{description}: {count} found", added))

    return delta, findings


def _legitimate_findings(text: str) -> Tuple[int, List[Tuple[str, int]]]:
    delta = 0
    findings: List[Tuple[str, int]] = []

    for indicator, weight in LEGITIMATE_INDICATORS.items():
        if indicator in text:
            count = text.count(indicator)
            reduced = weight * min(count, 3)
            delta += reduced
            findings.append((f"Legitimate indicator: '{indicator}'", reduced))

    return delta, findings


def _structural_findings(
    subject: str,
    body: str,
    text_original: str,
) -> Tuple[int, List[Tuple[str, int]], int, int]:
    delta = 0
    findings: List[Tuple[str, int]] = []
    words = text_original.split()
    word_count = len(words)

    if words:
        caps_words = [word for word in words if word.isupper() and len(word) > 2]
        caps_ratio = len(caps_words) / word_count
        if caps_ratio > 0.3:
            added = int(20 * caps_ratio)
            delta += added
            findings.append((f"High ALL CAPS usage ({int(caps_ratio * 100)}%)", added))

    exclamation_count = text_original.count("!")
    if exclamation_count > 3:
        added = min((exclamation_count - 3) * 3, 15)
        delta += added
        findings.append((f"Excessive exclamation marks ({exclamation_count})", added))

    url_count = len(re.findall(r"https?://\S+", text_original, re.IGNORECASE))
    if word_count > 0:
        link_density = url_count / word_count
        if link_density > 0.1:
            added = int(15 * link_density)
            delta += added
            findings.append((f"High link density ({url_count} URLs)", added))

    if subject.isupper() and len(subject) > 5:
        delta += 15
        findings.append(("Subject line is ALL CAPS", 15))

    if len(body.strip()) < 20:
        delta += 10
        findings.append(("Very short email body", 10))

    html_tags = len(re.findall(r"<\w+", body))
    if html_tags > 5:
        added = min(html_tags * 2, 15)
        delta += added
        findings.append((f"Heavy HTML content ({html_tags} tags)", added))

    return delta, findings, word_count, url_count


def _get_verdict(normalized_score: int) -> Tuple[str, str]:
    if normalized_score < 20:
        return "Clean", "clean"
    if normalized_score < 40:
        return "Probably Clean", "probably-clean"
    if normalized_score < 60:
        return "Suspicious", "suspicious"
    if normalized_score < 80:
        return "Likely Spam", "likely-spam"
    return "Spam", "spam"


def check_spam(subject: str, body: str) -> Dict:
    """
    Analyze email subject and body for spam indicators.
    Returns a detailed report with score, verdict, and breakdown.
    """
    text = f"{subject} {body}".lower()
    text_original = f"{subject} {body}"

    score = 0
    findings: List[Tuple[str, int]] = []

    keyword_score, keyword_hits = _keyword_findings(text)
    pattern_score, pattern_hits = _pattern_findings(text_original)
    legit_score, legit_hits = _legitimate_findings(text)
    structural_score, structural_hits, word_count, url_count = _structural_findings(
        subject,
        body,
        text_original,
    )

    score += keyword_score + pattern_score + legit_score + structural_score
    findings.extend(keyword_hits)
    findings.extend(pattern_hits)
    findings.extend(legit_hits)
    findings.extend(structural_hits)

    normalized_score = min(max(score, 0), 100)
    verdict, verdict_class = _get_verdict(normalized_score)

    findings.sort(key=lambda item: abs(item[1]), reverse=True)

    return {
        "score": normalized_score,
        "verdict": verdict,
        "verdict_class": verdict_class,
        "findings": findings[:10],
        "subject_length": len(subject),
        "body_length": len(body),
        "word_count": word_count,
        "link_count": url_count,
    }

