import re
from urllib.parse import urlparse
from collections import Counter
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report
import pandas as pd

SUSPICIOUS_WORDS = {
    "urgent", "verify", "suspended", "locked", "password", "pin", "otp",
    "claim", "prize", "winner", "reward", "immediately", "expires",
    "confirm", "credentials", "refund", "gift", "billing", "cvv",
    "account", "limited", "action required", "click here", "avoid"
}
URL_RE = re.compile(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', re.I)

def inspect_email(text):
    text = text or ""
    lower = text.lower()
    urls = URL_RE.findall(text)
    keyword_hits = sorted({word for word in SUSPICIOUS_WORDS if word in lower})
    domains = []
    for raw in urls:
        cleaned = raw.rstrip(".,);]")
        parsed = urlparse(cleaned if cleaned.startswith(("http://", "https://")) else "http://" + cleaned)
        if parsed.hostname:
            domains.append(parsed.hostname.lower())
    ip_url = any(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", d or "") for d in domains)
    https_count = sum(1 for u in urls if u.lower().startswith("https://"))
    return {
        "url_count": len(urls),
        "https_url_count": https_count,
        "http_url_count": max(0, len(urls) - https_count),
        "suspicious_keywords": keyword_hits,
        "keyword_count": len(keyword_hits),
        "contains_ip_address_url": ip_url,
        "email_length": len(text),
        "exclamation_count": text.count("!"),
        "has_urgent_language": any(w in lower for w in ("urgent", "immediately", "expires", "final warning")),
        "domains": domains
    }

def enrich_text(text):
    features = inspect_email(text)
    tokens = [
        f"URLCOUNT_{min(features['url_count'], 4)}",
        f"KEYWORDCOUNT_{min(features['keyword_count'], 6)}",
        f"HTTPURL_{int(features['http_url_count'] > 0)}",
        f"IPURL_{int(features['contains_ip_address_url'])}",
        f"URGENT_{int(features['has_urgent_language'])}",
        f"EXCLAMATION_{int(features['exclamation_count'] > 1)}",
    ]
    return (text or "") + " " + " ".join(tokens)

def train_detector(csv_path):
    data = pd.read_csv(csv_path)
    data = data.dropna(subset=["label", "email_text"])
    X = data["email_text"].astype(str).map(enrich_text)
    y = data["label"].astype(str).str.lower()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", max_features=5000)
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)
    model = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)
    model.fit(X_train_vec, y_train)
    predictions = model.predict(X_test_vec)
    accuracy = accuracy_score(y_test, predictions)
    matrix = confusion_matrix(y_test, predictions, labels=["safe", "phishing"])
    report = classification_report(y_test, predictions, labels=["safe", "phishing"], output_dict=True, zero_division=0)
    return model, vectorizer, {
        "accuracy": round(float(accuracy) * 100, 1),
        "confusion_matrix": matrix.tolist(),
        "report": report,
        "test_size": len(y_test),
        "sample_count": len(data)
    }

def predict_email(text, model, vectorizer):
    enriched = enrich_text(text)
    vector = vectorizer.transform([enriched])
    label = model.predict(vector)[0]
    probabilities = model.predict_proba(vector)[0]
    confidence = float(max(probabilities)) * 100
    details = inspect_email(text)
    return label, round(confidence, 1), details
