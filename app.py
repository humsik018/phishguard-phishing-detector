from pathlib import Path
from flask import Flask, render_template, request
from phishing_detector import train_detector, predict_email

app = Flask(__name__)
BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "emails.csv"

model, vectorizer, metrics = train_detector(DATA_PATH)

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    email_text = ""
    if request.method == "POST":
        email_text = request.form.get("email_text", "").strip()
        if email_text:
            label, confidence, details = predict_email(email_text, model, vectorizer)
            result = {
                "label": label,
                "confidence": confidence,
                "details": details,
                "is_phishing": label == "phishing"
            }
    return render_template("index.html", result=result, email_text=email_text, metrics=metrics)

if __name__ == "__main__":
    app.run(debug=True)
