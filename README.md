# PhishGuard — Phishing Email Detection Model

PhishGuard is an educational machine-learning mini-project that classifies email text as **Safe** or **Phishing**. It uses Python, Flask, Pandas, and Scikit-learn.

## Features
- Trains a Logistic Regression classifier on a labelled CSV dataset.
- Uses TF-IDF text features and engineered indicators.
- Inspects URLs, suspicious keywords, HTTP links, IP-address URLs, urgency language, and message length.
- Displays a prediction with a confidence score.
- Shows held-out test accuracy and a confusion matrix.
- Includes a small sample dataset and a separate training-report script.

## Requirements
- Python 3.10 or newer
- pip

## Run on Windows
```bash
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000` in your browser.

## Train and view metrics
```bash
python train_model.py
```
The app trains the model from `data/emails.csv` when it starts. Edit or expand the CSV to experiment with additional labelled examples.

## Project structure
```text
PhishGuard_Phishing_Email_Detector/
├── app.py
├── phishing_detector.py
├── train_model.py
├── requirements.txt
├── README.md
├── .gitignore
├── data/
│   └── emails.csv
├── templates/
│   └── index.html
└── static/
    └── style.css
```

## Important limitations
This project is a classroom demonstration, not a production-grade email security product. Its included dataset is small and curated for learning; accuracy on this sample split does not predict performance on real-world email. A message labelled Safe may still be malicious, and a message labelled Phishing may be legitimate. Do not use the result as the sole basis for opening links, sharing credentials, or making security decisions. Avoid pasting confidential or personal email content into the demo. The app processes submitted text locally on the computer running it and does not send it to an external service.
