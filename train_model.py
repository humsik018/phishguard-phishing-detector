from pathlib import Path
from phishing_detector import train_detector

base = Path(__file__).resolve().parent
_, _, metrics = train_detector(base / "data" / "emails.csv")
print("\nPHISHGUARD MODEL TRAINING REPORT")
print("-" * 38)
print(f"Training dataset examples: {metrics['sample_count']}")
print(f"Test examples: {metrics['test_size']}")
print(f"Accuracy on held-out test split: {metrics['accuracy']}%")
print("\nConfusion matrix (rows = actual, columns = predicted)")
print("Labels order: safe, phishing")
for row in metrics["confusion_matrix"]:
    print(row)
print("\nPer-class report:")
for label in ("safe", "phishing"):
    item = metrics["report"][label]
    print(f"{label.title():10} precision={item['precision']:.2f}  recall={item['recall']:.2f}  f1={item['f1-score']:.2f}")
print("\nNote: This is an educational dataset and result, not a production email security system.")
