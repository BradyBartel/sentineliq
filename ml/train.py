"""
SentinelIQ v2.0 - ML training script.
Generates synthetic benign/malicious samples, trains RandomForest, saves model.pkl.
"""
import pickle
import random
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

# Output path relative to project root (parent of ml/)
MODEL_DIR = Path(__file__).resolve().parent
MODEL_PATH = MODEL_DIR / "model.pkl"

# Synthetic data parameters (plan spec)
BENIGN_SIZE_RANGE = (1024, 50 * 1024)      # 1–50 KB
BENIGN_ENTROPY_RANGE = (3.0, 6.0)
MALICIOUS_SIZE_RANGE = (5 * 1024, 500 * 1024)  # 5–500 KB
MALICIOUS_ENTROPY_RANGE = (6.5, 8.0)
N_BENIGN = 500
N_MALICIOUS = 500


def generate_dataset():
    """Create [size, entropy] features and labels ('benign' / 'malicious')."""
    X, y = [], []
    for _ in range(N_BENIGN):
        size = random.randint(*BENIGN_SIZE_RANGE)
        entropy = random.uniform(*BENIGN_ENTROPY_RANGE)
        X.append([size, entropy])
        y.append("benign")
    for _ in range(N_MALICIOUS):
        size = random.randint(*MALICIOUS_SIZE_RANGE)
        entropy = random.uniform(*MALICIOUS_ENTROPY_RANGE)
        X.append([size, entropy])
        y.append("malicious")
    return X, y


def main():
    X, y = generate_dataset()
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)
    score = clf.score(X_test, y_test)
    print(f"Accuracy: {score:.4f}")
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(clf, f)
    print(f"Model saved to {MODEL_PATH}")


if __name__ == "__main__":
    main()
