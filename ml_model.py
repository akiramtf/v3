"""
Machine Learning Model for URL Phishing Detection

Trains and uses ML models to classify URLs as phishing or legitimate.
"""

import os
import csv
import joblib
import numpy as np
from typing import Dict, Tuple, Optional, List
from pathlib import Path

# Scikit-learn imports
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.preprocessing import StandardScaler

from feature_extractor import URLFeatureExtractor


class PhishingMLModel:
    """Machine Learning model for phishing detection."""

    def __init__(self, model_path: str = 'phishing_model.joblib'):
        """
        Initialize the ML model.

        Args:
            model_path: Path to save/load the trained model
        """
        self.model_path = model_path
        self.model = None
        self.scaler = None
        self.feature_extractor = URLFeatureExtractor()
        self.is_trained = False

        # Try to load existing model
        if os.path.exists(model_path):
            self.load_model()

    def train(self, training_data_path: str = 'training_data.csv',
              test_size: float = 0.2, random_state: int = 42) -> Dict:
        """
        Train the ML model on labeled data.

        Args:
            training_data_path: Path to CSV file with URLs and labels
            test_size: Proportion of data to use for testing
            random_state: Random seed for reproducibility

        Returns:
            Dictionary with training metrics
        """
        print("Loading training data...")
        urls, labels = self._load_training_data(training_data_path)

        if len(urls) == 0:
            raise ValueError("No training data found")

        print(f"Loaded {len(urls)} URLs ({sum(labels)} phishing, {len(labels) - sum(labels)} legitimate)")

        print("Extracting features...")
        X = self._extract_features_batch(urls)
        y = np.array(labels)

        print(f"Extracted {X.shape[1]} features from {X.shape[0]} URLs")

        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )

        # Scale features
        print("Scaling features...")
        self.scaler = StandardScaler()
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        # Train Random Forest model
        print("Training Random Forest model...")
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=random_state,
            n_jobs=-1
        )

        self.model.fit(X_train_scaled, y_train)
        self.is_trained = True

        # Evaluate on test set
        print("Evaluating model...")
        y_pred = self.model.predict(X_test_scaled)
        y_pred_proba = self.model.predict_proba(X_test_scaled)

        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        conf_matrix = confusion_matrix(y_test, y_pred)

        # Cross-validation score
        cv_scores = cross_val_score(self.model, X_train_scaled, y_train, cv=5)

        # Feature importance
        feature_importance = dict(zip(
            self.feature_extractor.get_feature_names(),
            self.model.feature_importances_
        ))
        top_features = sorted(feature_importance.items(), key=lambda x: x[1], reverse=True)[:10]

        print(f"\nModel trained successfully!")
        print(f"Accuracy: {accuracy:.4f}")
        print(f"Cross-validation score: {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")

        # Save model
        self.save_model()

        results = {
            'accuracy': float(accuracy),
            'cv_mean': float(cv_scores.mean()),
            'cv_std': float(cv_scores.std()),
            'confusion_matrix': conf_matrix.tolist(),
            'top_features': [(name, float(score)) for name, score in top_features],
            'training_samples': len(X_train),
            'test_samples': len(X_test)
        }

        return results

    def predict(self, url: str) -> Dict:
        """
        Predict if a URL is phishing using the trained model.

        Args:
            url: The URL to classify

        Returns:
            Dictionary with prediction results
        """
        if not self.is_trained and not self.load_model():
            return {
                'error': 'Model not trained. Please train the model first.',
                'ml_prediction': None,
                'ml_confidence': 0.0
            }

        try:
            # Extract features
            features = self.feature_extractor.extract_feature_vector(url)
            X = np.array([features])

            # Scale features
            X_scaled = self.scaler.transform(X)

            # Predict
            prediction = self.model.predict(X_scaled)[0]
            probabilities = self.model.predict_proba(X_scaled)[0]

            # Get confidence (probability of the predicted class)
            confidence = probabilities[1] if prediction == 1 else probabilities[0]

            return {
                'ml_prediction': 'phishing' if prediction == 1 else 'legitimate',
                'ml_is_phishing': bool(prediction == 1),
                'ml_confidence': float(confidence),
                'ml_phishing_probability': float(probabilities[1]),
                'ml_legitimate_probability': float(probabilities[0])
            }

        except Exception as e:
            return {
                'error': f'Prediction failed: {str(e)}',
                'ml_prediction': None,
                'ml_confidence': 0.0
            }

    def predict_batch(self, urls: List[str]) -> List[Dict]:
        """
        Predict multiple URLs at once.

        Args:
            urls: List of URLs to classify

        Returns:
            List of prediction dictionaries
        """
        if not self.is_trained and not self.load_model():
            return [{'error': 'Model not trained', 'ml_prediction': None} for _ in urls]

        try:
            # Extract features for all URLs
            X = self._extract_features_batch(urls)
            X_scaled = self.scaler.transform(X)

            # Predict
            predictions = self.model.predict(X_scaled)
            probabilities = self.model.predict_proba(X_scaled)

            results = []
            for i, (pred, probs) in enumerate(zip(predictions, probabilities)):
                confidence = probs[1] if pred == 1 else probs[0]
                results.append({
                    'ml_prediction': 'phishing' if pred == 1 else 'legitimate',
                    'ml_is_phishing': bool(pred == 1),
                    'ml_confidence': float(confidence),
                    'ml_phishing_probability': float(probs[1]),
                    'ml_legitimate_probability': float(probs[0])
                })

            return results

        except Exception as e:
            return [{'error': f'Prediction failed: {str(e)}', 'ml_prediction': None} for _ in urls]

    def save_model(self):
        """Save the trained model and scaler to disk."""
        if self.model is None or self.scaler is None:
            raise ValueError("No model to save. Train the model first.")

        joblib.dump({
            'model': self.model,
            'scaler': self.scaler,
            'feature_names': self.feature_extractor.get_feature_names()
        }, self.model_path)

        print(f"Model saved to {self.model_path}")

    def load_model(self) -> bool:
        """
        Load a trained model from disk.

        Returns:
            True if model loaded successfully, False otherwise
        """
        if not os.path.exists(self.model_path):
            return False

        try:
            data = joblib.load(self.model_path)
            self.model = data['model']
            self.scaler = data['scaler']
            self.is_trained = True
            print(f"Model loaded from {self.model_path}")
            return True
        except Exception as e:
            print(f"Failed to load model: {e}")
            return False

    def get_feature_importance(self) -> Dict[str, float]:
        """
        Get feature importance from the trained model.

        Returns:
            Dictionary mapping feature names to importance scores
        """
        if not self.is_trained:
            return {}

        feature_names = self.feature_extractor.get_feature_names()
        importances = self.model.feature_importances_

        return dict(zip(feature_names, importances))

    def _load_training_data(self, file_path: str) -> Tuple[List[str], List[int]]:
        """Load URLs and labels from CSV file."""
        urls = []
        labels = []

        with open(file_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                urls.append(row['url'])
                labels.append(int(row['label']))

        return urls, labels

    def _extract_features_batch(self, urls: List[str]) -> np.ndarray:
        """Extract features from multiple URLs."""
        features = []
        for url in urls:
            feature_vector = self.feature_extractor.extract_feature_vector(url)
            features.append(feature_vector)

        return np.array(features)


def train_model_cli():
    """Command-line interface for training the model."""
    print("=" * 60)
    print("URL Phishing Detection - ML Model Training")
    print("=" * 60)

    model = PhishingMLModel()
    results = model.train()

    print("\n" + "=" * 60)
    print("Training Results")
    print("=" * 60)
    print(f"Accuracy: {results['accuracy']:.4f}")
    print(f"CV Score: {results['cv_mean']:.4f} (+/- {results['cv_std'] * 2:.4f})")
    print(f"\nConfusion Matrix:")
    print(f"  TN: {results['confusion_matrix'][0][0]}  FP: {results['confusion_matrix'][0][1]}")
    print(f"  FN: {results['confusion_matrix'][1][0]}  TP: {results['confusion_matrix'][1][1]}")

    print(f"\nTop 10 Important Features:")
    for i, (feature, score) in enumerate(results['top_features'], 1):
        print(f"  {i}. {feature}: {score:.4f}")

    print("\n" + "=" * 60)


if __name__ == "__main__":
    train_model_cli()
