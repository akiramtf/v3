# URL Phishing Detection API

A comprehensive Python-based REST API for detecting phishing URLs using **hybrid detection** combining heuristic analysis and machine learning.

## Features

- **Hybrid Detection**: Combines rule-based heuristics with ML predictions
- **Machine Learning**: Random Forest classifier trained on 134+ URLs
- **REST API**: Easy-to-use RESTful API built with FastAPI
- **Multiple Detection Methods**: 10+ heuristic indicators + 36 ML features
- **Risk Scoring**: Intelligent risk scoring system (0-100)
- **Bulk Analysis**: Analyze up to 100 URLs in a single request
- **Interactive Documentation**: Auto-generated API docs with Swagger UI
- **Comprehensive Testing**: Full test suite with pytest
- **99% Accuracy**: ML model achieves ~99% cross-validation accuracy

## Detection Methods

### Heuristic Detection (Rule-Based)

The phishing detector uses multiple heuristics to identify suspicious URLs:

1. **IP Address Detection** - Flags URLs using raw IP addresses instead of domain names
2. **Suspicious TLD Checking** - Identifies commonly abused top-level domains
3. **URL Length Analysis** - Detects excessively long URLs used to hide phishing domains
4. **Keyword Detection** - Identifies suspicious keywords (login, verify, secure, etc.)
5. **Subdomain Analysis** - Flags excessive subdomains often used in phishing
6. **HTTPS Verification** - Checks for missing HTTPS encryption
7. **Homograph/Typosquatting Detection** - Identifies lookalike domains
8. **Suspicious Character Detection** - Finds obfuscation attempts using @ and //
9. **URL Shortener Detection** - Identifies shortened URLs that hide destinations
10. **Port Analysis** - Flags non-standard ports

### Machine Learning Detection

The ML component uses a **Random Forest Classifier** with 36 extracted features:

**Feature Categories:**
- **Basic Features**: URL length, domain length, path length, query length
- **Scheme & Security**: HTTPS detection, port analysis
- **Domain Features**: IP detection, subdomain count, domain entropy, vowel ratio
- **Character Analysis**: Digit count, special character count, dot/dash/slash counts
- **Pattern Detection**: Suspicious TLD, keywords, URL shorteners, punycode
- **Advanced Metrics**: Entropy calculation, token analysis, consecutive character patterns

**ML Model Performance:**
- **Algorithm**: Random Forest with 100 estimators
- **Training Data**: 134 URLs (80 phishing, 54 legitimate)
- **Accuracy**: 100% on test set
- **Cross-Validation**: 99.05% ± 3.81%
- **Top Features**: HTTPS status, subdomain count, URL length, dot count

The system uses **hybrid detection**:
- If ML confidence > 70%, use ML prediction
- Otherwise, combine both heuristic and ML predictions
- Final verdict considers both methods for maximum accuracy

## Installation

### Prerequisites

- Python 3.8 or higher
- pip

### Setup

1. Clone the repository:
```bash
git clone <repository-url>
cd v3
```

2. Create a virtual environment (recommended):
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Starting the API Server

Run the API server using uvicorn:

```bash
uvicorn main:app --reload
```

The API will be available at `http://localhost:8000`

### API Documentation

Once the server is running, access the interactive API documentation at:

- **Swagger UI**: http://localhost:8000/
- **ReDoc**: http://localhost:8000/redoc

## API Endpoints

### 1. Health Check

```http
GET /health
```

Returns the API health status.

**Response:**
```json
{
  "status": "healthy",
  "version": "1.0.0",
  "service": "URL Phishing Detection API"
}
```

### 2. Analyze Single URL

```http
POST /api/v1/analyze
Content-Type: application/json

{
  "url": "https://example.com"
}
```

**Response:**
```json
{
  "url": "https://example.com",
  "is_phishing": false,
  "risk_score": 10,
  "risk_level": "low",
  "indicators": ["no_https"],
  "details": {
    "https": {
      "is_https": false,
      "scheme": "http",
      "reason": "Lack of HTTPS may indicate an insecure or suspicious site"
    }
  },
  "parsed_url": {
    "scheme": "https",
    "domain": "example",
    "subdomain": "",
    "suffix": "com",
    "full_domain": "example.com",
    "path": "/",
    "query": ""
  },
  "ml_prediction": "legitimate",
  "ml_confidence": 0.95,
  "ml_phishing_probability": 0.05,
  "ml_legitimate_probability": 0.95,
  "detection_method": "hybrid"
}
```

### 3. Quick Check

```http
GET /api/v1/check?url=https://example.com
```

Returns a simplified response with just the phishing status and risk score.

**Response:**
```json
{
  "url": "https://example.com",
  "is_phishing": false,
  "risk_score": 0,
  "risk_level": "safe",
  "indicators_count": 0
}
```

### 4. Bulk Analysis

```http
POST /api/v1/analyze/bulk
Content-Type: application/json

{
  "urls": [
    "https://google.com",
    "http://192.168.1.1/login",
    "https://secure-login.tk"
  ]
}
```

**Response:**
```json
{
  "total": 3,
  "results": [
    { "url": "https://google.com", "is_phishing": false, ... },
    { "url": "http://192.168.1.1/login", "is_phishing": true, ... },
    { "url": "https://secure-login.tk", "is_phishing": true, ... }
  ]
}
```

### 5. Detector Information

```http
GET /api/v1/info
```

Returns information about the detector's capabilities and configuration.

### 6. ML Model Status

```http
GET /api/v1/ml/status
```

Returns the status of the ML model.

**Response:**
```json
{
  "ml_enabled": true,
  "ml_available": true,
  "model_trained": true,
  "model_type": "Random Forest Classifier",
  "feature_count": 36
}
```

### 7. ML Feature Importance

```http
GET /api/v1/ml/features
```

Returns feature importance from the ML model.

**Response:**
```json
{
  "features": [
    {"name": "is_https", "importance": 0.2147},
    {"name": "subdomain_count", "importance": 0.1805},
    {"name": "url_length", "importance": 0.1395},
    ...
  ],
  "total_features": 36
}
```

## Risk Levels

The API categorizes URLs into the following risk levels based on their risk score:

- **Safe** (0): No suspicious indicators
- **Low** (1-24): Minor concerns
- **Medium** (25-49): Multiple suspicious indicators
- **High** (50-74): Likely phishing attempt
- **Critical** (75-100): Very likely phishing attempt

## Examples

### Using cURL

```bash
# Analyze a single URL
curl -X POST "http://localhost:8000/api/v1/analyze" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'

# Quick check
curl "http://localhost:8000/api/v1/check?url=https://example.com"

# Bulk analysis
curl -X POST "http://localhost:8000/api/v1/analyze/bulk" \
  -H "Content-Type: application/json" \
  -d '{"urls": ["https://google.com", "http://suspicious-site.tk"]}'
```

### Using Python

```python
import requests

# Analyze a single URL
response = requests.post(
    "http://localhost:8000/api/v1/analyze",
    json={"url": "https://example.com"}
)
result = response.json()
print(f"Is phishing: {result['is_phishing']}")
print(f"Risk score: {result['risk_score']}")

# Bulk analysis
response = requests.post(
    "http://localhost:8000/api/v1/analyze/bulk",
    json={
        "urls": [
            "https://google.com",
            "http://192.168.1.1/login"
        ]
    }
)
results = response.json()
for r in results['results']:
    print(f"{r['url']}: {r['risk_level']}")
```

### Using JavaScript/Fetch

```javascript
// Analyze a single URL
fetch('http://localhost:8000/api/v1/analyze', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
  },
  body: JSON.stringify({
    url: 'https://example.com'
  })
})
.then(response => response.json())
.then(data => {
  console.log('Is phishing:', data.is_phishing);
  console.log('Risk score:', data.risk_score);
});
```

## Machine Learning Model Training

The ML model comes pre-trained, but you can retrain it with your own data:

### Training the Model

```bash
python ml_model.py
```

This will:
1. Load training data from `training_data.csv`
2. Extract 36 features from each URL
3. Train a Random Forest classifier
4. Evaluate with cross-validation
5. Save the model to `phishing_model.joblib`

**Training Output:**
```
URL Phishing Detection - ML Model Training
Loading training data...
Loaded 134 URLs (80 phishing, 54 legitimate)
Extracting features...
Training Random Forest model...

Model trained successfully!
Accuracy: 1.0000
Cross-validation score: 0.9905 (+/- 0.0381)

Top 10 Important Features:
  1. is_https: 0.2147
  2. subdomain_count: 0.1805
  3. url_length: 0.1395
  ...
```

### Custom Training Data

To train with custom data, edit `training_data.csv`:

```csv
url,label
https://legitimate-site.com,0
http://phishing-site.tk,1
```

- **Label 0**: Legitimate URL
- **Label 1**: Phishing URL

## Testing

Run the test suite:

```bash
python -m pytest test_phishing_detector.py -v
```

Run tests with coverage:

```bash
python -m pytest test_phishing_detector.py --cov=. --cov-report=html
```

Run ML-specific tests:

```bash
python -m pytest test_phishing_detector.py::TestMLIntegration -v
python -m pytest test_phishing_detector.py::TestFeatureExtraction -v
python -m pytest test_phishing_detector.py::TestMLModel -v
```

## Project Structure

```
v3/
├── main.py                      # FastAPI application and endpoints
├── phishing_detector.py         # Core phishing detection logic (hybrid)
├── ml_model.py                  # ML model training and prediction
├── feature_extractor.py         # Feature extraction for ML
├── test_phishing_detector.py    # Comprehensive test suite
├── training_data.csv            # Training dataset (134 URLs)
├── phishing_model.joblib        # Trained ML model (generated)
├── example_usage.py             # API usage examples
├── requirements.txt             # Python dependencies
├── README.md                    # This file
└── .gitignore                   # Git ignore rules
```

## Configuration

### Adjust Risk Threshold

```python
detector = PhishingDetector()
detector.risk_threshold = 60  # Default is 50
```

### Disable ML Detection

```python
# Use only heuristic detection
detector = PhishingDetector(use_ml=False)
```

### Use Custom ML Model

```python
# Load a different model file
detector = PhishingDetector(use_ml=True, ml_model_path='custom_model.joblib')
```

## Limitations

- ML model trained on limited dataset (134 URLs) - larger dataset would improve accuracy
- Does not perform live DNS lookups or reputation checks
- Does not check SSL certificate validity
- URL shorteners are flagged but not followed to final destination
- Does not integrate with threat intelligence feeds
- Static analysis only - does not visit or execute URLs

## Future Enhancements

Potential improvements:

- [ ] Integration with threat intelligence APIs (VirusTotal, Google Safe Browsing)
- [x] Machine learning-based classification ✅ **IMPLEMENTED**
- [ ] Expand training dataset with more diverse URLs
- [ ] Deep learning models (CNN, LSTM) for URL sequence analysis
- [ ] SSL certificate validation
- [ ] Domain age and WHOIS lookup
- [ ] Screenshot capture of suspicious sites
- [ ] Rate limiting and API authentication
- [ ] Database storage for analysis history
- [ ] Real-time URL unfurling for shorteners
- [ ] Webhook notifications for critical threats
- [ ] Active learning to improve model over time
- [ ] Multi-language phishing detection

## Security Considerations

- This API analyzes URLs but does not visit them
- No external network requests are made during analysis (static analysis only)
- Suitable for processing untrusted user input
- Consider adding rate limiting for production use
- Consider adding authentication for production deployments

## License

This project is provided as-is for educational and security research purposes.

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues.

## Support

For issues or questions, please open an issue on the repository.
