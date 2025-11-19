# URL Phishing Detection API

A comprehensive Python-based REST API for detecting phishing URLs using multiple heuristics and pattern analysis.

## Features

- **REST API**: Easy-to-use RESTful API built with FastAPI
- **Multiple Detection Methods**: 10+ different phishing indicators
- **Risk Scoring**: Intelligent risk scoring system (0-100)
- **Bulk Analysis**: Analyze up to 100 URLs in a single request
- **Interactive Documentation**: Auto-generated API docs with Swagger UI
- **Comprehensive Testing**: Full test suite with pytest

## Detection Methods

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
  }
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

## Testing

Run the test suite:

```bash
pytest test_phishing_detector.py -v
```

Run tests with coverage:

```bash
pytest test_phishing_detector.py --cov=. --cov-report=html
```

## Project Structure

```
v3/
├── main.py                      # FastAPI application and endpoints
├── phishing_detector.py         # Core phishing detection logic
├── test_phishing_detector.py    # Test suite
├── requirements.txt             # Python dependencies
├── README.md                    # This file
└── .gitignore                   # Git ignore rules
```

## Configuration

You can adjust the risk threshold by modifying the `PhishingDetector` class in `phishing_detector.py`:

```python
detector = PhishingDetector()
detector.risk_threshold = 60  # Default is 50
```

## Limitations

- This is a heuristic-based detector and may produce false positives/negatives
- Does not perform live DNS lookups or reputation checks (can be added)
- Does not check SSL certificate validity (can be added)
- URL shorteners are flagged but not followed (can be added)
- Does not integrate with threat intelligence feeds (can be added)

## Future Enhancements

Potential improvements:

- [ ] Integration with threat intelligence APIs (VirusTotal, Google Safe Browsing)
- [ ] Machine learning-based classification
- [ ] SSL certificate validation
- [ ] Domain age and WHOIS lookup
- [ ] Screenshot capture of suspicious sites
- [ ] Rate limiting and API authentication
- [ ] Database storage for analysis history
- [ ] Real-time URL unfurling for shorteners
- [ ] Webhook notifications for critical threats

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
