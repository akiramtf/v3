"""
Tests for the URL Phishing Detection module and API.
"""

import pytest
from fastapi.testclient import TestClient
from phishing_detector import PhishingDetector
from main import app


@pytest.fixture
def detector():
    """Create a PhishingDetector instance for testing."""
    return PhishingDetector()


@pytest.fixture
def client():
    """Create a test client for the FastAPI app."""
    return TestClient(app)


class TestPhishingDetector:
    """Tests for the PhishingDetector class."""

    def test_legitimate_url(self, detector):
        """Test that legitimate URLs have low risk scores."""
        result = detector.analyze_url("https://www.google.com")
        assert result['risk_score'] < 50
        assert not result['is_phishing']

    def test_ip_address_detection(self, detector):
        """Test detection of IP addresses in URLs."""
        result = detector.analyze_url("http://192.168.1.1/login")
        assert 'ip_address_used' in result['indicators']
        assert result['details']['ip_address']['is_ip']

    def test_suspicious_tld(self, detector):
        """Test detection of suspicious TLDs."""
        result = detector.analyze_url("http://phishing.tk")
        assert 'suspicious_tld' in result['indicators']
        assert result['details']['tld']['is_suspicious']

    def test_long_url(self, detector):
        """Test detection of excessively long URLs."""
        long_url = "http://example.com/" + "a" * 100
        result = detector.analyze_url(long_url)
        assert 'excessive_length' in result['indicators']

    def test_suspicious_keywords(self, detector):
        """Test detection of suspicious keywords."""
        result = detector.analyze_url("http://secure-login-verify-account.com")
        assert 'suspicious_keywords' in result['indicators']
        assert len(result['details']['keywords']['found_keywords']) > 0

    def test_excessive_subdomains(self, detector):
        """Test detection of excessive subdomains."""
        result = detector.analyze_url("http://login.secure.verify.example.com")
        assert 'excessive_subdomains' in result['indicators']

    def test_https_check(self, detector):
        """Test HTTPS verification."""
        http_result = detector.analyze_url("http://example.com")
        assert 'no_https' in http_result['indicators']

        https_result = detector.analyze_url("https://example.com")
        assert 'no_https' not in https_result['indicators']

    def test_url_shortener_detection(self, detector):
        """Test detection of URL shorteners."""
        result = detector.analyze_url("http://bit.ly/abc123")
        assert 'url_shortener' in result['indicators']

    def test_suspicious_port(self, detector):
        """Test detection of non-standard ports."""
        result = detector.analyze_url("http://example.com:8888")
        assert 'suspicious_port' in result['indicators']

    def test_empty_url(self, detector):
        """Test handling of empty URLs."""
        result = detector.analyze_url("")
        assert 'error' in result
        assert result['risk_score'] == 0

    def test_url_without_scheme(self, detector):
        """Test handling of URLs without scheme."""
        result = detector.analyze_url("example.com")
        assert 'url' in result
        assert result['url'].startswith('http://')

    def test_high_risk_phishing_url(self, detector):
        """Test a URL with multiple phishing indicators."""
        result = detector.analyze_url("http://192.168.1.1:8888/secure-login-verify.tk")
        assert result['is_phishing']
        assert result['risk_score'] >= 50
        assert len(result['indicators']) > 2

    def test_risk_level_calculation(self, detector):
        """Test risk level categorization."""
        # Safe URL
        safe_result = detector.analyze_url("https://www.google.com")
        assert safe_result['risk_level'] in ['safe', 'low']

        # High risk URL
        risky_result = detector.analyze_url("http://192.168.1.1/login-verify-account.tk")
        assert risky_result['risk_level'] in ['high', 'critical']


class TestAPIEndpoints:
    """Tests for the FastAPI endpoints."""

    def test_health_endpoint(self, client):
        """Test the health check endpoint."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'healthy'
        assert 'version' in data

    def test_analyze_endpoint(self, client):
        """Test the URL analysis endpoint."""
        response = client.post(
            "/api/v1/analyze",
            json={"url": "https://www.google.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert 'url' in data
        assert 'is_phishing' in data
        assert 'risk_score' in data
        assert 'indicators' in data

    def test_analyze_endpoint_invalid_url(self, client):
        """Test analysis endpoint with invalid input."""
        response = client.post(
            "/api/v1/analyze",
            json={"url": ""}
        )
        assert response.status_code == 422  # Validation error

    def test_bulk_analyze_endpoint(self, client):
        """Test the bulk URL analysis endpoint."""
        response = client.post(
            "/api/v1/analyze/bulk",
            json={
                "urls": [
                    "https://www.google.com",
                    "http://192.168.1.1/login",
                    "https://example.com"
                ]
            }
        )
        assert response.status_code == 200
        data = response.json()
        assert 'total' in data
        assert data['total'] == 3
        assert len(data['results']) == 3

    def test_bulk_analyze_empty_list(self, client):
        """Test bulk analysis with empty URL list."""
        response = client.post(
            "/api/v1/analyze/bulk",
            json={"urls": []}
        )
        assert response.status_code == 422  # Validation error

    def test_check_endpoint(self, client):
        """Test the quick check endpoint."""
        response = client.get(
            "/api/v1/check",
            params={"url": "https://www.google.com"}
        )
        assert response.status_code == 200
        data = response.json()
        assert 'url' in data
        assert 'is_phishing' in data
        assert 'risk_score' in data

    def test_info_endpoint(self, client):
        """Test the detector info endpoint."""
        response = client.get("/api/v1/info")
        assert response.status_code == 200
        data = response.json()
        assert 'detector_version' in data
        assert 'detection_methods' in data
        assert 'risk_levels' in data
        assert len(data['detection_methods']) > 0

    def test_api_documentation(self, client):
        """Test that API documentation is accessible."""
        response = client.get("/")
        assert response.status_code == 200

    def test_phishing_url_detection(self, client):
        """Test detection of a known phishing pattern."""
        response = client.post(
            "/api/v1/analyze",
            json={"url": "http://paypal-secure-login.tk"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data['risk_score'] > 30  # Should have elevated risk
        assert len(data['indicators']) > 0


class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_malformed_url(self, detector):
        """Test handling of malformed URLs."""
        result = detector.analyze_url("ht!tp://invalid url")
        # Should not crash, should return some result
        assert 'url' in result

    def test_unicode_domain(self, detector):
        """Test handling of unicode/IDN domains."""
        result = detector.analyze_url("http://xn--e1afmkfd.xn--p1ai")
        assert 'url' in result

    def test_very_long_url(self, detector):
        """Test handling of extremely long URLs."""
        very_long_url = "http://example.com/" + "a" * 1000
        result = detector.analyze_url(very_long_url)
        assert 'excessive_length' in result['indicators']

    def test_url_with_at_symbol(self, detector):
        """Test detection of @ symbol in URL."""
        result = detector.analyze_url("http://user@example.com")
        assert 'suspicious_characters' in result['indicators']

    def test_multiple_slashes(self, detector):
        """Test detection of multiple slashes."""
        result = detector.analyze_url("http://example.com//path///to////resource")
        # Should detect suspicious patterns
        assert 'url' in result

    def test_bulk_request_limit(self, client):
        """Test that bulk requests respect the 100 URL limit."""
        urls = [f"http://example{i}.com" for i in range(101)]
        response = client.post(
            "/api/v1/analyze/bulk",
            json={"urls": urls}
        )
        assert response.status_code == 422  # Should reject > 100 URLs


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
