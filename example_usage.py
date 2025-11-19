"""
Example usage of the URL Phishing Detection API.

This script demonstrates how to use the API endpoints.
Make sure the API server is running before executing this script.
"""

import requests
import json


# API base URL
BASE_URL = "http://localhost:8000"


def print_result(result):
    """Pretty print analysis result."""
    print(f"\nURL: {result['url']}")
    print(f"Is Phishing: {result['is_phishing']}")
    print(f"Risk Score: {result['risk_score']}/100")
    print(f"Risk Level: {result['risk_level'].upper()}")
    print(f"Indicators Found: {len(result['indicators'])}")
    if result['indicators']:
        print(f"  - {', '.join(result['indicators'])}")
    print("-" * 60)


def example_health_check():
    """Example: Health check."""
    print("\n=== Health Check ===")
    response = requests.get(f"{BASE_URL}/health")
    print(json.dumps(response.json(), indent=2))


def example_analyze_single_url():
    """Example: Analyze a single URL."""
    print("\n=== Analyze Single URL ===")

    # Test with a legitimate URL
    print("\n1. Testing legitimate URL:")
    response = requests.post(
        f"{BASE_URL}/api/v1/analyze",
        json={"url": "https://www.google.com"}
    )
    print_result(response.json())

    # Test with a suspicious URL
    print("\n2. Testing suspicious URL (IP address):")
    response = requests.post(
        f"{BASE_URL}/api/v1/analyze",
        json={"url": "http://192.168.1.1/login"}
    )
    print_result(response.json())

    # Test with multiple phishing indicators
    print("\n3. Testing highly suspicious URL:")
    response = requests.post(
        f"{BASE_URL}/api/v1/analyze",
        json={"url": "http://secure-login-verify-paypal.tk"}
    )
    print_result(response.json())


def example_quick_check():
    """Example: Quick check endpoint."""
    print("\n=== Quick Check ===")

    urls = [
        "https://github.com",
        "http://bit.ly/test123",
        "http://192.168.1.1:8888/admin"
    ]

    for url in urls:
        response = requests.get(
            f"{BASE_URL}/api/v1/check",
            params={"url": url}
        )
        result = response.json()
        print(f"{url}")
        print(f"  → Phishing: {result['is_phishing']}, Risk: {result['risk_score']}, Level: {result['risk_level']}")


def example_bulk_analysis():
    """Example: Bulk URL analysis."""
    print("\n=== Bulk Analysis ===")

    urls = [
        "https://www.google.com",
        "https://www.amazon.com",
        "http://192.168.1.1/login",
        "http://secure-verify.tk",
        "http://login.account.verify.example.com",
        "https://bit.ly/abc123"
    ]

    response = requests.post(
        f"{BASE_URL}/api/v1/analyze/bulk",
        json={"urls": urls}
    )

    data = response.json()
    print(f"\nAnalyzed {data['total']} URLs:")

    for result in data['results']:
        status = "PHISHING" if result['is_phishing'] else "SAFE"
        print(f"\n[{status}] {result['url']}")
        print(f"  Risk: {result['risk_score']}/100 ({result['risk_level']})")
        if result['indicators']:
            print(f"  Indicators: {', '.join(result['indicators'])}")


def example_detector_info():
    """Example: Get detector information."""
    print("\n=== Detector Information ===")

    response = requests.get(f"{BASE_URL}/api/v1/info")
    info = response.json()

    print(f"\nDetector Version: {info['detector_version']}")
    print(f"Risk Threshold: {info['risk_threshold']}")
    print(f"\nDetection Methods ({len(info['detection_methods'])}):")
    for i, method in enumerate(info['detection_methods'], 1):
        print(f"  {i}. {method}")

    print(f"\nRisk Levels:")
    for level, range_val in info['risk_levels'].items():
        print(f"  {level.upper()}: {range_val}")


def main():
    """Run all examples."""
    print("=" * 60)
    print("URL Phishing Detection API - Example Usage")
    print("=" * 60)

    try:
        # Check if API is running
        example_health_check()

        # Run examples
        example_analyze_single_url()
        example_quick_check()
        example_bulk_analysis()
        example_detector_info()

        print("\n" + "=" * 60)
        print("All examples completed successfully!")
        print("=" * 60)

    except requests.exceptions.ConnectionError:
        print("\n❌ Error: Could not connect to the API.")
        print("Make sure the API server is running:")
        print("  uvicorn main:app --reload")
    except Exception as e:
        print(f"\n❌ Error: {e}")


if __name__ == "__main__":
    main()
