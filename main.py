"""
URL Phishing Detection REST API

A FastAPI-based REST API for detecting phishing URLs.
"""

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, HttpUrl, Field, validator
from typing import Optional, List
from phishing_detector import PhishingDetector

# Initialize FastAPI app
app = FastAPI(
    title="URL Phishing Detection API",
    description="REST API for detecting phishing attempts in URLs",
    version="1.0.0",
    docs_url="/",
    redoc_url="/redoc"
)

# Initialize detector
detector = PhishingDetector()


class URLAnalysisRequest(BaseModel):
    """Request model for URL analysis."""
    url: str = Field(
        ...,
        description="The URL to analyze for phishing indicators",
        examples=["https://example.com", "http://192.168.1.1/login"]
    )

    @validator('url')
    def validate_url(cls, v):
        """Validate that URL is not empty."""
        if not v or not v.strip():
            raise ValueError('URL cannot be empty')
        return v.strip()


class BulkURLAnalysisRequest(BaseModel):
    """Request model for bulk URL analysis."""
    urls: List[str] = Field(
        ...,
        description="List of URLs to analyze",
        max_items=100
    )

    @validator('urls')
    def validate_urls(cls, v):
        """Validate URLs list."""
        if not v:
            raise ValueError('URLs list cannot be empty')
        if len(v) > 100:
            raise ValueError('Maximum 100 URLs allowed per request')
        return [url.strip() for url in v if url.strip()]


class HealthResponse(BaseModel):
    """Health check response model."""
    status: str
    version: str
    service: str


@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check():
    """
    Health check endpoint.

    Returns the API status and version information.
    """
    return {
        "status": "healthy",
        "version": "1.0.0",
        "service": "URL Phishing Detection API"
    }


@app.post("/api/v1/analyze", tags=["Analysis"])
async def analyze_url(request: URLAnalysisRequest):
    """
    Analyze a single URL for phishing indicators.

    This endpoint performs comprehensive analysis including:
    - IP address detection
    - Suspicious TLD checking
    - URL length analysis
    - Keyword detection
    - Subdomain analysis
    - HTTPS verification
    - Homograph attack detection
    - Suspicious character detection
    - URL shortener detection
    - Port analysis

    Returns a detailed analysis with risk score and identified indicators.
    """
    try:
        result = detector.analyze_url(request.url)
        return JSONResponse(content=result, status_code=200)
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error analyzing URL: {str(e)}"
        )


@app.post("/api/v1/analyze/bulk", tags=["Analysis"])
async def analyze_urls_bulk(request: BulkURLAnalysisRequest):
    """
    Analyze multiple URLs for phishing indicators.

    Accepts up to 100 URLs per request and returns analysis results for each.

    Returns an array of analysis results, one for each input URL.
    """
    try:
        results = []
        for url in request.urls:
            result = detector.analyze_url(url)
            results.append(result)

        return JSONResponse(content={
            "total": len(results),
            "results": results
        }, status_code=200)
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error analyzing URLs: {str(e)}"
        )


@app.get("/api/v1/check", tags=["Analysis"])
async def check_url(
    url: str = Query(
        ...,
        description="The URL to check",
        examples=["https://example.com"]
    )
):
    """
    Quick check if a URL is likely phishing (GET endpoint).

    This is a simplified endpoint that returns a simple yes/no answer
    along with the risk score.

    Query Parameters:
    - url: The URL to check

    Returns a simplified response indicating if the URL is phishing.
    """
    try:
        result = detector.analyze_url(url)

        return JSONResponse(content={
            "url": result['url'],
            "is_phishing": result['is_phishing'],
            "risk_score": result['risk_score'],
            "risk_level": result['risk_level'],
            "indicators_count": len(result['indicators'])
        }, status_code=200)
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error checking URL: {str(e)}"
        )


@app.get("/api/v1/info", tags=["Information"])
async def get_detector_info():
    """
    Get information about the phishing detector.

    Returns details about the detection methods, thresholds, and capabilities.
    """
    return JSONResponse(content={
        "detector_version": "1.0.0",
        "risk_threshold": detector.risk_threshold,
        "detection_methods": [
            "IP address detection",
            "Suspicious TLD checking",
            "URL length analysis",
            "Suspicious keyword detection",
            "Excessive subdomain detection",
            "HTTPS verification",
            "Homograph/typosquatting detection",
            "Suspicious character detection",
            "URL shortener detection",
            "Suspicious port detection"
        ],
        "risk_levels": {
            "safe": "0-24",
            "low": "1-24",
            "medium": "25-49",
            "high": "50-74",
            "critical": "75-100"
        },
        "suspicious_tlds": detector.SUSPICIOUS_TLDS,
        "suspicious_keywords_count": len(detector.SUSPICIOUS_KEYWORDS)
    }, status_code=200)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
