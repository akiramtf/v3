"""
URL Phishing Detection REST API

A FastAPI-based REST API for detecting phishing URLs using hybrid detection:
- Heuristic-based analysis (10+ detection methods)
- Machine Learning (Random Forest with 36 features)
"""

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, HttpUrl, Field, validator
from typing import Optional, List
from phishing_detector import PhishingDetector

# Initialize FastAPI app
app = FastAPI(
    title="URL Phishing Detection API",
    description="REST API for detecting phishing attempts in URLs using hybrid heuristic and ML-based detection",
    version="2.0.0",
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
    info = {
        "detector_version": "2.0.0",
        "risk_threshold": detector.risk_threshold,
        "ml_enabled": detector.ml_model is not None,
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
    }

    if detector.ml_model is not None:
        info["ml_detection_methods"] = [
            "Random Forest Classifier with 100 estimators",
            "36 extracted features from URLs",
            "Trained on 134+ URLs (phishing and legitimate)",
            "Cross-validation accuracy: ~99%"
        ]

    return JSONResponse(content=info, status_code=200)


@app.get("/api/v1/ml/features", tags=["Machine Learning"])
async def get_ml_feature_importance():
    """
    Get the importance of features used in the ML model.

    Returns feature names and their importance scores.
    Only available if ML model is loaded.
    """
    if detector.ml_model is None:
        raise HTTPException(
            status_code=503,
            detail="ML model not available"
        )

    try:
        feature_importance = detector.ml_model.get_feature_importance()
        sorted_features = sorted(
            feature_importance.items(),
            key=lambda x: x[1],
            reverse=True
        )

        return JSONResponse(content={
            "features": [
                {"name": name, "importance": float(score)}
                for name, score in sorted_features
            ],
            "total_features": len(sorted_features)
        }, status_code=200)

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error getting feature importance: {str(e)}"
        )


@app.get("/api/v1/ml/status", tags=["Machine Learning"])
async def get_ml_status():
    """
    Get the status of the ML model.

    Returns information about whether ML is enabled and model details.
    """
    if detector.ml_model is None:
        return JSONResponse(content={
            "ml_enabled": False,
            "ml_available": False,
            "message": "ML model not loaded. Using heuristic-only detection."
        }, status_code=200)

    return JSONResponse(content={
        "ml_enabled": True,
        "ml_available": True,
        "model_trained": detector.ml_model.is_trained,
        "model_type": "Random Forest Classifier",
        "feature_count": len(detector.ml_model.feature_extractor.get_feature_names())
    }, status_code=200)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
