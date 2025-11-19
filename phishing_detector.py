"""
URL Phishing Detection Module

This module provides functionality to analyze URLs for phishing indicators.
"""

import re
import ipaddress
from urllib.parse import urlparse
from typing import Dict, List, Any, Optional
import tldextract


class PhishingDetector:
    """Detects phishing attempts in URLs using multiple heuristics and ML."""

    # Suspicious keywords commonly found in phishing URLs
    SUSPICIOUS_KEYWORDS = [
        'login', 'signin', 'account', 'verify', 'secure', 'update',
        'confirm', 'banking', 'paypal', 'amazon', 'apple', 'microsoft',
        'facebook', 'instagram', 'twitter', 'netflix', 'suspended',
        'locked', 'unusual', 'activity', 'click', 'here', 'urgent'
    ]

    # Suspicious top-level domains often used in phishing
    SUSPICIOUS_TLDS = [
        'tk', 'ml', 'ga', 'cf', 'gq',  # Free domains
        'top', 'xyz', 'club', 'work', 'date',
        'racing', 'download', 'stream', 'loan'
    ]

    # Common legitimate domains for reference
    LEGITIMATE_DOMAINS = [
        'google.com', 'facebook.com', 'amazon.com', 'apple.com',
        'microsoft.com', 'netflix.com', 'paypal.com', 'instagram.com',
        'twitter.com', 'linkedin.com', 'github.com', 'stackoverflow.com'
    ]

    def __init__(self, use_ml: bool = True, ml_model_path: str = 'phishing_model.joblib'):
        """
        Initialize the phishing detector.

        Args:
            use_ml: Whether to use ML predictions (default: True)
            ml_model_path: Path to the trained ML model
        """
        self.risk_threshold = 50  # Risk score threshold (0-100)
        self.use_ml = use_ml
        self.ml_model = None

        # Try to load ML model if requested
        if use_ml:
            try:
                from ml_model import PhishingMLModel
                self.ml_model = PhishingMLModel(model_path=ml_model_path)
                if not self.ml_model.is_trained:
                    print("Warning: ML model not trained. Using heuristic-only detection.")
                    self.ml_model = None
            except Exception as e:
                print(f"Warning: Could not load ML model: {e}. Using heuristic-only detection.")
                self.ml_model = None

    def analyze_url(self, url: str) -> Dict[str, Any]:
        """
        Analyze a URL for phishing indicators.

        Args:
            url: The URL to analyze

        Returns:
            Dictionary containing analysis results
        """
        if not url:
            return {
                'url': url,
                'is_phishing': False,
                'risk_score': 0,
                'risk_level': 'unknown',
                'indicators': [],
                'details': {},
                'error': 'Empty URL provided'
            }

        # Ensure URL has a scheme
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url

        try:
            parsed = urlparse(url)
            extracted = tldextract.extract(url)

            indicators = []
            details = {}
            risk_score = 0

            # Check 1: IP address instead of domain
            ip_result = self._check_ip_address(parsed.netloc)
            if ip_result['is_ip']:
                risk_score += 20
                indicators.append('ip_address_used')
                details['ip_address'] = ip_result

            # Check 2: Suspicious TLD
            tld_result = self._check_suspicious_tld(extracted.suffix)
            if tld_result['is_suspicious']:
                risk_score += 15
                indicators.append('suspicious_tld')
                details['tld'] = tld_result

            # Check 3: URL length
            length_result = self._check_url_length(url)
            if length_result['is_suspicious']:
                risk_score += 10
                indicators.append('excessive_length')
                details['length'] = length_result

            # Check 4: Suspicious keywords
            keyword_result = self._check_suspicious_keywords(url.lower())
            if keyword_result['found_keywords']:
                risk_score += len(keyword_result['found_keywords']) * 5
                indicators.append('suspicious_keywords')
                details['keywords'] = keyword_result

            # Check 5: Excessive subdomains
            subdomain_result = self._check_excessive_subdomains(extracted.subdomain)
            if subdomain_result['is_suspicious']:
                risk_score += 15
                indicators.append('excessive_subdomains')
                details['subdomains'] = subdomain_result

            # Check 6: HTTPS usage
            https_result = self._check_https(parsed.scheme)
            if not https_result['is_https']:
                risk_score += 10
                indicators.append('no_https')
                details['https'] = https_result

            # Check 7: Homograph/similar domain detection
            homograph_result = self._check_homograph_attack(extracted.domain)
            if homograph_result['is_suspicious']:
                risk_score += 25
                indicators.append('potential_homograph')
                details['homograph'] = homograph_result

            # Check 8: Suspicious characters
            char_result = self._check_suspicious_characters(url)
            if char_result['is_suspicious']:
                risk_score += 10
                indicators.append('suspicious_characters')
                details['characters'] = char_result

            # Check 9: URL shortener
            shortener_result = self._check_url_shortener(extracted.domain, extracted.suffix)
            if shortener_result['is_shortener']:
                risk_score += 10
                indicators.append('url_shortener')
                details['shortener'] = shortener_result

            # Check 10: Port number (non-standard)
            port_result = self._check_suspicious_port(parsed.port)
            if port_result['is_suspicious']:
                risk_score += 15
                indicators.append('suspicious_port')
                details['port'] = port_result

            # Cap risk score at 100
            risk_score = min(risk_score, 100)

            # Determine risk level
            risk_level = self._calculate_risk_level(risk_score)

            # Determine if likely phishing (heuristic-based)
            is_phishing_heuristic = risk_score >= self.risk_threshold

            # Get ML prediction if available
            ml_result = {}
            final_is_phishing = is_phishing_heuristic

            if self.ml_model is not None:
                ml_result = self.ml_model.predict(url)

                # Combine heuristic and ML predictions
                # Use ML prediction if confidence is high, otherwise use heuristic
                if 'ml_is_phishing' in ml_result and ml_result.get('ml_confidence', 0) > 0.7:
                    final_is_phishing = ml_result['ml_is_phishing']
                else:
                    # Use weighted combination
                    final_is_phishing = is_phishing_heuristic or ml_result.get('ml_is_phishing', False)

            result = {
                'url': url,
                'is_phishing': final_is_phishing,
                'risk_score': risk_score,
                'risk_level': risk_level,
                'indicators': indicators,
                'details': details,
                'parsed_url': {
                    'scheme': parsed.scheme,
                    'domain': extracted.domain,
                    'subdomain': extracted.subdomain,
                    'suffix': extracted.suffix,
                    'full_domain': f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain,
                    'path': parsed.path,
                    'query': parsed.query
                }
            }

            # Add ML predictions to result if available
            if ml_result and 'error' not in ml_result:
                result['ml_prediction'] = ml_result.get('ml_prediction')
                result['ml_confidence'] = ml_result.get('ml_confidence')
                result['ml_phishing_probability'] = ml_result.get('ml_phishing_probability')
                result['ml_legitimate_probability'] = ml_result.get('ml_legitimate_probability')
                result['detection_method'] = 'hybrid'  # Both heuristic and ML
            else:
                result['detection_method'] = 'heuristic'  # Only heuristic

            return result

        except Exception as e:
            return {
                'url': url,
                'is_phishing': False,
                'risk_score': 0,
                'risk_level': 'unknown',
                'indicators': [],
                'details': {},
                'error': f'Failed to analyze URL: {str(e)}'
            }

    def _check_ip_address(self, netloc: str) -> Dict[str, Any]:
        """Check if URL uses IP address instead of domain name."""
        # Remove port if present
        host = netloc.split(':')[0]

        try:
            ipaddress.ip_address(host)
            return {
                'is_ip': True,
                'ip': host,
                'reason': 'Legitimate sites rarely use IP addresses directly'
            }
        except ValueError:
            return {'is_ip': False}

    def _check_suspicious_tld(self, tld: str) -> Dict[str, Any]:
        """Check if TLD is commonly used for phishing."""
        if tld in self.SUSPICIOUS_TLDS:
            return {
                'is_suspicious': True,
                'tld': tld,
                'reason': f'TLD "{tld}" is commonly used in phishing attacks'
            }
        return {'is_suspicious': False, 'tld': tld}

    def _check_url_length(self, url: str) -> Dict[str, Any]:
        """Check if URL is excessively long."""
        length = len(url)
        if length > 75:
            return {
                'is_suspicious': True,
                'length': length,
                'reason': 'Excessively long URLs are often used to hide phishing domains'
            }
        return {'is_suspicious': False, 'length': length}

    def _check_suspicious_keywords(self, url: str) -> Dict[str, Any]:
        """Check for suspicious keywords in URL."""
        found_keywords = [kw for kw in self.SUSPICIOUS_KEYWORDS if kw in url]
        return {
            'found_keywords': found_keywords,
            'count': len(found_keywords),
            'reason': 'Phishing URLs often contain urgent or brand-related keywords' if found_keywords else None
        }

    def _check_excessive_subdomains(self, subdomain: str) -> Dict[str, Any]:
        """Check for excessive number of subdomains."""
        if not subdomain:
            return {'is_suspicious': False, 'count': 0}

        subdomain_parts = subdomain.split('.')
        count = len(subdomain_parts)

        if count > 2:
            return {
                'is_suspicious': True,
                'count': count,
                'subdomain': subdomain,
                'reason': 'Multiple subdomains can be used to mimic legitimate sites'
            }
        return {'is_suspicious': False, 'count': count}

    def _check_https(self, scheme: str) -> Dict[str, Any]:
        """Check if URL uses HTTPS."""
        is_https = scheme == 'https'
        return {
            'is_https': is_https,
            'scheme': scheme,
            'reason': None if is_https else 'Lack of HTTPS may indicate an insecure or suspicious site'
        }

    def _check_homograph_attack(self, domain: str) -> Dict[str, Any]:
        """Check for potential homograph attacks (look-alike characters)."""
        # Check for mixed character sets or suspicious lookalike characters
        suspicious_chars = ['xn--']  # Punycode prefix

        for char in suspicious_chars:
            if char in domain:
                return {
                    'is_suspicious': True,
                    'domain': domain,
                    'reason': 'Domain contains punycode or lookalike characters'
                }

        # Check for common typosquatting of popular domains
        for legit_domain in self.LEGITIMATE_DOMAINS:
            base_domain = legit_domain.split('.')[0]
            if base_domain in domain and domain != base_domain:
                # Simple Levenshtein-like check for similarity
                if self._is_similar_domain(domain, base_domain):
                    return {
                        'is_suspicious': True,
                        'domain': domain,
                        'possible_target': base_domain,
                        'reason': f'Domain may be typosquatting "{base_domain}"'
                    }

        return {'is_suspicious': False, 'domain': domain}

    def _is_similar_domain(self, domain1: str, domain2: str) -> bool:
        """Check if two domains are suspiciously similar."""
        # Simple similarity check - could be enhanced with proper Levenshtein distance
        if len(domain1) != len(domain2):
            return False

        differences = sum(1 for a, b in zip(domain1, domain2) if a != b)
        return differences <= 2

    def _check_suspicious_characters(self, url: str) -> Dict[str, Any]:
        """Check for suspicious characters in URL."""
        suspicious_patterns = {
            '@': 'The @ symbol can be used to hide the real domain',
            '//': 'Multiple slashes may indicate URL obfuscation',
        }

        found_patterns = []
        for pattern, reason in suspicious_patterns.items():
            # Count occurrences
            count = url.count(pattern)
            if pattern == '//' and count == 1 and url.startswith('http://'):
                continue  # Normal http://
            elif pattern == '//' and count == 1 and url.startswith('https://'):
                continue  # Normal https://
            elif count > 0:
                found_patterns.append({'pattern': pattern, 'reason': reason})

        if found_patterns:
            return {
                'is_suspicious': True,
                'patterns': found_patterns,
                'reason': 'URL contains characters often used in phishing'
            }

        return {'is_suspicious': False}

    def _check_url_shortener(self, domain: str, tld: str) -> Dict[str, Any]:
        """Check if URL is from a known shortener service."""
        shorteners = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
            'is.gd', 'buff.ly', 'adf.ly', 'bl.ink', 'lnkd.in'
        ]

        full_domain = f"{domain}.{tld}" if tld else domain

        if full_domain in shorteners:
            return {
                'is_shortener': True,
                'service': full_domain,
                'reason': 'URL shorteners can hide the real destination'
            }

        return {'is_shortener': False}

    def _check_suspicious_port(self, port: int) -> Dict[str, Any]:
        """Check for non-standard ports."""
        if port is None:
            return {'is_suspicious': False}

        standard_ports = [80, 443, 8080, 8443]

        if port not in standard_ports:
            return {
                'is_suspicious': True,
                'port': port,
                'reason': f'Non-standard port {port} may indicate a suspicious service'
            }

        return {'is_suspicious': False, 'port': port}

    def _calculate_risk_level(self, risk_score: int) -> str:
        """Calculate risk level based on score."""
        if risk_score >= 75:
            return 'critical'
        elif risk_score >= 50:
            return 'high'
        elif risk_score >= 25:
            return 'medium'
        elif risk_score > 0:
            return 'low'
        else:
            return 'safe'
