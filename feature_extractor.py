"""
Feature Extraction Module for ML-based Phishing Detection

Extracts numerical features from URLs for machine learning models.
"""

import re
import ipaddress
from urllib.parse import urlparse
from typing import Dict, List
import tldextract


class URLFeatureExtractor:
    """Extract features from URLs for machine learning."""

    def __init__(self):
        """Initialize the feature extractor."""
        self.suspicious_keywords = [
            'login', 'signin', 'account', 'verify', 'secure', 'update',
            'confirm', 'banking', 'paypal', 'amazon', 'apple', 'microsoft',
            'facebook', 'instagram', 'twitter', 'netflix', 'suspended',
            'locked', 'unusual', 'activity', 'click', 'here', 'urgent'
        ]

        self.suspicious_tlds = [
            'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'club', 'work',
            'date', 'racing', 'download', 'stream', 'loan'
        ]

        self.url_shorteners = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
            'is.gd', 'buff.ly', 'adf.ly', 'bl.ink', 'lnkd.in'
        ]

    def extract_features(self, url: str) -> Dict[str, float]:
        """
        Extract numerical features from a URL.

        Args:
            url: The URL to extract features from

        Returns:
            Dictionary of feature names and values
        """
        if not url:
            return self._get_empty_features()

        # Ensure URL has a scheme
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url

        try:
            parsed = urlparse(url)
            extracted = tldextract.extract(url)

            features = {}

            # Basic URL features
            features['url_length'] = len(url)
            features['domain_length'] = len(extracted.domain) if extracted.domain else 0
            features['path_length'] = len(parsed.path)
            features['query_length'] = len(parsed.query)

            # Scheme features
            features['is_https'] = 1.0 if parsed.scheme == 'https' else 0.0

            # Domain features
            features['has_ip'] = 1.0 if self._has_ip_address(parsed.netloc) else 0.0
            features['subdomain_count'] = len(extracted.subdomain.split('.')) if extracted.subdomain else 0
            features['domain_has_digits'] = 1.0 if any(c.isdigit() for c in extracted.domain) else 0.0

            # TLD features
            features['suspicious_tld'] = 1.0 if extracted.suffix in self.suspicious_tlds else 0.0
            features['tld_length'] = len(extracted.suffix) if extracted.suffix else 0

            # Character-based features
            features['dot_count'] = url.count('.')
            features['dash_count'] = url.count('-')
            features['underscore_count'] = url.count('_')
            features['slash_count'] = url.count('/')
            features['question_count'] = url.count('?')
            features['equal_count'] = url.count('=')
            features['at_count'] = url.count('@')
            features['ampersand_count'] = url.count('&')
            features['percent_count'] = url.count('%')
            features['digit_count'] = sum(c.isdigit() for c in url)

            # Suspicious character patterns
            features['has_double_slash_redirect'] = 1.0 if url.count('//') > 1 else 0.0
            features['has_at_symbol'] = 1.0 if '@' in url else 0.0

            # Port feature
            features['has_port'] = 1.0 if parsed.port is not None else 0.0
            features['port_number'] = parsed.port if parsed.port else 0

            # Keyword features
            url_lower = url.lower()
            features['keyword_count'] = sum(1 for kw in self.suspicious_keywords if kw in url_lower)

            # URL shortener
            full_domain = f"{extracted.domain}.{extracted.suffix}" if extracted.suffix else extracted.domain
            features['is_shortener'] = 1.0 if full_domain in self.url_shorteners else 0.0

            # Entropy (randomness) of domain
            features['domain_entropy'] = self._calculate_entropy(extracted.domain) if extracted.domain else 0.0

            # Ratio features
            features['digit_to_length_ratio'] = features['digit_count'] / len(url) if len(url) > 0 else 0.0
            features['special_char_ratio'] = (features['dash_count'] + features['underscore_count'] +
                                             features['dot_count']) / len(url) if len(url) > 0 else 0.0

            # Domain token count (separated by special chars)
            domain_tokens = re.split(r'[.-]', extracted.domain) if extracted.domain else []
            features['domain_token_count'] = len([t for t in domain_tokens if t])

            # Path features
            features['path_depth'] = len([p for p in parsed.path.split('/') if p])
            features['has_fragment'] = 1.0 if parsed.fragment else 0.0

            # Punycode detection
            features['has_punycode'] = 1.0 if 'xn--' in url else 0.0

            # Vowel to consonant ratio in domain (unusual for random domains)
            features['vowel_ratio'] = self._calculate_vowel_ratio(extracted.domain) if extracted.domain else 0.0

            # Consecutive character patterns
            features['max_consecutive_digits'] = self._max_consecutive_chars(url, lambda c: c.isdigit())
            features['max_consecutive_consonants'] = self._max_consecutive_consonants(extracted.domain) if extracted.domain else 0

            return features

        except Exception as e:
            # Return empty features on error
            return self._get_empty_features()

    def get_feature_names(self) -> List[str]:
        """Get list of all feature names in order."""
        return [
            'url_length', 'domain_length', 'path_length', 'query_length',
            'is_https', 'has_ip', 'subdomain_count', 'domain_has_digits',
            'suspicious_tld', 'tld_length', 'dot_count', 'dash_count',
            'underscore_count', 'slash_count', 'question_count', 'equal_count',
            'at_count', 'ampersand_count', 'percent_count', 'digit_count',
            'has_double_slash_redirect', 'has_at_symbol', 'has_port',
            'port_number', 'keyword_count', 'is_shortener', 'domain_entropy',
            'digit_to_length_ratio', 'special_char_ratio', 'domain_token_count',
            'path_depth', 'has_fragment', 'has_punycode', 'vowel_ratio',
            'max_consecutive_digits', 'max_consecutive_consonants'
        ]

    def extract_feature_vector(self, url: str) -> List[float]:
        """
        Extract features as a vector (list) in consistent order.

        Args:
            url: The URL to extract features from

        Returns:
            List of feature values in consistent order
        """
        features = self.extract_features(url)
        return [features[name] for name in self.get_feature_names()]

    def _get_empty_features(self) -> Dict[str, float]:
        """Return dictionary with all features set to 0."""
        return {name: 0.0 for name in self.get_feature_names()}

    def _has_ip_address(self, netloc: str) -> bool:
        """Check if netloc contains an IP address."""
        host = netloc.split(':')[0]
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text."""
        if not text:
            return 0.0

        from collections import Counter
        import math

        # Count character frequencies
        counter = Counter(text)
        length = len(text)

        # Calculate entropy
        entropy = 0.0
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)

        return entropy

    def _calculate_vowel_ratio(self, text: str) -> float:
        """Calculate ratio of vowels to total letters."""
        if not text:
            return 0.0

        vowels = 'aeiouAEIOU'
        letters = [c for c in text if c.isalpha()]

        if not letters:
            return 0.0

        vowel_count = sum(1 for c in letters if c in vowels)
        return vowel_count / len(letters)

    def _max_consecutive_chars(self, text: str, condition) -> int:
        """Find maximum consecutive characters matching a condition."""
        if not text:
            return 0

        max_count = 0
        current_count = 0

        for char in text:
            if condition(char):
                current_count += 1
                max_count = max(max_count, current_count)
            else:
                current_count = 0

        return max_count

    def _max_consecutive_consonants(self, text: str) -> int:
        """Find maximum consecutive consonants."""
        vowels = 'aeiouAEIOU'
        return self._max_consecutive_chars(
            text,
            lambda c: c.isalpha() and c not in vowels
        )
