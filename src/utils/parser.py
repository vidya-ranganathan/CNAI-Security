"""
Simple, robust query parser for SBOM SLM
Extracts Docker image name and analysis type
"""

import re
from typing import Tuple
from src.config.settings import DEFAULT_ANALYSIS_TYPE
from src.utils.logger import setup_logger

logger = setup_logger(__name__)

class QueryParser:
    """Parse English queries to extract image name and analysis type"""

    ANALYSIS_TYPE_KEYWORDS = {
        "vulnerabilities": ["vulnerability", "vulnerabilities", "cve", "security", "issue", "risk"],
        "dependencies": ["dependency", "dependencies", "package", "packages", "lib", "module", "require"],
        "licenses": ["license", "licenses", "compliance", "legal"],
        "full": ["full", "complete", "comprehensive", "entire", "all"],
    }

    @staticmethod
    def parse_query(query: str) -> Tuple[str, str]:
        """
        Parse query string to extract image name and analysis type.

        Returns:
            (image_name, analysis_type)
        """
        if not query or not query.strip():
            raise ValueError("Query cannot be empty")

        q = query.strip()
        q_lower = q.lower()
        logger.debug(f"Parsing query: {q!r}")

        image_name = QueryParser._extract_image_name(q_lower)
        analysis_type = QueryParser._extract_analysis_type(q_lower)

        logger.info(f"Parsed - Image: {image_name}, Type: {analysis_type}")
        return image_name, analysis_type

    @staticmethod
    def _extract_image_name(query_lower: str) -> str:
        """
        Extract Docker image name from query.

        Strategy:
        1. Prefer explicit Docker patterns (contain ':' tag or '/' registry)
        2. Choose the LAST such token in the query
        3. As a fallback, look after 'in/of/for' keywords
        """

        # Split into tokens once (keep original order)
        raw_tokens = query_lower.split()
        tokens = [t.strip(".,;:") for t in raw_tokens if t.strip(".,;:")]

        # 1. Explicit Docker-like tokens: must contain ':' or '/'
        docker_candidates = [
            t for t in tokens
            if (":" in t or "/" in t) and len(t) >= 3
        ]

        if docker_candidates:
            # Use the last one in the query – that’s almost always the image
            image = docker_candidates[-1]
            logger.debug(f"Image from explicit token: {image}")
            return image

        # 2. Look for token immediately after common prepositions
        preps = {"in", "of", "for"}
        for i, t in enumerate(tokens[:-1]):
            if t in preps:
                candidate = tokens[i + 1]
                if len(candidate) >= 3:
                    logger.debug(f"Image from prep '{t}': {candidate}")
                    return candidate

        # 3. Fallback – nothing found
        raise ValueError(
            f"Could not extract image name from query: '{query_lower}'\n"
            "Expected something like:\n"
            "  'Analyze python:3.11'\n"
            "  'Show vulnerabilities in ubuntu:22.04'\n"
            "  'Check dependencies in alpine:latest'"
        )

    @staticmethod
    def _extract_analysis_type(query_lower: str) -> str:
        """Determine analysis type from keywords in query."""
        for analysis_type, keywords in QueryParser.ANALYSIS_TYPE_KEYWORDS.items():
            for kw in keywords:
                if kw in query_lower:
                    logger.debug(f"Detected analysis type: {analysis_type}")
                    return analysis_type

        logger.debug(f"Using default analysis type: {DEFAULT_ANALYSIS_TYPE}")
        return DEFAULT_ANALYSIS_TYPE
