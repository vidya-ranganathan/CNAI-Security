"""
Main orchestrator for SBOM analysis - REFACTORED
Passes raw Grype JSON directly to SLM for intelligent analysis
"""

import time
from typing import Dict, Any
from src.core.grype_runner import GrypeRunner
from src.core.llm_engine import PhiLLMEngine
from src.models.response_models import AnalysisResult
from src.utils.parser import QueryParser
from src.utils.logger import setup_logger
from datetime import datetime
import json

logger = setup_logger(__name__)

class SBOMAnalyzer:
    """Main SBOM analysis orchestrator"""
    
    @staticmethod
    def analyze_image(query: str, use_cache: bool = True) -> AnalysisResult:
        """
        Analyze Docker image based on query
        
        NEW APPROACH: Pass raw Grype JSON to SLM for intelligent analysis
        
        Args:
            query: User query (e.g., "Analyze python:3.11")
            use_cache: Use cached SBOM results
        
        Returns:
            AnalysisResult with complete analysis
        """
        start_time = time.time()
        
        logger.info(f"Starting analysis for query: {query}")
        
        # Parse query
        image_name, analysis_type = QueryParser.parse_query(query)
        logger.info(f"Parsed - Image: {image_name}, Type: {analysis_type}")
        
        # Scan image with Grype
        grype_data = GrypeRunner.scan_image(image_name, use_cache=use_cache)
        
        logger.info(f"Grype scan completed")
        
        # Extract basic statistics from Grype JSON for logging
        matches = grype_data.get("matches", [])
        logger.info(f"Found {len(matches)} vulnerability matches in Grype output")
        
        # Count unique packages (artifacts)
        unique_packages = set()
        for match in matches:
            artifact = match.get("artifact", {})
            artifact_id = artifact.get("id")
            if artifact_id:
                unique_packages.add(artifact_id)
        
        logger.info(f"Grouped into {len(unique_packages)} unique packages")
        
        # Count severity distribution
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NEGLIGIBLE": 0}
        for match in matches:
            vuln = match.get("vulnerability", {})
            severity = vuln.get("severity", "UNKNOWN").upper()
            if severity in severity_counts:
                severity_counts[severity] += 1
        
        logger.info(f"Severity breakdown: Critical={severity_counts['CRITICAL']}, High={severity_counts['HIGH']}, Medium={severity_counts['MEDIUM']}, Low={severity_counts['LOW']}")
        
        # Pass ENTIRE Grype JSON to SLM for analysis
        # SLM will extract/analyze what it needs based on the prompt
        logger.info("Sending Grype JSON to SLM for intelligent analysis...")
        
        llm_analysis = PhiLLMEngine.analyze_sbom_raw(
            raw_grype_json=grype_data,
            analysis_type=analysis_type,
            image_name=image_name
        )
        
        # Measure execution time
        execution_time = time.time() - start_time
        
        # Create result with raw data + LLM analysis
        result = AnalysisResult(
            image_name=image_name,
            analysis_type=analysis_type,
            sbom=None,  # Not using structured SBOM anymore
            llm_analysis=llm_analysis,
            raw_grype_output=grype_data,
            execution_time_seconds=execution_time,
            cached=False,
            severity_summary=severity_counts,  # Add severity summary for convenience
            package_count=len(unique_packages),
            vulnerability_count=len(matches)
        )
        
        logger.info(f"Analysis completed in {execution_time:.2f}s")
        
        return result
