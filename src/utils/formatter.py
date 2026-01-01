"""
Format analysis results in human-readable ways
Supports text, JSON, and structured markdown output
"""

import json
from typing import Optional
from src.models.response_models import AnalysisResult, SBOM, Vulnerability
from src.utils.logger import setup_logger

logger = setup_logger(__name__)

class OutputFormatter:
    """Format analysis results in various output formats"""
    
    @staticmethod
    def format_text(result: AnalysisResult, verbose: bool = False) -> str:
        """Format result as plain text"""
        output = []
        
        output.append("=" * 80)
        output.append(f"SBOM Analysis Report: {result.image_name}")
        output.append(f"Analysis Type: {result.analysis_type}")
        output.append(f"Timestamp: {result.timestamp}")
        output.append("=" * 80)
        

        
        # LLM ANALYSIS SECTION
        output.append("\nLLM ANALYSIS")
        output.append("-" * 80)
        if result.llm_analysis:
            output.append(result.llm_analysis)
        else:
            output.append("No analysis available")
        
        output.append("\n" + "=" * 80)
        
        return "\n".join(output)

    
    @staticmethod
    def format_markdown(result: AnalysisResult) -> str:
        """
        Format result as Markdown (for documentation/reports)
        
        Args:
            result: Analysis result object
        
        Returns:
            Markdown formatted string
        """
        output = []
        
        # Header
        output.append(f"# SBOM Analysis Report: {result.image_name}")
        output.append("")
        output.append(f"**Generated**: {result.timestamp}")
        output.append(f"**Analysis Type**: {result.analysis_type}")
        output.append(f"**Execution Time**: {result.execution_time_seconds:.2f}s")
        if result.cached:
            output.append("**Status**: ⚠️ Cached Result")
        output.append("")
        
        # Summary
        sbom = result.sbom
        output.append("## Summary")
        output.append("")
        output.append("| Metric | Count |")
        output.append("|--------|-------|")
        output.append(f"| Total Packages | {len(sbom.packages)} |")
        output.append(f"| Vulnerabilities | {sbom.total_vulnerabilities} |")
        output.append(f"| Critical | {sbom.critical_count} |")
        output.append(f"| High | {sbom.high_count} |")
        output.append(f"| Medium | {sbom.medium_count} |")
        output.append(f"| Low | {sbom.low_count} |")
        output.append("")
        
        # Analysis
        output.append("## AI Analysis")
        output.append("")
        output.append(result.llm_analysis)
        output.append("")
        
        return "\n".join(output)

def format_result(result: AnalysisResult, format_type: str = "text", verbose: bool = False) -> str:
    """
    Format result based on format type
    
    Args:
        result: Analysis result
        format_type: "text", "json", or "markdown"
        verbose: Include detailed information
    
    Returns:
        Formatted string
    """
    if format_type == "json":
        return OutputFormatter.format_json(result)
    elif format_type == "markdown":
        return OutputFormatter.format_markdown(result)
    else:  # Default to text
        return OutputFormatter.format_text(result, verbose=verbose)
