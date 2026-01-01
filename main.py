#!/usr/bin/env python3
"""
SBOM SLM Framework - Main Entry Point
Analyzes Docker images for vulnerabilities and compliance
"""

import sys
import argparse
import json
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent))

from src.core.sbom_analyzer import SBOMAnalyzer
from src.utils.formatter import format_result
from src.utils.logger import setup_logger

logger = setup_logger(__name__)

def main():
    """Main entry point"""
    
    # Parse arguments
    parser = argparse.ArgumentParser(
        description="SBOM Analysis using Phi-4-mini SLM",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py "Analyze python:3.11"
  python main.py "Show vulnerabilities in ubuntu:22.04" --verbose
  python main.py "Full analysis of nginx:latest" --json
  python main.py "Check dependencies in node:18" --format json
        """
    )
    
    parser.add_argument(
        "query",
        help="Analysis query (e.g., 'Analyze python:3.11')"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show detailed output including all packages and vulnerabilities"
    )
    
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON"
    )
    
    parser.add_argument(
        "--format",
        choices=["text", "json", "markdown"],
        default="text",
        help="Output format (default: text)"
    )
    
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Don't use cached SBOM results"
    )
    
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Output as Markdown"
    )
    
    args = parser.parse_args()
    
    # Determine output format
    output_format = args.format
    if args.json:
        output_format = "json"
    elif args.markdown:
        output_format = "markdown"
    
    try:
        logger.info(f"Query: {args.query}")
        
        # Perform analysis
        result = SBOMAnalyzer.analyze_image(
            args.query,
            use_cache=not args.no_cache
        )
        
        # Format and display results
        output = format_result(result, format_type=output_format, verbose=args.verbose)
        print(output)
        
        return 0
    
    except ValueError as e:
        logger.error(f"Input error: {e}")
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    
    except RuntimeError as e:
        logger.error(f"Runtime error: {e}")
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
        print("\nAborted by user", file=sys.stderr)
        return 130
    
    except Exception as e:
        logger.error(f"Unexpected error: {e}", exc_info=True)
        print(f"ERROR: Unexpected error: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
