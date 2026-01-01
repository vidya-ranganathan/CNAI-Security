"""
Execute Grype to generate SBOMs and scan for vulnerabilities
Parses Grype output and returns structured data
"""

import subprocess
import json
import tempfile
from typing import Dict, List, Optional, Any
from pathlib import Path
from src.config.settings import GRYPE_TIMEOUT, CACHE_DIR, CACHE_EXPIRY_HOURS
from src.utils.logger import setup_logger
from datetime import datetime, timedelta

logger = setup_logger(__name__)

class GrypeRunner:
    """Run Grype to generate and analyze SBOMs"""
    
    @staticmethod
    def scan_image(image_name: str, use_cache: bool = True) -> Dict[str, Any]:
        """
        Scan Docker image with Grype and return results
        
        Args:
            image_name: Docker image name (e.g., "python:3.11")
            use_cache: Use cached results if available
        
        Returns:
            Dictionary with SBOM and vulnerability data
        
        Raises:
            RuntimeError: If Grype execution fails
        """
        logger.info(f"Starting Grype scan for image: {image_name}")
        
        # Check cache first
        if use_cache:
            cached_data = GrypeRunner._load_cache(image_name)
            if cached_data:
                logger.info(f"Using cached SBOM for {image_name}")
                return cached_data
        
        # Execute Grype
        try:
            logger.debug(f"Executing: grype {image_name} --output json")
            
            result = subprocess.run(
                [
                    "grype",
                    image_name,
                    "--output", "json"
                ],
                capture_output=True,
                text=True,
                timeout=GRYPE_TIMEOUT
            )
            
            if result.returncode not in [0, 1]:  # 0=ok, 1=vulnerabilities found
                logger.error(f"Grype failed: {result.stderr}")
                raise RuntimeError(f"Grype execution failed: {result.stderr}")
            
            # Parse JSON output
            grype_data = json.loads(result.stdout)
            logger.info(f"Grype scan completed. Found {len(grype_data.get('matches', []))} vulnerabilities")
            
            # Cache the result
            if use_cache:
                GrypeRunner._save_cache(image_name, grype_data)
            
            return grype_data
        
        except subprocess.TimeoutExpired:
            logger.error(f"Grype timed out after {GRYPE_TIMEOUT}s")
            raise RuntimeError(f"Grype scan timed out after {GRYPE_TIMEOUT} seconds")
        
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Grype output: {e}")
            raise RuntimeError(f"Grype output parsing failed: {e}")
        
        except FileNotFoundError:
            logger.error("Grype not found. Install with: install.sh")
            raise RuntimeError(
                "Grype not installed. Run: curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin"
            )
        
        except Exception as e:
            logger.error(f"Unexpected error: {e}")
            raise RuntimeError(f"Grype execution error: {e}")
    
    @staticmethod
    def _get_cache_file(image_name: str) -> Path:
        """Generate cache file path for image"""
        # Sanitize image name for use as filename
        safe_name = image_name.replace("/", "_").replace(":", "_")
        return CACHE_DIR / f"{safe_name}_sbom.json"
    
    @staticmethod
    def _load_cache(image_name: str) -> Optional[Dict[str, Any]]:
        """Load cached SBOM if exists and not expired"""
        cache_file = GrypeRunner._get_cache_file(image_name)
        
        if not cache_file.exists():
            return None
        
        # Check expiry
        file_age = datetime.now() - datetime.fromtimestamp(cache_file.stat().st_mtime)
        if file_age > timedelta(hours=CACHE_EXPIRY_HOURS):
            logger.debug(f"Cache expired for {image_name}")
            cache_file.unlink()
            return None
        
        try:
            with open(cache_file, 'r') as f:
                data = json.load(f)
            logger.debug(f"Loaded cache for {image_name}")
            return data
        
        except (json.JSONDecodeError, IOError) as e:
            logger.warning(f"Failed to load cache: {e}")
            return None
    
    @staticmethod
    def _save_cache(image_name: str, data: Dict[str, Any]) -> None:
        """Save SBOM data to cache"""
        cache_file = GrypeRunner._get_cache_file(image_name)
        
        try:
            with open(cache_file, 'w') as f:
                json.dump(data, f)
            logger.debug(f"Cached SBOM for {image_name}")
        
        except IOError as e:
            logger.warning(f"Failed to save cache: {e}")
