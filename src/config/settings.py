"""
Configuration settings for SBOM SLM Framework
Controls behavior, timeouts, formatting, and defaults
"""

import os
from pathlib import Path

# ============ PATHS ============
BASE_DIR = Path(__file__).parent.parent.parent
DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"
CACHE_DIR = DATA_DIR / "sbom_cache"

# Ensure directories exist
CACHE_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

# ============ OLLAMA CONFIGURATION ============
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "phi4-mini")
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "300"))
OLLAMA_EMBED_MODEL = "nomic-embed-text"
REQUEST_TIMEOUT = 300  # 5 minutes timeout for LLM requests

# ============ LLM PARAMETERS ============
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.7"))
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "1024"))
LLM_TOP_P = float(os.getenv("LLM_TOP_P", "0.9"))

# ============ GRYPE CONFIGURATION ============
GRYPE_TIMEOUT = int(os.getenv("GRYPE_TIMEOUT", "120"))
GRYPE_QUIET = True  # Suppress non-json output

# ============ CACHE SETTINGS ============
CACHE_ENABLED = os.getenv("CACHE_ENABLED", "true").lower() == "true"
CACHE_EXPIRY_HOURS = int(os.getenv("CACHE_EXPIRY_HOURS", "24"))

# ============ LOGGING ============
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
LOG_FILE = LOG_DIR / "app.log"

# ============ OUTPUT FORMATTING ============
OUTPUT_FORMATS = ["text", "json"]
DEFAULT_OUTPUT_FORMAT = "text"
VERBOSE_MODE = False

# ============ QUERY CONFIGURATION ============
SUPPORTED_ANALYSIS_TYPES = [
    "vulnerabilities",
    "dependencies",
    "licenses",
    "full",
    "complete"
]
DEFAULT_ANALYSIS_TYPE = "full"

# ============ VALIDATION ============
MIN_IMAGE_NAME_LENGTH = 3
MAX_IMAGE_NAME_LENGTH = 100
