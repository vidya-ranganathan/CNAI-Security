#!/bin/bash

# SBOM SLM Framework Runner
# Handles environment setup and execution

set -e

# Color output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Check if argument provided
if [ $# -eq 0 ]; then
    echo -e "${RED}Error: No query provided${NC}"
    echo "Usage: ./run.sh \"Your query here\""
    echo ""
    echo "Examples:"
    echo "  ./run.sh \"Analyze python:3.11\""
    echo "  ./run.sh \"Show vulnerabilities in ubuntu:22.04\""
    echo "  ./run.sh \"Full analysis of nginx:latest\""
    exit 1
fi

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo -e "${YELLOW}Virtual environment not found. Running setup...${NC}"
    ./setup.sh
fi

# Activate virtual environment
source venv/bin/activate

# Check if Ollama is running
if ! curl -s http://localhost:11434/api/tags > /dev/null 2>&1; then
    echo -e "${YELLOW}Ollama not running. Starting...${NC}"
    ollama serve &
    sleep 3
fi

# Run analysis
echo -e "${GREEN}Starting SBOM analysis...${NC}"
python main.py "$@"
