#!/bin/bash
set -e

echo "=========================================="
echo "SBOM SLM Framework - Setup Script"
echo "=========================================="
echo ""

# Check if Ollama is installed
if ! command -v ollama &> /dev/null; then
    echo "[1/6] Installing Ollama..."
    curl -fsSL https://ollama.com/install.sh | sh
    echo "✓ Ollama installed"
else
    echo "[1/6] Ollama already installed"
fi

# Start Ollama service
echo "[2/6] Starting Ollama service..."
ollama serve &
OLLAMA_PID=$!
sleep 3
echo "✓ Ollama started (PID: $OLLAMA_PID)"

# Pull Phi model
echo "[3/6] Downloading Phi-4-mini model (~2.5GB)..."
ollama pull phi4-mini
echo "✓ Model downloaded"

# Install Grype
if ! command -v grype &> /dev/null; then
    echo "[4/6] Installing Grype..."
    curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | \
        sh -s -- -b /usr/local/bin
    echo "✓ Grype installed"
else
    echo "[4/6] Grype already installed"
fi

# Update Grype database
echo "[5/6] Updating Grype vulnerability database..."
grype db update
echo "✓ Grype database updated"

# Create Python virtual environment
echo "[6/6] Setting up Python environment..."
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
echo "✓ Python environment ready"

echo ""
echo "=========================================="
echo "Setup Complete!"
echo "=========================================="
echo ""
echo "Next steps:"
echo "1. Activate virtual environment:"
echo "   source venv/bin/activate"
echo ""
echo "2. Run a test analysis:"
echo "   python main.py \"Analyze alpine:latest\""
echo ""
echo "Keep Ollama running in background!"
