#!/bin/bash
set -e

echo "=== wifi-blocker setup ==="

# Check Python 3.10+
python3 -c "import sys; assert sys.version_info >= (3, 10), 'Python 3.10+ required'" || {
    echo "Error: Python 3.10 or higher is required."
    exit 1
}

# Create virtualenv
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Create DB (initializes schema)
python3 -c "from src.database import init_db; init_db()"

echo ""
echo "Setup complete."
echo ""
echo "Run manually (requires sudo for port 53; web runs on port 8080):"
echo "  source .venv/bin/activate"
echo "  sudo .venv/bin/python sniffblock.py serve"
echo ""
echo "Install as a macOS launchd service (auto-starts at boot):"
echo "  sudo .venv/bin/python sniffblock.py service install"
echo "  sudo sniffblock service status   # once installed"
echo ""
echo "Web dashboard: http://localhost:8080"
echo ""
echo "To customize the blocked page, edit:"
echo "  src/web/templates/blocked.html"
