#!/bin/bash
# Start the Python LLM agent server
# Run this before starting the Rust firewall

set -e

cd "$(dirname "$0")/../python-agent"

echo "Installing Python dependencies..."
pip install -e .

echo "Starting FWWAI agent server..."
export NVIDIA_API_KEY="${NVIDIA_API_KEY:-your-nvidia-api-key-here}"
python -m server
