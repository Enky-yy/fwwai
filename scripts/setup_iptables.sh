#!/bin/bash
# Setup iptables NFQUEUE rules for FWWAI
# Run as root

set -e

QUEUE_NUM=1

echo "Setting up FWWAI iptables rules..."

# Flush existing FWWAI rules
iptables -D INPUT -j FWWAI 2>/dev/null || true
iptables -D FORWARD -j FWWAI 2>/dev/null || true
iptables -D OUTPUT -j FWWAI 2>/dev/null || true
iptables -F FWWAI 2>/dev/null || true
iptables -X FWWAI 2>/dev/null || true

# Create FWWAI chain
iptables -N FWWAI

# Jump from built-in chains to FWWAI
iptables -A INPUT -j FWWAI
iptables -A FORWARD -j FWWAI
iptables -A OUTPUT -j FWWAI

# Send to NFQUEUE
iptables -A FWWAI -j NFQUEUE --queue-num "$QUEUE_NUM" --queue-bypass

echo "iptables rules installed. Queue #$QUEUE_NUM"
echo "Verify with: iptables -L FWWAI -n -v"
