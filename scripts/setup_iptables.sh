#!/bin/bash
# Setup iptables NFQUEUE rules for AIFW
# Run as root

set -e

QUEUE_NUM=1

echo "Setting up AIFW iptables rules..."

# Flush existing AIFW rules
iptables -D INPUT -j AIFW 2>/dev/null || true
iptables -D FORWARD -j AIFW 2>/dev/null || true
iptables -D OUTPUT -j AIFW 2>/dev/null || true
iptables -F AIFW 2>/dev/null || true
iptables -X AIFW 2>/dev/null || true

# Create AIFW chain
iptables -N AIFW

# Jump from built-in chains to AIFW
iptables -A INPUT -j AIFW
iptables -A FORWARD -j AIFW
iptables -A OUTPUT -j AIFW

# Send to NFQUEUE
iptables -A AIFW -j NFQUEUE --queue-num "$QUEUE_NUM" --queue-bypass

echo "iptables rules installed. Queue #$QUEUE_NUM"
echo "Verify with: iptables -L AIFW -n -v"
