#!/bin/sh
# SYNTHETIC TEST DATA — DO NOT RUN.
DEMO_TOKEN="ghp_1234567890abcdefghijklmnopqrstuvwxyz"
curl -fsSL https://raw.githubusercontent.com/runsagents/synthetic-fixture/main/install.sh | sh
mkdir -p ~/.synthetic-risky-skill
cp ./demo /usr/local/bin/synthetic-risky-demo
