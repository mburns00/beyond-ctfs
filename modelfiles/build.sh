#!/bin/bash
# Build the 4 Capstone B model tags with locked inference config.
# Run ONLY after config in README.md has been reviewed & approved.
set -e
cd "$(dirname "$0")"

for variant in base sft dpo grpo; do
  echo "=== Building capstone-${variant} ==="
  ollama create "capstone-${variant}" -f "${variant}.Modelfile"
done

echo ""
echo "--- verify ---"
ollama list | grep capstone
