#!/bin/bash

# Define the script name
SCRIPT="solve.sage"

# Check if the file exists before starting
if [[ ! -f "$SCRIPT" ]]; then
    echo "Error: $SCRIPT not found!"
    exit 1
fi

echo "Starting loop: Running 'sage $SCRIPT' until success (exit code 0)..."

# Initialize a counter
attempt=1

while true; do
    echo "--- Attempt #$attempt ---"
    
    # Run sage on the script
    sage "$SCRIPT"
    
    # Capture the exit status
    status=$?
    
    if [[ $status -eq 0 ]]; then
        echo "------------------------------------------"
        echo "Success! Script exited with code 0 after $attempt attempts."
        break
    else
        echo "Script failed with exit code $status. Retrying..."
        ((attempt++))
        # Optional: add a small sleep to prevent CPU hammering if it fails instantly
        sleep 1
    fi
done