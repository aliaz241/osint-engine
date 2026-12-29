#!/bin/bash
cd "$(dirname "$0")"
while true; do
  .venv/bin/python app.py >> server.log 2>&1
  echo "$(date) engine exited, restarting in 2s" >> server.log
  sleep 2
done
