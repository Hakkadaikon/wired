#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx768m
MUT_TIMEOUT=900 python3 mcr/rx_full.py mcr/rx-full.log
echo rx-done >> mcr/rx-full.log
