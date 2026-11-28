#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx512m
MUT_TIMEOUT=300 python3 mcr/manual_rewrites.py > mcr/manual-rewrites.log 2>&1
MUT_TIMEOUT=300 python3 mcr/oracle_multi.py mcr/pass3-input.log MoqtChatRooms.cfg MoqtChatRooms_limit.cfg MoqtChatRooms_host.cfg MoqtChatRooms_replay.cfg MoqtChatRooms_auth.cfg MoqtChatRooms_full.cfg > mcr/oracle-pass3.log 2>&1
MUT_TIMEOUT=600 python3 mcr/oracle_multi.py mcr/pass3-live-input.log MoqtChatRooms_live.cfg > mcr/oracle-pass3-live.log 2>&1
MUT_TIMEOUT=180 python3 mcr/rewrite_unverified.py mcr/unverified-labels.txt MoqtChatRooms.cfg MoqtChatRooms_replay.cfg MoqtChatRooms_host.cfg MoqtChatRooms_auth.cfg > mcr/unverified-rewrites.log 2>&1
echo chain-done >> mcr/unverified-rewrites.log
