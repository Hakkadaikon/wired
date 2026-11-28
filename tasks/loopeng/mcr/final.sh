#!/bin/sh
cd "$(dirname "$0")/.." || exit 1
export JAVA_TOOL_OPTIONS=-Xmx512m
MUT_TIMEOUT=900 python3 mcr/tick_rewrites.py > mcr/tick-rewrites.log 2>&1
: > MoqtChatRooms.reach.log
sh mcr/reach.sh > mcr/reach-summary.txt 2>&1
echo final-done >> mcr/reach-summary.txt
MUT_TIMEOUT=180 RESUME=mcr/unverified-rewrites.part1.log,mcr/unverified-rewrites.part2.valid.log python3 mcr/rewrite_unverified.py mcr/unverified-labels.txt MoqtChatRooms.cfg MoqtChatRooms_replay.cfg MoqtChatRooms_host.cfg MoqtChatRooms_auth.cfg > mcr/unverified-rewrites.part3.log 2>&1
echo chain-done >> mcr/unverified-rewrites.part3.log
