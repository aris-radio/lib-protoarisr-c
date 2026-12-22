#!/bin/bash
# Runs every suite (v1 compatibility and v3), one process per test
set -e
cd "$(dirname "$0")/../test"
make -j"$(getconf _NPROCESSORS_ONLN)" check
