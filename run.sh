#!/bin/bash
cd /app
mkdir -p /front
exec ./build/bin/network_analyzer "$@"