#!/usr/bin/env bash
# Empty the build directory before packaging.
BUILD_DIR="$(cd "${0%/*}/../build" && echo "$PWD")"
rm -rf "$BUILD_DIR/"*
