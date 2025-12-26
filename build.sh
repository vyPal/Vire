#!/bin/bash

set -e

BUILD_DIR="build"
BIN_NAME="main"

echo "--- Starting build for $BIN_NAME ---"

if [ ! -d "$BUILD_DIR" ]; then
  echo "[1/4] Creating build directory..."
  mkdir "$BUILD_DIR"
fi

echo "[2/4] Running CMake..."
cd "$BUILD_DIR"
cmake -DCMAKE_EXPORT_COMPILE_COMMANDS=ON ..

if [ ! -L "../compile_commands.json" ]; then
  echo "[3/4] Creating LSP symlink..."
  ln -s "$BUILD_DIR/compile_commands.json" ../compile_commands.json
fi

echo "[4/4] Compiling..."
make -j$(nproc)

echo "--- Build Successful! ---"
echo "Executable is at: $BUILD_DIR/$BIN_NAME"
