#!/bin/bash
set -e

echo "🗑 Uninstalling Cookie Master..."

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"

# Remove binary
SUDO=""
if [ -f "/usr/local/bin/cookie-jar" ]; then
    if [ ! -w "/usr/local/bin" ]; then
        SUDO="sudo"
        echo "🔑 Requesting sudo privilege to remove /usr/local/bin/cookie-jar..."
    fi
    $SUDO rm -f /usr/local/bin/cookie-jar
    echo "✅ Removed cookie-jar binary"
fi

# Determine folders
if [ "$OS" = "linux" ]; then
    SHARE_DIR="$HOME/.local/share/cookie-master"
    FF_EXT_DIR="$HOME/.mozilla/extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}"
    DESKTOP_SHORTCUT="$HOME/.local/share/applications/cookie-master.desktop"
else
    SHARE_DIR="$HOME/Library/Application Support/cookie-master"
    FF_EXT_DIR="$HOME/Library/Application Support/Mozilla/Extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}"
    DESKTOP_SHORTCUT=""
fi

# Remove extensions folder
if [ -d "$SHARE_DIR" ]; then
    rm -rf "$SHARE_DIR"
    echo "✅ Removed extensions directory"
fi

# Remove Firefox extension registration
if [ -d "$FF_EXT_DIR/cookie-master@rubait.snowfox" ]; then
    rm -rf "$FF_EXT_DIR/cookie-master@rubait.snowfox"
    echo "✅ Unregistered Firefox extension"
fi

# Remove Linux desktop shortcut
if [ -n "$DESKTOP_SHORTCUT" ] && [ -f "$DESKTOP_SHORTCUT" ]; then
    rm -f "$DESKTOP_SHORTCUT"
    echo "✅ Removed Desktop shortcut"
fi

echo "🎉 Cookie Master uninstalled successfully!"
