#!/bin/bash
set -e

echo "🍪 Installing Cookie Master..."

# 1. Detect OS and architecture
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux)
    if [ "$ARCH" = "x86_64" ]; then
      ASSET_NAME="cookie-jar-linux-x86_64"
    else
      echo "❌ Unsupported architecture: $ARCH"
      exit 1
    fi
    ;;
  darwin)
    if [ "$ARCH" = "x86_64" ]; then
      ASSET_NAME="cookie-jar-macos-x86_64"
    elif [ "$ARCH" = "arm64" ] || [ "$ARCH" = "aarch64" ]; then
      ASSET_NAME="cookie-jar-macos-aarch64"
    else
      echo "❌ Unsupported architecture: $ARCH"
      exit 1
    fi
    ;;
  *)
    echo "❌ Unsupported OS: $OS"
    exit 1
    ;;
esac

# 2. Get latest release version and download URL from GitHub
echo "🔍 Fetching latest release info from GitHub..."
RELEASE_JSON=$(curl -s https://api.github.com/repos/snowfox-rubait/cookie-master/releases/latest)
DOWNLOAD_URL=$(echo "$RELEASE_JSON" | grep "browser_download_url" | grep "$ASSET_NAME" | cut -d '"' -f 4)

if [ -z "$DOWNLOAD_URL" ]; then
    echo "❌ Failed to find download URL for asset: $ASSET_NAME"
    exit 1
fi

# 3. Download the binary and verify it against the release SHA256SUMS
TEMP_BIN=$(mktemp)
echo "📥 Downloading binary..."
curl -fsSL -o "$TEMP_BIN" "$DOWNLOAD_URL"

SUMS_URL=$(echo "$RELEASE_JSON" | grep "browser_download_url" | grep "SHA256SUMS" | cut -d '"' -f 4)
if [ -z "$SUMS_URL" ]; then
    echo "❌ Release has no SHA256SUMS; refusing to install unverified binary."
    rm -f "$TEMP_BIN"
    exit 1
fi
EXPECTED=$(curl -fsSL "$SUMS_URL" | awk -v a="$ASSET_NAME" '$2 == a || $2 == "*" a {print $1}')
if [ -z "$EXPECTED" ]; then
    echo "❌ No checksum entry for $ASSET_NAME in SHA256SUMS; refusing to install."
    rm -f "$TEMP_BIN"
    exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL=$(sha256sum "$TEMP_BIN" | awk '{print $1}')
else
    ACTUAL=$(shasum -a 256 "$TEMP_BIN" | awk '{print $1}')
fi
if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "❌ Checksum mismatch for $ASSET_NAME (expected $EXPECTED, got $ACTUAL); refusing to install."
    rm -f "$TEMP_BIN"
    exit 1
fi
echo "✅ Checksum verified."
chmod +x "$TEMP_BIN"

# 4. Install the binary to /usr/local/bin
SUDO=""
if [ ! -w "/usr/local/bin" ]; then
    SUDO="sudo"
    echo "🔑 Requesting sudo privilege to install to /usr/local/bin..."
fi

$SUDO mv "$TEMP_BIN" /usr/local/bin/cookie-jar
echo "✅ Installed cookie-jar binary to /usr/local/bin/cookie-jar"

# 5. Download and install extensions
if [ "$OS" = "linux" ]; then
    SHARE_DIR="$HOME/.local/share/cookie-master"
else
    SHARE_DIR="$HOME/Library/Application Support/cookie-master"
fi

CHROME_URL=$(echo "$RELEASE_JSON" | grep "browser_download_url" | grep "cookie-grabber-chrome.zip" | cut -d '"' -f 4)
FIREFOX_URL=$(echo "$RELEASE_JSON" | grep "browser_download_url" | grep "cookie-grabber-firefox.zip" | cut -d '"' -f 4)

if [ -n "$CHROME_URL" ] && [ -n "$FIREFOX_URL" ]; then
    echo "📁 Installing browser extensions to $SHARE_DIR..."
    mkdir -p "$SHARE_DIR/extensions"
    
    TEMP_DIR=$(mktemp -d)
    curl -sL -o "$TEMP_DIR/chrome.zip" "$CHROME_URL"
    curl -sL -o "$TEMP_DIR/firefox.zip" "$FIREFOX_URL"
    
    unzip -q -o "$TEMP_DIR/chrome.zip" -d "$SHARE_DIR"
    unzip -q -o "$TEMP_DIR/firefox.zip" -d "$SHARE_DIR"
    rm -rf "$TEMP_DIR"
    
    # 6. Register extension in Firefox user profile
    if [ "$OS" = "linux" ]; then
        FF_EXT_DIR="$HOME/.mozilla/extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}"
    else
        FF_EXT_DIR="$HOME/Library/Application Support/Mozilla/Extensions/{ec8030f7-c20a-464f-9b0e-13a3a9e97384}"
    fi

    mkdir -p "$FF_EXT_DIR"
    rm -rf "$FF_EXT_DIR/cookie-master@rubait.snowfox"
    cp -r "$SHARE_DIR/cookie-grabber-firefox" "$FF_EXT_DIR/cookie-master@rubait.snowfox"
    echo "✅ Registered Firefox extension"
else
    echo "⚠️ Failed to resolve extension zip URLs from release assets. Skipping automatic extension setup."
fi

# 7. Create Linux Desktop entry
if [ "$OS" = "linux" ]; then
    DESKTOP_DIR="$HOME/.local/share/applications"
    mkdir -p "$DESKTOP_DIR"
    cat <<EOF > "$DESKTOP_DIR/cookie-master.desktop"
[Desktop Entry]
Name=Cookie Master TUI
Comment=Secure cookie jar CLI & TUI manager
Exec=cookie-jar tui
Terminal=true
Type=Application
Icon=utilities-terminal
Categories=Utility;
EOF
    chmod +x "$DESKTOP_DIR/cookie-master.desktop"
    echo "✅ Created Desktop entry shortcut"
fi

echo "🎉 Cookie Master installed successfully!"
