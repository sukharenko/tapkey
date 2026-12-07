#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${VERSION:-1.0.0}"
ARCH="arm64"
APP_NAME="TapKey"
BUNDLE_ID="com.sukharenko.tapkey"
BUILD_DIR="$ROOT_DIR/build/release"
DIST_DIR="$ROOT_DIR/dist"
STAGING_DMG="$BUILD_DIR/dmg-staging"
STAGING_PKG="$BUILD_DIR/pkg-staging"

echo "==> Generating Xcode project..."
cd "$ROOT_DIR"
xcodegen generate

echo "==> Building Release ($APP_NAME $VERSION)..."
rm -rf "$BUILD_DIR" "$DIST_DIR"
mkdir -p "$BUILD_DIR" "$DIST_DIR" "$STAGING_DMG" "$STAGING_PKG"

xcodebuild \
  -project "$ROOT_DIR/TapKey.xcodeproj" \
  -scheme "$APP_NAME" \
  -configuration Release \
  -derivedDataPath "$BUILD_DIR/DerivedData" \
  ARCHS="$ARCH" \
  ONLY_ACTIVE_ARCH=YES \
  build | tail -n 25

APP_PATH="$BUILD_DIR/DerivedData/Build/Products/Release/$APP_NAME.app"
FRAMEWORKS_DIR="$APP_PATH/Contents/Frameworks"
EXECUTABLE="$APP_PATH/Contents/MacOS/$APP_NAME"
mkdir -p "$FRAMEWORKS_DIR"

echo "==> Bundling libfido2, libcbor, and libcrypto for zero-Homebrew portability..."
FIDO_LIB="$(brew --prefix libfido2)/lib/libfido2.1.dylib"
CBOR_LIB="$(brew --prefix libcbor)/lib/libcbor.0.14.dylib"
CRYPTO_LIB="$(brew --prefix openssl@3)/lib/libcrypto.3.dylib"

cp -L "$FIDO_LIB"   "$FRAMEWORKS_DIR/libfido2.1.dylib"
cp -L "$CBOR_LIB"   "$FRAMEWORKS_DIR/libcbor.0.14.dylib"
cp -L "$CRYPTO_LIB" "$FRAMEWORKS_DIR/libcrypto.3.dylib"
chmod 755 "$FRAMEWORKS_DIR"/*.dylib

# Rewrite dylib IDs & cross-references to @loader_path
install_name_tool -id "@rpath/libcrypto.3.dylib"   "$FRAMEWORKS_DIR/libcrypto.3.dylib"
install_name_tool -id "@rpath/libcbor.0.14.dylib"  "$FRAMEWORKS_DIR/libcbor.0.14.dylib"
install_name_tool -id "@rpath/libfido2.1.dylib"    "$FRAMEWORKS_DIR/libfido2.1.dylib"

for ref in $(otool -L "$FRAMEWORKS_DIR/libfido2.1.dylib" | awk '/\/opt\/homebrew|\/usr\/local/{print $1}'); do
  base="$(basename "$ref")"
  install_name_tool -change "$ref" "@loader_path/$base" "$FRAMEWORKS_DIR/libfido2.1.dylib"
done

for ref in $(otool -L "$EXECUTABLE" | awk '/\/opt\/homebrew|\/usr\/local/{print $1}'); do
  base="$(basename "$ref")"
  install_name_tool -change "$ref" "@executable_path/../Frameworks/$base" "$EXECUTABLE"
done

echo "==> Verifying zero external Homebrew dependencies..."
if otool -L "$EXECUTABLE" "$FRAMEWORKS_DIR"/*.dylib | grep -E "/opt/homebrew|/usr/local"; then
  echo "ERROR: Unbundled Homebrew dylib reference found!" >&2
  exit 1
fi
echo "OK: All runtime libraries are bundled inside TapKey.app/Contents/Frameworks"

echo "==> Ad-hoc code signing bundled libraries and app with smartcard entitlement..."
for dylib in "$FRAMEWORKS_DIR"/*.dylib; do
  codesign --force --sign - "$dylib"
done
codesign --force --sign - \
  --entitlements "$ROOT_DIR/TapKey/TapKey.entitlements" \
  --generate-entitlement-der \
  "$APP_PATH"
codesign --verify --deep --strict "$APP_PATH"

echo "==> Creating DMG ($APP_NAME-$VERSION-$ARCH.dmg)..."
cp -R "$APP_PATH" "$STAGING_DMG/$APP_NAME.app"
ln -s /Applications "$STAGING_DMG/Applications"

DMG_PATH="$DIST_DIR/$APP_NAME-$VERSION-$ARCH.dmg"
hdiutil create \
  -volname "$APP_NAME $VERSION" \
  -srcfolder "$STAGING_DMG" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

echo "==> Creating PKG ($APP_NAME-$VERSION-$ARCH.pkg)..."
COMPONENT_PKG="$STAGING_PKG/$APP_NAME-component.pkg"
PKG_PATH="$DIST_DIR/$APP_NAME-$VERSION-$ARCH.pkg"

pkgbuild \
  --component "$APP_PATH" \
  --install-location "/Applications" \
  --identifier "$BUNDLE_ID" \
  --version "$VERSION" \
  "$COMPONENT_PKG"

productbuild \
  --package "$COMPONENT_PKG" \
  --identifier "$BUNDLE_ID.installer" \
  --version "$VERSION" \
  "$PKG_PATH"

echo "==> Generating SHA256SUMS.txt..."
cd "$DIST_DIR"
shasum -a 256 "$APP_NAME-$VERSION-$ARCH.dmg" "$APP_NAME-$VERSION-$ARCH.pkg" > SHA256SUMS.txt
cat SHA256SUMS.txt
ls -lh "$DIST_DIR"
