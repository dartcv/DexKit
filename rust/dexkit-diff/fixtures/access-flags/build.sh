#!/bin/sh
# DexKit - An high-performance runtime parsing library for dex
# implemented in Rust.
# Copyright (C) 2022-2023 LuckyPray
# https://github.com/LuckyPray/DexKit
#
# This program is free software: you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation, either
# version 3 of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see
# <https://www.gnu.org/licenses/>.
# <https://github.com/LuckyPray/DexKit/blob/master/LICENSE>.
#
# Rebuilds classes.dex, the dex of the access-flags README example (`modifiersAndRawFlagsExample`
# in KtReadMeTest.kt / JavaReadMeTest.java), from the same source Gradle's
# `:dexkit:accessFlagsFixtureDex` compiles: dexkit/src/test/java/org/luckypray/dexkit/testflags.
# Needs only a JDK (javac) and the Android build tools (d8); no Gradle.
#
# Usage: ./build.sh   (override BUILD_TOOLS / ANDROID_JAR if your SDK lives elsewhere)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
src=$here/../../../../dexkit/src/test/java/org/luckypray/dexkit/testflags
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
build_tools=${BUILD_TOOLS:-$sdk/build-tools/37.0.0}
android_jar=${ANDROID_JAR:-$sdk/platforms/android-35/android.jar}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

javac --release 8 -nowarn -Xlint:-options -d "$work/classes" "$src"/*.java
"$build_tools/d8" --min-api 21 --lib "$android_jar" --output "$work" \
    $(find "$work/classes" -name '*.class' | sort)
cp "$work/classes.dex" "$here/classes.dex"
