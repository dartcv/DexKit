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
# Rebuilds annotations.dex: annotations with every type of value, on classes, fields, methods and
# parameters, and annotation classes with every `@Target` (demo.apk has few of either).
# Built for API 26: below that d8 removes TYPE_USE and TYPE_PARAMETER from `@Target`.
# Needs only a JDK (javac, jar) and the Android build tools (d8); no Gradle.
#
# Usage: ./build.sh   (override BUILD_TOOLS / ANDROID_JAR if your SDK lives elsewhere)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
build_tools=${BUILD_TOOLS:-$sdk/build-tools/37.0.0}
android_jar=${ANDROID_JAR:-$sdk/platforms/android-35/android.jar}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

javac --release 8 -encoding UTF-8 -g -nowarn -Xlint:-options -d "$work/classes" \
    $(find "$here/src" -name '*.java' | sort)
(cd "$work/classes" && jar cf "$work/all.jar" $(find . -name '*.class' | sort))
"$build_tools/d8" --debug --min-api 26 --lib "$android_jar" --output "$work" "$work/all.jar"
mv "$work/classes.dex" "$here/annotations.dex"
echo "wrote $here/annotations.dex"
