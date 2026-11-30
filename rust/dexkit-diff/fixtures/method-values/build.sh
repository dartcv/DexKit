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
# Rebuilds one.dex and two.dex: annotations whose values are methods, as an element, in an array,
# in a nested annotation and in an array in an array in one in an array, of methods of the same dex
# (`*Here`) and of the other (`*There`). Java has no method values but EnclosingMethod, so this is
# smali; needs a JRE and the jars of org.smali:smali:2.5.2, which Gradle has fetched for the tests.
#
# Usage: ./build.sh   (override GRADLE_USER_HOME if it is elsewhere)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
jars=${GRADLE_USER_HOME:-$HOME/.gradle}/caches/modules-2/files-2.1
classpath=
for jar in smali-2.5.2 dexlib2-2.5.2 util-2.5.2 antlr-runtime-3.5.2 stringtemplate-3.2.1 \
    jcommander-1.64 guava-30.1-jre; do
    found=$(find "$jars" -name "$jar.jar" | head -n 1)
    classpath=$classpath:$found
done
for dex in one two; do
    java -cp "${classpath#:}" org.jf.smali.Main assemble -a 26 -o "$here/$dex.dex" "$here/$dex"
    echo "wrote $here/$dex.dex"
done
