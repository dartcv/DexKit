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
# Rebuilds multidex.apk, a three-dex fixture whose classes reference each other across dex files.
# Needs only a JDK (javac, jar) and the Android build tools (d8); no Gradle.
#
#   classes.dex   p1.Main, p1.User, pdup.Dup
#   classes2.dex  p2.*, p1.Main$1 (so its EnclosingMethod names a method of classes.dex)
#   classes3.dex  p3.Far
#
# No class is defined twice: C++ registers declared classes while it builds the dex items in
# parallel, so which dex declares a duplicate is nondeterministic there (ruling R30).
#
# Usage: ./build.sh   (override BUILD_TOOLS / ANDROID_JAR if your SDK lives elsewhere)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
build_tools=${BUILD_TOOLS:-$sdk/build-tools/37.0.0}
android_jar=${ANDROID_JAR:-$sdk/platforms/android-35/android.jar}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

javac --release 8 -g -nowarn -Xlint:-options -d "$work/classes" $(find "$here/src" -name '*.java' | sort)

# Class files of each dex, relative to the javac output.
set1='p1/Main.class p1/User.class pdup/Dup.class'
set2='p2/Base.class p2/Derived.class p2/Iface.class p2/Color.class p2/Tag.class p2/Helper.class p2/Caller.class p1/Main$1.class'
set3='p3/Far.class'

(cd "$work/classes" && jar cf "$work/all.jar" $(find . -name '*.class' | sort))

n=0
for set in "$set1" "$set2" "$set3"; do
    n=$((n + 1))
    (cd "$work/classes" && jar cf "$work/set$n.jar" $set)
    mkdir "$work/out$n"
    "$build_tools/d8" --debug --min-api 21 --lib "$android_jar" --classpath "$work/all.jar" \
        --output "$work/out$n" "$work/set$n.jar"
done

mv "$work/out1/classes.dex" "$work/classes.dex"
mv "$work/out2/classes.dex" "$work/classes2.dex"
mv "$work/out3/classes.dex" "$work/classes3.dex"
touch -t 198001010000 "$work/classes.dex" "$work/classes2.dex" "$work/classes3.dex"
rm -f "$here/multidex.apk"
(cd "$work" && zip -X -q "$here/multidex.apk" classes.dex classes2.dex classes3.dex)
echo "wrote $here/multidex.apk"
