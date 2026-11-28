/*
 * DexKit - An high-performance runtime parsing library for dex
 * implemented in C++
 * Copyright (C) 2022-2023 LuckyPray
 * https://github.com/LuckyPray/DexKit
 *
 * This program is free software: you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation, either
 * version 3 of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see
 * <https://www.gnu.org/licenses/>.
 * <https://github.com/LuckyPray/DexKit/blob/master/LICENSE>.
 */
package org.luckypray.dexkit.orm.internal

import org.luckypray.dexkit.orm.ClassQuery
import org.luckypray.dexkit.query.matchers.ClassMatcher
import org.luckypray.dexkit.query.matchers.FieldMatcher
import org.luckypray.dexkit.query.matchers.MethodMatcher

// How a definition finds its candidates. Definitions only carry a locator; DexSession interprets it during an analysis,
// so declaring an owner never touches a bridge.

internal sealed class ClassLocator {
    class Search(val inPackages: List<String>, val matcher: ClassMatcher.() -> Unit) : ClassLocator()
    class Named(val className: String) : ClassLocator()
}

internal sealed class MethodLocator {
    // constructor limits the search to <init>, for constructor definitions.
    class Search(
        val searchIn: ClassQuery,
        val inPackages: List<String>,
        val constructor: Boolean,
        val matcher: MethodMatcher.() -> Unit,
    ) : MethodLocator()
}

internal sealed class FieldLocator {
    class Search(val searchIn: ClassQuery, val inPackages: List<String>, val matcher: FieldMatcher.() -> Unit) : FieldLocator()
}
