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

import org.luckypray.dexkit.DexKitBridge
import org.luckypray.dexkit.orm.ClassQuery
import org.luckypray.dexkit.orm.FieldQuery
import org.luckypray.dexkit.orm.MethodQuery
import org.luckypray.dexkit.orm.MethodsQuery
import org.luckypray.dexkit.query.matchers.ClassMatcher
import org.luckypray.dexkit.query.matchers.FieldMatcher
import org.luckypray.dexkit.query.matchers.MethodMatcher
import org.luckypray.dexkit.result.ClassData
import org.luckypray.dexkit.result.FieldData
import org.luckypray.dexkit.result.MethodData

// How a definition finds its candidates. Definitions only carry a locator; DexSession interprets it during an analysis,
// so declaring an owner never touches a bridge.

internal sealed class ClassLocator {
    class Search(val inPackages: List<String>, val matcher: ClassMatcher.() -> Unit) : ClassLocator()
    class Named(val className: String) : ClassLocator()
    class DeclaringClassOfMethod(val method: MethodQuery) : ClassLocator()
    class ReturnType(val method: MethodQuery) : ClassLocator()
    class ParamType(val method: MethodQuery, val index: Int) : ClassLocator()
    class DeclaringClassOfField(val field: FieldQuery) : ClassLocator()
    class FieldType(val field: FieldQuery) : ClassLocator()
    class SuperClass(val type: ClassQuery) : ClassLocator()
    class DeclaringClasses(val methods: MethodsQuery) : ClassLocator()
    class FirstOf(val alternatives: List<ClassQuery>) : ClassLocator()
    class Custom(val block: (DexKitBridge) -> List<ClassData>) : ClassLocator()
}

internal sealed class MethodLocator {
    // constructor limits the search to <init>, for constructor definitions.
    class Search(
        val searchIn: ClassQuery,
        val inPackages: List<String>,
        val constructor: Boolean,
        val matcher: MethodMatcher.() -> Unit,
    ) : MethodLocator()
    class Invokes(val method: MethodQuery) : MethodLocator()
    class Callers(val method: MethodQuery) : MethodLocator()
    class DeclaredMethods(val type: ClassQuery) : MethodLocator()

    // The resolved methods of another query, narrowed by the definition's filters.
    class Of(val methods: MethodsQuery) : MethodLocator()

    // Each alternative is a MethodQuery, MethodsQuery or ConstructorQuery, matching the definition's kind.
    class FirstOf(val alternatives: List<Any>) : MethodLocator()
    class Custom(val block: (DexKitBridge) -> List<MethodData>) : MethodLocator()
}

internal sealed class FieldLocator {
    class Search(val searchIn: ClassQuery, val inPackages: List<String>, val matcher: FieldMatcher.() -> Unit) : FieldLocator()
    class FirstOf(val alternatives: List<FieldQuery>) : FieldLocator()
    class Custom(val block: (DexKitBridge) -> List<FieldData>) : FieldLocator()
}
