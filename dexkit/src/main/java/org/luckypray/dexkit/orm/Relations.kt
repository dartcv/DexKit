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
package org.luckypray.dexkit.orm

import org.luckypray.dexkit.orm.internal.DexSession
import org.luckypray.dexkit.query.UsingFieldMatcherList
import org.luckypray.dexkit.query.enums.UsingType
import org.luckypray.dexkit.query.matchers.ClassMatcher
import org.luckypray.dexkit.query.matchers.FieldMatcher
import org.luckypray.dexkit.query.matchers.InterfacesMatcher
import org.luckypray.dexkit.query.matchers.MethodMatcher
import org.luckypray.dexkit.query.matchers.MethodsMatcher
import org.luckypray.dexkit.query.matchers.ParameterMatcher
import org.luckypray.dexkit.query.matchers.UsingFieldMatcher
import org.luckypray.dexkit.result.ClassData
import org.luckypray.dexkit.result.FieldData
import org.luckypray.dexkit.result.MethodData

// Relations inside DexKit's own matchers. Each one resolves the query it names in the current analysis and hands the
// resolved name or descriptor to DexKit's existing overload, so a matcher stays plain DexKit. All of them are only
// usable while an analysis runs, which is when matcher lambdas are executed.

fun MethodMatcher.declaredClass(query: ClassQuery): MethodMatcher = declaredClass(query.className)

fun MethodMatcher.returnType(query: ClassQuery): MethodMatcher = returnType(query.className)

fun MethodMatcher.paramTypes(vararg queries: ClassQuery): MethodMatcher =
    paramTypes(*Array(queries.size) { queries[it].className })

fun FieldMatcher.declaredClass(query: ClassQuery): FieldMatcher = declaredClass(query.className)

fun FieldMatcher.type(query: ClassQuery): FieldMatcher = type(query.className)

fun ParameterMatcher.type(query: ClassQuery): ParameterMatcher = type(query.className)

fun ClassMatcher.superClass(query: ClassQuery): ClassMatcher = superClass(query.className)

fun InterfacesMatcher.add(query: ClassQuery): InterfacesMatcher = add(query.className)

/** Adds the method [query] resolves to, for `invokeMethods`, `callerMethods`, `readMethods` and `writeMethods`. */
fun MethodsMatcher.add(query: MethodQuery): MethodsMatcher = add(MethodMatcher(query.data.descriptor))

fun UsingFieldMatcherList.add(query: FieldQuery, usingType: UsingType = UsingType.Any): UsingFieldMatcherList =
    also { add(UsingFieldMatcher(query.data.descriptor, usingType)) }

/** The resolved name of the one class this query finds, for mixing with literal names in a matcher. */
val ClassQuery.className: String get() = data.name

/** The resolved class; this query must find exactly one. */
val ClassQuery.data: ClassData
    get() {
        val classes = DexSession.current(this).classes(this)
        check(classes.size == 1) { "$this located ${classes.size} classes; a relation needs exactly one" }
        return classes.single()
    }

/** The resolved method. */
val MethodQuery.data: MethodData get() = DexSession.current(this).methods(this).single()

/** The resolved field. */
val FieldQuery.data: FieldData get() = DexSession.current(this).fields(this).single()
