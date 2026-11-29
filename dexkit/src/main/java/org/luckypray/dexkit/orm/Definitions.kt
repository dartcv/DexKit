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

import org.luckypray.dexkit.orm.internal.ClassLocator
import org.luckypray.dexkit.orm.internal.FieldLocator
import org.luckypray.dexkit.orm.internal.MethodLocator
import org.luckypray.dexkit.result.FieldData
import org.luckypray.dexkit.result.MethodData
import kotlin.properties.ReadOnlyProperty
import kotlin.reflect.KProperty

// Unnamed queries. Only these can be bound with `by` inside an owner, which is what makes them named nodes; binding an
// existing node again does not compile. owner is where the builder ran, which a member's default search scope needs.

/** An unnamed class query, for `locate()`, `searchIn` or a relation inside a matcher. */
class ClassDefinition internal constructor(
    internal val owner: DexOwner?,
    internal val locator: ClassLocator,
    internal val many: Boolean,
) : ClassQuery {
    override fun toString(): String = when (locator) {
        is ClassLocator.Search -> (if (many) "findClasses" else "findClass") + " in ${owner?.label}"
        is ClassLocator.Named -> "named(\"${locator.className}\")"
        is ClassLocator.DeclaringClassOfMethod -> "${locator.method}.declaringClass"
        is ClassLocator.ReturnType -> "${locator.method}.returnType"
        is ClassLocator.ParamType -> "${locator.method}.paramTypes[${locator.index}]"
        is ClassLocator.DeclaringClassOfField -> "${locator.field}.declaringClass"
        is ClassLocator.FieldType -> "${locator.field}.type"
        is ClassLocator.SuperClass -> "${locator.type}.superClass"
        is ClassLocator.DeclaringClasses -> "${locator.methods}.declaringClasses"
        is ClassLocator.FirstOf -> "firstOf in ${owner?.label}"
        is ClassLocator.Custom -> "customClass in ${owner?.label}"
    }
}

// How an unnamed method query reads in messages, such as stored failure reasons.
private fun describe(locator: MethodLocator, kind: String, owner: DexOwner?, filtered: Boolean): String {
    val base = when (locator) {
        is MethodLocator.Search -> "$kind in ${owner?.label}"
        is MethodLocator.Invokes -> "${locator.method}.invokes"
        is MethodLocator.Callers -> "${locator.method}.callers"
        is MethodLocator.DeclaredMethods -> "${locator.type}.methods"
        is MethodLocator.Of -> "${locator.methods}"
        is MethodLocator.FirstOf -> "firstOf in ${owner?.label}"
        is MethodLocator.Custom -> "custom ${kind}s in ${owner?.label}"
    }
    return if (filtered) "$base (filtered)" else base
}

/** An unnamed query for exactly one method. */
class MethodDefinition internal constructor(
    internal val owner: DexOwner?,
    internal val locator: MethodLocator,
    internal val filters: List<(MethodData) -> Boolean>,
) : MethodQuery {
    /** Keeps the candidates [predicate] accepts; exactly one must remain. */
    fun filter(predicate: (MethodData) -> Boolean): MethodDefinition = MethodDefinition(owner, locator, filters + predicate)

    operator fun provideDelegate(thisRef: DexOwner, property: KProperty<*>): ReadOnlyProperty<DexOwner, MethodNode> =
        thisRef.register(MethodNode(thisRef, property.name, this)).asProperty()

    override fun toString(): String = describe(locator, "method", owner, filters.isNotEmpty())
}

/** An unnamed query for one or more methods. */
class MethodsDefinition internal constructor(
    internal val owner: DexOwner?,
    internal val locator: MethodLocator,
    internal val filters: List<(MethodData) -> Boolean>,
) : MethodsQuery {
    /** Keeps the candidates [predicate] accepts; at least one must remain. */
    fun filter(predicate: (MethodData) -> Boolean): MethodsDefinition = MethodsDefinition(owner, locator, filters + predicate)

    /** The one candidate [predicate] accepts; exactly one must match. */
    fun single(predicate: (MethodData) -> Boolean): MethodDefinition = MethodDefinition(owner, locator, filters + predicate)

    operator fun provideDelegate(thisRef: DexOwner, property: KProperty<*>): ReadOnlyProperty<DexOwner, MethodsNode> =
        thisRef.register(MethodsNode(thisRef, property.name, this)).asProperty()

    override fun toString(): String = describe(locator, "methods", owner, filters.isNotEmpty())
}

/** An unnamed query for exactly one constructor. */
class ConstructorDefinition internal constructor(
    internal val owner: DexOwner?,
    internal val locator: MethodLocator,
    internal val filters: List<(MethodData) -> Boolean>,
) : ConstructorQuery {
    /** Keeps the candidates [predicate] accepts; exactly one must remain. */
    fun filter(predicate: (MethodData) -> Boolean): ConstructorDefinition =
        ConstructorDefinition(owner, locator, filters + predicate)

    operator fun provideDelegate(thisRef: DexOwner, property: KProperty<*>): ReadOnlyProperty<DexOwner, ConstructorNode> =
        thisRef.register(ConstructorNode(thisRef, property.name, this)).asProperty()

    override fun toString(): String = describe(locator, "constructor", owner, filters.isNotEmpty())
}

/** An unnamed query for exactly one field. */
class FieldDefinition internal constructor(
    internal val owner: DexOwner?,
    internal val locator: FieldLocator,
    internal val filters: List<(FieldData) -> Boolean>,
) : FieldQuery {
    /** Keeps the candidates [predicate] accepts; exactly one must remain. */
    fun filter(predicate: (FieldData) -> Boolean): FieldDefinition = FieldDefinition(owner, locator, filters + predicate)

    operator fun provideDelegate(thisRef: DexOwner, property: KProperty<*>): ReadOnlyProperty<DexOwner, FieldNode> =
        thisRef.register(FieldNode(thisRef, property.name, this)).asProperty()

    override fun toString(): String {
        val base = when (locator) {
            is FieldLocator.Search -> "field in ${owner?.label}"
            is FieldLocator.FirstOf -> "firstOf in ${owner?.label}"
            is FieldLocator.Custom -> "custom fields in ${owner?.label}"
        }
        return if (filters.isNotEmpty()) "$base (filtered)" else base
    }
}

internal fun <T> T.asProperty(): ReadOnlyProperty<DexOwner, T> = ReadOnlyProperty { _, _ -> this }
