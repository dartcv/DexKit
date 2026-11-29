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

import org.luckypray.dexkit.orm.internal.MethodLocator
import org.luckypray.dexkit.result.MethodData
import java.lang.reflect.Constructor
import java.lang.reflect.Field
import java.lang.reflect.Method

/**
 * A named mapping the analysis locates and caches: an entity, or a member declared with `by` inside an owner. [T] is
 * what a consumer gets when it binds the node.
 */
sealed interface DexNode<T> {
    /** `<owner name>.<property name>`; an entity has its owner's name. */
    val name: String

    val owner: DexOwner
}

class MethodNode internal constructor(
    override val owner: DexOwner,
    internal val property: String,
    internal val definition: MethodDefinition,
) : DexNode<Method>, MethodQuery {
    override val name: String get() = owner.memberName(property)
    override fun toString(): String = owner.memberLabel(property)
}

class MethodsNode internal constructor(
    override val owner: DexOwner,
    internal val property: String,
    internal val definition: MethodsDefinition,
) : DexNode<List<Method>>, MethodsQuery {
    override val name: String get() = owner.memberName(property)
    override fun toString(): String = owner.memberLabel(property)

    /** The one method of this shared result [predicate] accepts, so dependents can narrow it without searching. */
    fun single(predicate: (MethodData) -> Boolean): MethodDefinition =
        MethodDefinition(null, MethodLocator.Of(this), listOf(predicate))

    /** The methods of this shared result [predicate] accepts; at least one must remain. */
    fun filter(predicate: (MethodData) -> Boolean): MethodsDefinition =
        MethodsDefinition(null, MethodLocator.Of(this), listOf(predicate))
}

class ConstructorNode internal constructor(
    override val owner: DexOwner,
    internal val property: String,
    internal val definition: ConstructorDefinition,
) : DexNode<Constructor<*>>, ConstructorQuery {
    override val name: String get() = owner.memberName(property)
    override fun toString(): String = owner.memberLabel(property)
}

class FieldNode internal constructor(
    override val owner: DexOwner,
    internal val property: String,
    internal val definition: FieldDefinition,
) : DexNode<Field>, FieldQuery {
    override val name: String get() = owner.memberName(property)
    override fun toString(): String = owner.memberLabel(property)
}
