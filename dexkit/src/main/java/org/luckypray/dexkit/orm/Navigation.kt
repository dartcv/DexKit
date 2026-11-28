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
import org.luckypray.dexkit.orm.internal.MethodLocator

// Navigation from one query to the classes and methods it relates to, like an ORM following a relation. Each step is
// an unnamed definition: use it in locate() or searchIn, or bind it with `by` to name it. Nothing resolves until an
// analysis runs.

/** The class that declares the method. */
val MethodQuery.declaringClass: ClassDefinition
    get() = ClassDefinition(null, ClassLocator.DeclaringClassOfMethod(this), many = false)

/** The method's return type. */
val MethodQuery.returnType: ClassDefinition
    get() = ClassDefinition(null, ClassLocator.ReturnType(this), many = false)

/** The method's parameter types, by index: `send.paramTypes[0]`. */
val MethodQuery.paramTypes: ParamTypes get() = ParamTypes(this)

/** The distinct methods the method invokes. */
val MethodQuery.invokes: MethodsDefinition
    get() = MethodsDefinition(null, MethodLocator.Invokes(this), emptyList())

/** The distinct methods that call the method. */
val MethodQuery.callers: MethodsDefinition
    get() = MethodsDefinition(null, MethodLocator.Callers(this), emptyList())

/** The field's type. */
val FieldQuery.type: ClassDefinition
    get() = ClassDefinition(null, ClassLocator.FieldType(this), many = false)

/** The class that declares the field. */
val FieldQuery.declaringClass: ClassDefinition
    get() = ClassDefinition(null, ClassLocator.DeclaringClassOfField(this), many = false)

/** The class's superclass. */
val ClassQuery.superClass: ClassDefinition
    get() = ClassDefinition(null, ClassLocator.SuperClass(this), many = false)

/** The methods the class declares. */
val ClassQuery.methods: MethodsDefinition
    get() = MethodsDefinition(null, MethodLocator.DeclaredMethods(this), emptyList())

/** The distinct classes that declare these methods. */
val MethodsQuery.declaringClasses: ClassDefinition
    get() = ClassDefinition(null, ClassLocator.DeclaringClasses(this), many = true)

/** The parameter types of a method; an index the method does not have finds no class. */
class ParamTypes internal constructor(private val method: MethodQuery) {
    operator fun get(index: Int): ClassDefinition = ClassDefinition(null, ClassLocator.ParamType(method, index), many = false)
}
