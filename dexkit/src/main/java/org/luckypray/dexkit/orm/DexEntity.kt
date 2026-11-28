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

/**
 * Maps one host class, or a set of classes when [locate] uses `findClasses`. The entity is itself a node named after
 * the owner, and its members are searched in its class by default.
 */
abstract class DexEntity : DexOwner, ClassQuery, DexNode<Class<*>> {
    // Not called className: a private member of that name would hide the public ClassQuery.className extension.
    private val knownClassName: String?

    /** An entity that [locate] finds; override it. */
    constructor() : super() {
        knownClassName = null
    }

    /** An entity for the class with this name. */
    constructor(className: String) : super() {
        knownClassName = className
    }

    /** How the class is found. It runs only while an analysis resolves the entity, so it may refer to any owner. */
    open fun locate(): ClassQuery =
        knownClassName?.let { named(it) }
            ?: throw IllegalStateException("$label must override locate() or pass a class name")

    final override val name: String get() = super.name

    final override val owner: DexOwner get() = this

    override fun toString(): String = label
}
