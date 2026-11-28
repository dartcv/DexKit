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

import org.luckypray.dexkit.orm.ConstructorNode
import org.luckypray.dexkit.orm.DexEntity
import org.luckypray.dexkit.orm.DexLoadException
import org.luckypray.dexkit.orm.DexNode
import org.luckypray.dexkit.orm.FieldNode
import org.luckypray.dexkit.orm.MethodNode
import org.luckypray.dexkit.orm.MethodsNode
import org.luckypray.dexkit.wrap.DexClass
import org.luckypray.dexkit.wrap.DexField
import org.luckypray.dexkit.wrap.DexMethod
import java.lang.reflect.AccessibleObject

// Turns located descriptors into reflection objects through the host class loader. Members come back accessible,
// since hooks and reads need them that way.
internal object DexLoaders {
    fun load(node: DexNode<*>, descriptors: List<String>, loader: ClassLoader): Any = when (node) {
        is DexEntity -> {
            check(descriptors.size == 1) {
                "Dex node ${node.name} located ${descriptors.size} classes; it cannot be used as a Class"
            }
            reflect(node, descriptors[0]) { DexClass(it).getInstance(loader) }
        }
        is MethodNode -> reflect(node, descriptors.single()) { DexMethod(it).getMethodInstance(loader).accessible() }
        is ConstructorNode -> reflect(node, descriptors.single()) { DexMethod(it).getConstructorInstance(loader).accessible() }
        is FieldNode -> reflect(node, descriptors.single()) { DexField(it).getFieldInstance(loader).accessible() }
        is MethodsNode -> descriptors.map { descriptor ->
            reflect(node, descriptor) { DexMethod(it).getMethodInstance(loader).accessible() }
        }
    }

    private inline fun <R> reflect(node: DexNode<*>, descriptor: String, load: (String) -> R): R = try {
        load(descriptor)
    } catch (e: Exception) {
        throw DexLoadException(node, descriptor, e)
    }

    private fun <A : AccessibleObject> A.accessible(): A = apply { isAccessible = true }
}
