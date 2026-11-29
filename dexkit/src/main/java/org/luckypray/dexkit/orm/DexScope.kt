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

import org.luckypray.dexkit.orm.internal.DexLoaders
import java.util.Collections
import java.util.IdentityHashMap
import kotlin.properties.ReadOnlyProperty
import kotlin.reflect.KProperty

/**
 * Something that uses Dex nodes, such as a feature or a helper it shares. Declaring `val send by Sender.send` both
 * registers the node in [dex] and binds it, so the list of what the user needs is complete by construction.
 */
interface DexUser {
    val dex: DexScope

    /** Whether the user cannot work without these nodes; by default one missing node is enough. */
    fun unusable(missing: List<DexNode<*>>): Boolean = missing.isNotEmpty()
}

/**
 * The nodes one user declared, and their reflection objects once loaded. The first load resolves every declared node
 * at once, so the nodes still missing from the store are searched in one analysis.
 */
class DexScope internal constructor(private val repository: DexRepository, private val classLoader: ClassLoader) {
    private val declared = ArrayList<DexNode<*>>()
    private val declaredSet: MutableSet<DexNode<*>> = Collections.newSetFromMap(IdentityHashMap())
    private val loaded = IdentityHashMap<DexNode<*>, Any>()
    private var prefetched: Map<DexNode<*>, DexOutcome>? = null

    /** The declared nodes, in declaration order. */
    val nodes: List<DexNode<*>> get() = synchronized(this) { ArrayList(declared) }

    /** Declares nodes the user reads with [get] rather than through a delegate, such as conditional ones. */
    fun uses(vararg nodes: DexNode<*>) {
        nodes.forEach { register(it) }
    }

    /** Declares everything a helper the user relies on has declared. */
    fun include(other: DexUser) {
        other.dex.nodes.forEach { register(it) }
    }

    /**
     * The node's reflection object: a Class, an accessible Method, Constructor or Field, or a list of Methods. Throws
     * [DexUnavailableException] when the node was not located and [DexLoadException] when the class loader cannot load
     * what was located.
     */
    @Suppress("UNCHECKED_CAST")
    operator fun <T> get(node: DexNode<T>): T {
        synchronized(this) {
            check(node in declaredSet) { "Dex node $node is used but was not declared in this scope" }
            loaded[node]?.let { return it as T }
            val value = when (val outcome = outcomeOf(node)) {
                is DexOutcome.Failed -> throw DexUnavailableException(node, outcome.reason)
                is DexOutcome.Located -> DexLoaders.load(node, outcome.descriptors, classLoader)
            }
            loaded[node] = value
            return value as T
        }
    }

    internal fun register(node: DexNode<*>) {
        repository.requireInCatalog(node)
        synchronized(this) {
            if (declaredSet.add(node)) declared += node
        }
    }

    // A node declared after the first load is resolved on its own.
    private fun outcomeOf(node: DexNode<*>): DexOutcome {
        val known = prefetched ?: repository.resolveAll(declared).also { prefetched = it }
        return known[node] ?: repository.resolveAll(listOf(node)).getValue(node)
    }
}

/** `val send by Sender.send` inside a [DexUser]: declares the node now and loads it on first access. */
operator fun <T> DexNode<T>.provideDelegate(thisRef: DexUser, property: KProperty<*>): ReadOnlyProperty<DexUser, T> {
    thisRef.dex.register(this)
    return NodeProperty(this)
}

/** `val x by node.takeIf { enabled }`: a null node declares nothing and reads as null. */
@JvmName("provideOptionalDelegate")
operator fun <T> DexNode<T>?.provideDelegate(thisRef: DexUser, property: KProperty<*>): ReadOnlyProperty<DexUser, T?> {
    val node = this ?: return ReadOnlyProperty { _, _ -> null }
    thisRef.dex.register(node)
    return NodeProperty(node)
}

// Hook bodies read these on every call, so once loaded a read takes no lock; the scope still loads each node once.
private class NodeProperty<T>(private val node: DexNode<T>) : ReadOnlyProperty<DexUser, T> {
    @Volatile
    private var value: Any? = Unloaded

    @Suppress("UNCHECKED_CAST")
    override fun getValue(thisRef: DexUser, property: KProperty<*>): T {
        val cached = value
        if (cached !== Unloaded) return cached as T
        return thisRef.dex[node].also { value = it }
    }

    private object Unloaded
}
