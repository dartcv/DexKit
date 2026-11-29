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

import java.util.Collections
import java.util.IdentityHashMap

/**
 * Names the top-level owners and collects every node they declare. Names must survive code shrinking, so they are
 * given here as literals (generated or hand-written) rather than taken from class names. [fingerprint] changes
 * whenever the declarations change, which invalidates analyses stored for the old ones.
 */
class DexCatalog(val fingerprint: String, vararg owners: Pair<String, DexOwner>) {
    private val members: MutableSet<DexNode<*>> = Collections.newSetFromMap(IdentityHashMap())
    private val byName: Map<String, DexNode<*>>

    /** Owners in name order; each entity comes first, then the members in declaration order. */
    val nodes: List<DexNode<*>>

    init {
        // Every check runs before any name is bound, so a rejected catalog leaves the owners as they were.
        val listed = IdentityHashMap<DexOwner, String>()
        val names = HashSet<String>()
        for ((name, owner) in owners) {
            require(name.isNotBlank()) { "A Dex owner name is blank" }
            val other = listed.put(owner, name)
            require(other == null) { "${owner.label} is listed as both $other and $name" }
            require(names.add(name)) { "Dex owner name $name is listed more than once" }
        }
        for ((name, owner) in owners) owner.checkBindable(name)
        val nodeNames = HashSet<String>()
        for ((name, owner) in owners) {
            for (nodeName in owner.nodeNames(name)) {
                require(nodeNames.add(nodeName)) { "Dex node $nodeName is declared more than once" }
            }
        }
        for ((name, owner) in owners) owner.bindName(name)
        val collected = ArrayList<DexNode<*>>()
        for ((_, owner) in owners.sortedBy { it.first }) collect(owner, collected)
        val index = LinkedHashMap<String, DexNode<*>>()
        for (node in collected) {
            index[node.name] = node
            members += node
        }
        nodes = collected
        byName = index
    }

    operator fun contains(node: DexNode<*>): Boolean = node in members

    fun node(name: String): DexNode<*>? = byName[name]

    private fun collect(owner: DexOwner, into: MutableList<DexNode<*>>) {
        if (owner is DexEntity) into += owner
        for (member in owner.members) {
            when (member) {
                is DexOwner -> collect(member, into)
                is DexNode<*> -> into += member
            }
        }
    }
}
