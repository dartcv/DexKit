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

import java.util.concurrent.ConcurrentHashMap

/**
 * Where analysis outcomes are kept, one string per node name. [DexRepository] owns the keys and clears the store when
 * its scope changes, so an implementation only stores strings.
 */
interface DexStore {
    fun get(key: String): String?
    fun put(key: String, value: String)
    fun clear()
}

/** A thread-safe store in memory, for tests, desktop tools and read-only snapshots. */
class MemoryDexStore(initial: Map<String, String> = emptyMap()) : DexStore {
    private val values = ConcurrentHashMap(initial)

    override fun get(key: String): String? = values[key]

    override fun put(key: String, value: String) {
        values[key] = value
    }

    override fun clear() = values.clear()
}
