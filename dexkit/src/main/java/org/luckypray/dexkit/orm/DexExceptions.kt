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
 * A node this host build does not provide: the analysis did not locate it, or a read-only process has no outcome for
 * it. Diagnostics tell it apart from a failure of the feature that needed the node.
 */
class DexUnavailableException(val node: DexNode<*>, val reason: String) :
    IllegalStateException("Dex node ${node.name} is unavailable: $reason")

/**
 * The analysis located [descriptor], but the class loader cannot load it, for example because the loader is not the
 * one of the analyzed dex. This is a failure of the user, not a missing node.
 */
class DexLoadException(val node: DexNode<*>, val descriptor: String, cause: Throwable) :
    IllegalStateException("Dex node ${node.name} located $descriptor but it cannot be loaded", cause)
