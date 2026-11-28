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

/** Something a Dex analysis resolves to classes: an entity, or an unnamed definition such as `findClass { }`. */
sealed interface ClassQuery

/** Something a Dex analysis resolves to exactly one method. */
sealed interface MethodQuery

/** Something a Dex analysis resolves to one or more methods. */
sealed interface MethodsQuery

/** Something a Dex analysis resolves to exactly one constructor. */
sealed interface ConstructorQuery

/** Something a Dex analysis resolves to exactly one field. */
sealed interface FieldQuery

/**
 * The default `searchIn` of the member builders: the declaring entity inside a [DexEntity], the whole dex inside a
 * [DexSchema]. It is a real object rather than null, so an argument that reads a property of an object that is still
 * being initialized fails Kotlin's null check instead of silently meaning "the default".
 */
internal object OwnerScope : ClassQuery
