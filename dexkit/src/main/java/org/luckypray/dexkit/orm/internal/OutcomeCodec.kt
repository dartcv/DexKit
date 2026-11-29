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

import org.luckypray.dexkit.orm.DexOutcome

// The stored form of an outcome: "+" and the descriptors one per line, or "-" and the reason. Descriptors never contain
// a newline, and everything after the "-" is the reason, so any reason round-trips. Reasons are cut so a long exception
// text cannot bloat the store.
internal object OutcomeCodec {
    const val MAX_REASON = 500

    fun encode(outcome: DexOutcome): String = when (outcome) {
        is DexOutcome.Located -> "+" + outcome.descriptors.joinToString("\n")
        is DexOutcome.Failed -> "-" + outcome.reason.take(MAX_REASON)
    }

    // Anything else is not ours, and reads as "not analysed".
    fun decode(value: String): DexOutcome? = when {
        value == "+" -> DexOutcome.Located(emptyList())
        value.startsWith("+") -> DexOutcome.Located(value.substring(1).split('\n'))
        value.startsWith("-") -> DexOutcome.Failed(value.substring(1))
        else -> null
    }
}
