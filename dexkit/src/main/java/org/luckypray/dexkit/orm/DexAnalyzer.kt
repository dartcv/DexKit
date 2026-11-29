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

import org.luckypray.dexkit.DexKitBridge
import org.luckypray.dexkit.orm.internal.DexSession

/** The steps of one analysis, announced before each starts, so a progress bar can follow the real work. */
enum class DexAnalysisStep { LOADING_NATIVE, OPENING_DEX, SEARCHING }

/**
 * Runs one analysis over [analyze]'s nodes. It reports the outcome of every named node it resolves, including the
 * dependencies the targets pull in, and throws only when the analysis cannot run at all.
 */
interface DexAnalyzer {
    fun analyze(
        nodes: List<DexNode<*>>,
        stored: (DexNode<*>) -> DexOutcome?,
        onStep: (DexAnalysisStep) -> Unit,
        onOutcome: (DexNode<*>, DexOutcome) -> Unit,
    )
}

/**
 * Analyzes with DexKit: loads the native library, opens one bridge and resolves every node in one session. DexKit
 * does not load its own library; [loadNative] does, from the class loader that defined DexKitBridge.
 */
class DexKitAnalyzer(
    private val loadNative: () -> Unit = { System.loadLibrary("dexkit") },
    private val openBridge: () -> DexKitBridge,
) : DexAnalyzer {
    override fun analyze(
        nodes: List<DexNode<*>>,
        stored: (DexNode<*>) -> DexOutcome?,
        onStep: (DexAnalysisStep) -> Unit,
        onOutcome: (DexNode<*>, DexOutcome) -> Unit,
    ) {
        onStep(DexAnalysisStep.LOADING_NATIVE)
        loadNative()
        onStep(DexAnalysisStep.OPENING_DEX)
        openBridge().use { bridge ->
            onStep(DexAnalysisStep.SEARCHING)
            DexSession(bridge, stored, onOutcome).use { session -> nodes.forEach { session.resolve(it) } }
        }
    }
}

/** Answers every node from [answer] without DexKit, for tests; null or empty means the node was not located. */
fun mapAnalyzer(answer: (DexNode<*>) -> List<String>?): DexAnalyzer = object : DexAnalyzer {
    override fun analyze(
        nodes: List<DexNode<*>>,
        stored: (DexNode<*>) -> DexOutcome?,
        onStep: (DexAnalysisStep) -> Unit,
        onOutcome: (DexNode<*>, DexOutcome) -> Unit,
    ) {
        DexAnalysisStep.values().forEach(onStep)
        for (node in nodes) {
            val located = answer(node)?.takeIf { it.isNotEmpty() }
            onOutcome(node, located?.let { DexOutcome.Located(it) } ?: DexOutcome.Failed("not located"))
        }
    }
}
