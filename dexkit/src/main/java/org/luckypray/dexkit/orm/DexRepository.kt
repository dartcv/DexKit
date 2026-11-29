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

import org.luckypray.dexkit.orm.internal.OutcomeCodec
import java.util.Collections
import java.util.IdentityHashMap

/** How far the analysis got: every node of the catalog is located, failed or still pending. */
data class DexStatus(val total: Int, val located: Int, val failed: Int, val pending: Int)

/** searched is how many nodes had no stored outcome; failures maps each of them that was not located to the reason. */
data class DexAnalysis(val searched: Int, val failures: Map<DexNode<*>, String>)

/**
 * The outcomes of one catalog in one store. A node's outcome is searched once per scope: a success is reused by every
 * later launch, and so is a failure, which is never rescanned until the scope changes.
 *
 * @param cacheScope identifies the dex and the build the outcomes belong to; together with the catalog fingerprint it
 *   decides whether the stored outcomes still apply. A different scope clears the store.
 */
class DexRepository private constructor(
    private val catalog: DexCatalog,
    private val store: DexStore,
    // Null for a read-only repository, which never searches and never writes.
    private val analyzer: DexAnalyzer?,
    private val scope: String?,
) {
    constructor(catalog: DexCatalog, store: DexStore, cacheScope: String, analyzer: DexAnalyzer) :
        this(catalog, store, analyzer, "$cacheScope|${catalog.fingerprint}")

    private val lock = Any()

    init {
        if (scope != null && store.get(SCOPE_KEY) != scope) {
            store.clear()
            store.put(SCOPE_KEY, scope)
        }
    }

    /** The nodes with neither a stored success nor a stored failure, which [analyze] would search. */
    fun pending(): List<DexNode<*>> = synchronized(lock) { catalog.nodes.filter { outcomeOf(it) == null } }

    fun status(): DexStatus = synchronized(lock) {
        var located = 0
        var failed = 0
        for (node in catalog.nodes) {
            when (outcomeOf(node)) {
                is DexOutcome.Located -> located++
                is DexOutcome.Failed -> failed++
                null -> Unit
            }
        }
        DexStatus(catalog.nodes.size, located, failed, catalog.nodes.size - located - failed)
    }

    /** The nodes that were not located in this scope, in catalog order, with the stored reason. */
    fun failures(): Map<DexNode<*>, String> = synchronized(lock) {
        val result = LinkedHashMap<DexNode<*>, String>()
        for (node in catalog.nodes) (outcomeOf(node) as? DexOutcome.Failed)?.let { result[node] = it.reason }
        result
    }

    /**
     * Searches every pending node in one analysis and stores both outcomes. Nothing pending means the analyzer is not
     * called, so no dex is opened. A read-only repository analyzes nothing.
     */
    fun analyze(onProgress: (DexAnalysisStep, Int, Int) -> Unit = { _, _, _ -> }): DexAnalysis {
        synchronized(lock) {
            val analyzer = analyzer ?: return DexAnalysis(0, emptyMap())
            val targets = catalog.nodes.filter { outcomeOf(it) == null }
            if (targets.isEmpty()) return DexAnalysis(0, emptyMap())
            val outcomes = run(analyzer, targets, onProgress)
            val failures = LinkedHashMap<DexNode<*>, String>()
            for (node in targets) (outcomes[node] as? DexOutcome.Failed)?.let { failures[node] = it.reason }
            return DexAnalysis(targets.size, failures)
        }
    }

    /**
     * The descriptors of [nodes], in argument order. Nodes without a stored outcome are searched together in one
     * analysis first; a node that is not located throws [DexUnavailableException].
     */
    fun resolve(nodes: Collection<DexNode<*>>): Map<DexNode<*>, List<String>> = synchronized(lock) {
        resolveAll(nodes).mapValues { (node, outcome) ->
            when (outcome) {
                is DexOutcome.Located -> outcome.descriptors
                is DexOutcome.Failed -> throw DexUnavailableException(node, outcome.reason)
            }
        }
    }

    /** A new, empty scope whose nodes load through [classLoader], typically the host's. */
    fun scope(classLoader: ClassLoader): DexScope = DexScope(this, classLoader)

    internal fun requireInCatalog(node: DexNode<*>) {
        require(node in catalog) { "Dex node ${nameOf(node)} is not in the catalog" }
    }

    // Like resolve, but reports failures instead of throwing, so a scope can prefetch all of its nodes at once.
    internal fun resolveAll(nodes: Collection<DexNode<*>>): Map<DexNode<*>, DexOutcome> = synchronized(lock) {
        nodes.forEach { requireInCatalog(it) }
        val result = IdentityHashMap<DexNode<*>, DexOutcome>()
        val missing = ArrayList<DexNode<*>>()
        for (node in nodes) {
            val known = outcomeOf(node)
            if (known != null) result[node] = known else missing += node
        }
        if (missing.isNotEmpty()) {
            val analyzer = analyzer
            if (analyzer == null) {
                for (node in missing) result[node] = DexOutcome.Failed(NOT_ANALYSED)
            } else {
                result.putAll(run(analyzer, missing.distinct(), { _, _, _ -> }))
            }
        }
        nodes.associateWith { result.getValue(it) }
    }

    /** Every stored outcome of the catalog's nodes, by node name, for a process that must not search. */
    fun snapshot(): Map<String, String> = synchronized(lock) {
        val entries = LinkedHashMap<String, String>()
        for (node in catalog.nodes) store.get(node.name)?.let { entries[node.name] = it }
        entries
    }

    /** Forgets every outcome, so the next [analyze] searches everything again; the scope stays. */
    fun reset(): Unit = synchronized(lock) {
        val current = scope ?: throw IllegalStateException("A read-only DexRepository cannot be reset")
        store.clear()
        store.put(SCOPE_KEY, current)
    }

    // Runs the analyzer, stores every catalog node it reports, and returns the stored form of the targets' outcomes.
    private fun run(
        analyzer: DexAnalyzer,
        targets: List<DexNode<*>>,
        onProgress: (DexAnalysisStep, Int, Int) -> Unit,
    ): Map<DexNode<*>, DexOutcome> {
        val remaining: MutableSet<DexNode<*>> = Collections.newSetFromMap(IdentityHashMap())
        remaining += targets
        val outcomes = IdentityHashMap<DexNode<*>, DexOutcome>()
        var done = 0
        // A dependency outside this catalog cannot be stored or named here, so it fails as "not in catalog".
        val stored = { node: DexNode<*> -> if (node in catalog) outcomeOf(node) else DexOutcome.Failed(NOT_IN_CATALOG) }
        analyzer.analyze(targets, stored, { step -> onProgress(step, done, targets.size) }) { node, outcome ->
            if (node in catalog) {
                val encoded = OutcomeCodec.encode(outcome)
                store.put(node.name, encoded)
                if (remaining.remove(node)) {
                    outcomes[node] = checkNotNull(OutcomeCodec.decode(encoded))
                    done++
                    onProgress(DexAnalysisStep.SEARCHING, done, targets.size)
                }
            }
        }
        check(remaining.isEmpty()) { "Dex analysis reported $done of ${targets.size} nodes" }
        return outcomes
    }

    private fun outcomeOf(node: DexNode<*>): DexOutcome? = store.get(node.name)?.let { OutcomeCodec.decode(it) }

    private fun nameOf(node: DexNode<*>): String = runCatching { node.name }.getOrDefault(node.javaClass.simpleName)

    companion object {
        private const val SCOPE_KEY = "#scope"
        private const val NOT_ANALYSED = "not analysed by the main process"
        private const val NOT_IN_CATALOG = "not in catalog"

        /** Serves lookups from a [snapshot] taken by the main process; it never searches. */
        fun readOnly(catalog: DexCatalog, snapshot: Map<String, String>): DexRepository =
            DexRepository(catalog, MemoryDexStore(snapshot), null, null)
    }
}
