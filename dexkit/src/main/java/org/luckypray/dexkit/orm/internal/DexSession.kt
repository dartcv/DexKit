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

import org.luckypray.dexkit.DexKitBridge
import org.luckypray.dexkit.orm.ClassDefinition
import org.luckypray.dexkit.orm.ClassQuery
import org.luckypray.dexkit.orm.ConstructorDefinition
import org.luckypray.dexkit.orm.ConstructorNode
import org.luckypray.dexkit.orm.ConstructorQuery
import org.luckypray.dexkit.orm.DexEntity
import org.luckypray.dexkit.orm.DexNode
import org.luckypray.dexkit.orm.DexOutcome
import org.luckypray.dexkit.orm.DexOwner
import org.luckypray.dexkit.orm.FieldDefinition
import org.luckypray.dexkit.orm.FieldNode
import org.luckypray.dexkit.orm.FieldQuery
import org.luckypray.dexkit.orm.MethodDefinition
import org.luckypray.dexkit.orm.MethodNode
import org.luckypray.dexkit.orm.MethodQuery
import org.luckypray.dexkit.orm.MethodsDefinition
import org.luckypray.dexkit.orm.MethodsNode
import org.luckypray.dexkit.orm.MethodsQuery
import org.luckypray.dexkit.orm.OwnerScope
import org.luckypray.dexkit.query.FindClass
import org.luckypray.dexkit.query.FindField
import org.luckypray.dexkit.query.FindMethod
import org.luckypray.dexkit.result.ClassData
import org.luckypray.dexkit.result.FieldData
import org.luckypray.dexkit.result.MethodData
import java.io.Closeable
import java.util.Collections
import java.util.IdentityHashMap

// A lookup that cannot produce its result; reason is what the analysis records. It is control flow, so it carries no
// stack trace.
internal class ResolutionFailure(val reason: String) : RuntimeException(reason, null, false, false)

/**
 * One analysis over one open bridge, on one thread. Every named node and inline definition is resolved at most once.
 * Dependencies are found while matchers are being built: relation extensions reach the session through [current], so
 * a query refers to another one simply by naming it.
 */
internal class DexSession(
    val bridge: DexKitBridge,
    private val stored: (DexNode<*>) -> DexOutcome?,
    private val report: (DexNode<*>, DexOutcome) -> Unit,
) : Closeable {
    // data holds ClassData, MethodData or FieldData; failure is the recorded reason.
    private class Resolution(val data: List<Any>, val failure: String?)

    private val memo = IdentityHashMap<Any, Resolution>()
    private val stack = ArrayList<DexNode<*>>()
    private val evaluating: MutableSet<Any> = Collections.newSetFromMap(IdentityHashMap())

    init {
        check(active.get() == null) { "A Dex analysis is already running on this thread" }
        active.set(this)
    }

    override fun close() {
        if (active.get() === this) active.remove()
    }

    fun resolve(node: DexNode<*>): DexOutcome = outcomeOf(resolveNode(node))

    fun classes(query: ClassQuery): List<ClassData> = when (query) {
        is DexEntity -> dependency(query)
        is ClassDefinition -> inline(query) { evaluate(query) }
        OwnerScope -> throw IllegalStateException("OwnerScope only stands for a default and is never resolved")
    }

    fun methods(query: MethodQuery): List<MethodData> = when (query) {
        is MethodNode -> dependency(query)
        is MethodDefinition -> inline(query) {
            counted(search(query.owner, query.locator).filter { d -> query.filters.all { it(d) } }, "method", false)
        }
    }

    fun methods(query: MethodsQuery): List<MethodData> = when (query) {
        is MethodsNode -> dependency(query)
        is MethodsDefinition -> inline(query) {
            counted(search(query.owner, query.locator).filter { d -> query.filters.all { it(d) } }, "method", true)
        }
    }

    fun methods(query: ConstructorQuery): List<MethodData> = when (query) {
        is ConstructorNode -> dependency(query)
        is ConstructorDefinition -> inline(query) {
            counted(search(query.owner, query.locator).filter { d -> query.filters.all { it(d) } }, "constructor", false)
        }
    }

    fun fields(query: FieldQuery): List<FieldData> = when (query) {
        is FieldNode -> dependency(query)
        is FieldDefinition -> inline(query) {
            counted(search(query.owner, query.locator).filter { d -> query.filters.all { it(d) } }, "field", false)
        }
    }

    private fun resolveNode(node: DexNode<*>): Resolution {
        memo[node]?.let { return it }
        // A stored outcome is reused, never reported again: a failure stays failed for the scope, and a success is
        // rehydrated from its descriptors instead of searched. Descriptors this dex no longer has mean "search again".
        when (val known = stored(node)) {
            is DexOutcome.Failed -> return Resolution(emptyList(), known.reason).also { memo[node] = it }
            is DexOutcome.Located -> rehydrate(node, known.descriptors)?.let { data ->
                return Resolution(data, null).also { memo[node] = it }
            }
            null -> Unit
        }
        val start = stack.indexOfFirst { it === node }
        if (start >= 0) {
            // Thrown to the dependent, which records the cycle; nothing is memoized for a node still being resolved.
            val path = (stack.subList(start, stack.size) + node).joinToString(" -> ") { it.toString() }
            throw ResolutionFailure("cycle: $path")
        }
        stack += node
        val resolution = try {
            Resolution(locate(node), null)
        } catch (e: ResolutionFailure) {
            Resolution(emptyList(), e.reason)
        } catch (e: Throwable) {
            if (!e.failsOnlyTheNode()) throw e
            Resolution(emptyList(), e.toString())
        } finally {
            stack.removeAt(stack.lastIndex)
        }
        memo[node] = resolution
        report(node, outcomeOf(resolution))
        return resolution
    }

    // An entity takes the cardinality of its locate() query: findClasses may map several classes.
    private fun locate(node: DexNode<*>): List<Any> = when (node) {
        is DexEntity -> classes(node.locate())
        is MethodNode -> methods(node.definition)
        is MethodsNode -> methods(node.definition)
        is ConstructorNode -> methods(node.definition)
        is FieldNode -> fields(node.definition)
    }

    @Suppress("UNCHECKED_CAST")
    private fun <D> dependency(node: DexNode<*>): List<D> {
        val resolution = resolveNode(node)
        resolution.failure?.let { throw ResolutionFailure("depends on $node: $it") }
        return resolution.data as List<D>
    }

    // An unnamed definition fails with its own reason, which its dependent records unchanged. Unnamed definitions are
    // not on the named stack, so their own in-progress set stops a cycle among them before it overflows the stack.
    @Suppress("UNCHECKED_CAST")
    private fun <D : Any> inline(definition: Any, compute: () -> List<D>): List<D> {
        val resolution = memo[definition] ?: run {
            if (!evaluating.add(definition)) throw ResolutionFailure("cycle: <unnamed query> -> <unnamed query>")
            try {
                Resolution(compute(), null)
            } catch (e: ResolutionFailure) {
                Resolution(emptyList(), e.reason)
            } catch (e: Throwable) {
                if (!e.failsOnlyTheNode()) throw e
                Resolution(emptyList(), e.toString())
            } finally {
                evaluating.remove(definition)
            }
        }.also { memo[definition] = it }
        resolution.failure?.let { throw ResolutionFailure(it) }
        return resolution.data as List<D>
    }

    // What one lookup may throw without stopping the analysis: exceptions, and the errors user code raises on purpose
    // (TODO(), a failed assert). Anything else, such as running out of memory, still stops it.
    private fun Throwable.failsOnlyTheNode(): Boolean =
        this is Exception || this is NotImplementedError || this is AssertionError

    private fun evaluate(definition: ClassDefinition): List<ClassData> {
        val found = when (val locator = definition.locator) {
            is ClassLocator.Search -> bridge.findClass(FindClass().apply {
                if (locator.inPackages.isNotEmpty()) searchPackages(locator.inPackages)
                matcher(locator.matcher)
            })
            is ClassLocator.Named -> listOfNotNull(bridge.getClassData(locator.className))
            is ClassLocator.DeclaringClassOfMethod -> listOfNotNull(methods(locator.method).single().declaredClass)
            is ClassLocator.ReturnType -> listOfNotNull(methods(locator.method).single().returnType)
            is ClassLocator.ParamType -> listOfNotNull(methods(locator.method).single().paramTypes.getOrNull(locator.index))
            is ClassLocator.DeclaringClassOfField -> listOf(fields(locator.field).single().declaredClass)
            is ClassLocator.FieldType -> listOf(fields(locator.field).single().type)
            is ClassLocator.SuperClass -> classes(locator.type).mapNotNull { it.superClass }.distinctBy { it.descriptor }
            is ClassLocator.DeclaringClasses ->
                methods(locator.methods).mapNotNull { it.declaredClass }.distinctBy { it.descriptor }
            is ClassLocator.FirstOf -> firstOf(locator.alternatives) { classes(it) }
            is ClassLocator.Custom -> locator.block(bridge)
        }
        return counted(found, "class", definition.many)
    }

    // The query object is built, and the user's matcher run, before the bridge is called, so every dependency the
    // matcher names is resolved first.
    private fun search(owner: DexOwner?, locator: MethodLocator): List<MethodData> = when (locator) {
        is MethodLocator.Search -> bridge.findMethod(FindMethod().apply {
            scopeOf(locator.searchIn, owner)?.let { searchInClass(it) }
            if (locator.inPackages.isNotEmpty()) searchPackages(locator.inPackages)
            matcher {
                if (locator.constructor) name = "<init>"
                locator.matcher(this)
            }
        })
        is MethodLocator.Invokes -> methods(locator.method).single().invokes.distinctBy { it.descriptor }
        is MethodLocator.Callers -> methods(locator.method).single().callers.distinctBy { it.descriptor }
        is MethodLocator.DeclaredMethods -> classes(locator.type).flatMap { it.methods }
        is MethodLocator.Of -> methods(locator.methods)
        is MethodLocator.FirstOf -> firstOf(locator.alternatives) { alternative ->
            when (alternative) {
                is MethodQuery -> methods(alternative)
                is MethodsQuery -> methods(alternative)
                is ConstructorQuery -> methods(alternative)
                else -> throw IllegalStateException("Unexpected firstOf alternative $alternative")
            }
        }
        is MethodLocator.Custom -> locator.block(bridge)
    }

    private fun search(owner: DexOwner?, locator: FieldLocator): List<FieldData> = when (locator) {
        is FieldLocator.Search -> bridge.findField(FindField().apply {
            scopeOf(locator.searchIn, owner)?.let { searchInClass(it) }
            if (locator.inPackages.isNotEmpty()) searchPackages(locator.inPackages)
            matcher(locator.matcher)
        })
        is FieldLocator.FirstOf -> firstOf(locator.alternatives) { fields(it) }
        is FieldLocator.Custom -> locator.block(bridge)
    }

    // The first alternative that resolves wins; inline alternatives are never reported, so their failures only show
    // up here, as the reason when every alternative fails.
    private inline fun <Q, D> firstOf(alternatives: List<Q>, resolve: (Q) -> List<D>): List<D> {
        val reasons = ArrayList<String>()
        for (alternative in alternatives) {
            try {
                return resolve(alternative)
            } catch (e: ResolutionFailure) {
                reasons += e.reason
            }
        }
        throw ResolutionFailure("all alternatives failed: " + reasons.mapIndexed { i, r -> "[${i + 1}] $r" }.joinToString("; "))
    }

    private fun rehydrate(node: DexNode<*>, descriptors: List<String>): List<Any>? {
        if (descriptors.isEmpty()) return null
        return descriptors.map { descriptor ->
            when (node) {
                is DexEntity -> bridge.getClassData(descriptor)
                is FieldNode -> bridge.getFieldData(descriptor)
                is MethodNode, is MethodsNode, is ConstructorNode -> bridge.getMethodData(descriptor)
            } ?: return null
        }
    }

    // OwnerScope means the declaring entity's classes, or the whole dex for a schema.
    private fun scopeOf(searchIn: ClassQuery, owner: DexOwner?): List<ClassData>? = when {
        searchIn !== OwnerScope -> classes(searchIn)
        owner is DexEntity -> classes(owner)
        else -> null
    }

    private fun <D : Any> counted(found: List<D>, kind: String, many: Boolean): List<D> {
        if (found.isEmpty()) throw ResolutionFailure("found no $kind")
        if (!many && found.size > 1) {
            val sample = found.take(SAMPLE).joinToString(", ") { descriptorOf(it) }
            val more = if (found.size > SAMPLE) ", ..." else ""
            throw ResolutionFailure("expected one $kind, found ${found.size}: $sample$more")
        }
        return found
    }

    private fun outcomeOf(resolution: Resolution): DexOutcome =
        resolution.failure?.let { DexOutcome.Failed(it) } ?: DexOutcome.Located(resolution.data.map { descriptorOf(it) })

    private fun descriptorOf(data: Any): String = when (data) {
        is ClassData -> data.descriptor
        is MethodData -> data.descriptor
        is FieldData -> data.descriptor
        else -> throw IllegalStateException("Unexpected Dex data ${data.javaClass.name}")
    }

    companion object {
        private const val SAMPLE = 8
        private val active = ThreadLocal<DexSession?>()

        fun current(query: Any): DexSession =
            active.get() ?: throw IllegalStateException("$query can only be resolved during a Dex analysis")
    }
}
