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
import org.luckypray.dexkit.orm.internal.ClassLocator
import org.luckypray.dexkit.orm.internal.FieldLocator
import org.luckypray.dexkit.orm.internal.MethodLocator
import org.luckypray.dexkit.query.matchers.ClassMatcher
import org.luckypray.dexkit.query.matchers.FieldMatcher
import org.luckypray.dexkit.query.matchers.MethodMatcher
import org.luckypray.dexkit.result.ClassData
import org.luckypray.dexkit.result.FieldData
import org.luckypray.dexkit.result.MethodData
import kotlin.properties.ReadOnlyProperty
import kotlin.reflect.KProperty

/**
 * Holds named nodes, declared with `by` in the order they appear. A top-level owner gets its name from a [DexCatalog];
 * an owner declared with `by` inside another one is named `<parent>.<property>`.
 */
abstract class DexOwner internal constructor() {
    private var boundName: String? = null
    private var parent: DexOwner? = null
    private var parentProperty: String? = null
    private val declared = ArrayList<Any>()

    open val name: String
        get() {
            parent?.let { return "${it.name}.$parentProperty" }
            return boundName ?: throw IllegalStateException("${javaClass.simpleName} is not in a DexCatalog")
        }

    // Nodes and child owners, in declaration order.
    internal val members: List<Any> get() = declared

    // The name when there is one, for messages that must not throw themselves.
    internal val label: String
        get() = try {
            name
        } catch (e: IllegalStateException) {
            javaClass.simpleName
        }

    internal fun memberName(property: String): String = "$name.$property"

    internal fun memberLabel(property: String): String = "$label.$property"

    internal fun <M : Any> register(member: M): M {
        declared += member
        return member
    }

    internal fun checkBindable(name: String) {
        val parent = parent
        check(parent == null) { "$label is declared inside ${parent?.label} and cannot be listed in a DexCatalog" }
        val bound = boundName
        check(bound == null || bound == name) { "$label is already named $bound and cannot also be named $name" }
    }

    internal fun bindName(name: String) {
        checkBindable(name)
        boundName = name
    }

    internal fun bindParent(parent: DexOwner, property: String) {
        boundName?.let {
            throw IllegalStateException("$label is in a DexCatalog as $it and cannot also be declared inside ${parent.label}")
        }
        this.parent?.let { throw IllegalStateException("$label is already declared inside ${it.label}") }
        this.parent = parent
        parentProperty = property
    }

    // The names the nodes would get if this owner were named prefix, so a catalog can reject a clash before binding.
    internal fun nodeNames(prefix: String): List<String> {
        val names = ArrayList<String>()
        if (this is DexEntity) names += prefix
        for (member in declared) {
            when (member) {
                is DexOwner -> names += member.nodeNames("$prefix.${member.parentProperty}")
                is MethodNode -> names += "$prefix.${member.property}"
                is MethodsNode -> names += "$prefix.${member.property}"
                is ConstructorNode -> names += "$prefix.${member.property}"
                is FieldNode -> names += "$prefix.${member.property}"
            }
        }
        return names
    }

    /** Exactly one method; inside an entity it is searched in the entity's class unless [searchIn] says otherwise. */
    protected fun method(
        searchIn: ClassQuery = OwnerScope,
        inPackages: List<String> = emptyList(),
        matcher: MethodMatcher.() -> Unit,
    ): MethodDefinition = MethodDefinition(this, MethodLocator.Search(searchIn, inPackages, false, matcher), emptyList())

    /** One or more methods, searched like [method]. */
    protected fun methods(
        searchIn: ClassQuery = OwnerScope,
        inPackages: List<String> = emptyList(),
        matcher: MethodMatcher.() -> Unit,
    ): MethodsDefinition = MethodsDefinition(this, MethodLocator.Search(searchIn, inPackages, false, matcher), emptyList())

    /** Exactly one constructor; the name `<init>` is implied. */
    protected fun constructor(
        searchIn: ClassQuery = OwnerScope,
        matcher: MethodMatcher.() -> Unit = {},
    ): ConstructorDefinition =
        ConstructorDefinition(this, MethodLocator.Search(searchIn, emptyList(), true, matcher), emptyList())

    /** Exactly one field, searched like [method]. */
    protected fun field(
        searchIn: ClassQuery = OwnerScope,
        inPackages: List<String> = emptyList(),
        matcher: FieldMatcher.() -> Unit,
    ): FieldDefinition = FieldDefinition(this, FieldLocator.Search(searchIn, inPackages, matcher), emptyList())

    /** Exactly one class matching [matcher]. */
    protected fun findClass(inPackages: List<String> = emptyList(), matcher: ClassMatcher.() -> Unit): ClassDefinition =
        ClassDefinition(this, ClassLocator.Search(inPackages, matcher), many = false)

    /** One or more classes matching [matcher]. */
    protected fun findClasses(inPackages: List<String> = emptyList(), matcher: ClassMatcher.() -> Unit): ClassDefinition =
        ClassDefinition(this, ClassLocator.Search(inPackages, matcher), many = true)

    /** The class with this name, for example `com.example.Foo` or `com.example.Outer$Inner`. */
    protected fun named(className: String): ClassDefinition =
        ClassDefinition(this, ClassLocator.Named(className), many = false)

    /** The first alternative that is located; the reasons of all of them when none is. */
    protected fun firstOf(vararg alternatives: ClassQuery): ClassDefinition =
        ClassDefinition(this, ClassLocator.FirstOf(checkAlternatives(alternatives)), many = true)

    /** The first alternative that is located; the reasons of all of them when none is. */
    protected fun firstOf(vararg alternatives: MethodQuery): MethodDefinition =
        MethodDefinition(this, MethodLocator.FirstOf(checkAlternatives(alternatives)), emptyList())

    /** The first alternative that is located; the reasons of all of them when none is. */
    protected fun firstOf(vararg alternatives: MethodsQuery): MethodsDefinition =
        MethodsDefinition(this, MethodLocator.FirstOf(checkAlternatives(alternatives)), emptyList())

    /** The first alternative that is located; the reasons of all of them when none is. */
    protected fun firstOf(vararg alternatives: ConstructorQuery): ConstructorDefinition =
        ConstructorDefinition(this, MethodLocator.FirstOf(checkAlternatives(alternatives)), emptyList())

    /** The first alternative that is located; the reasons of all of them when none is. */
    protected fun firstOf(vararg alternatives: FieldQuery): FieldDefinition =
        FieldDefinition(this, FieldLocator.FirstOf(checkAlternatives(alternatives)), emptyList())

    /** Candidates from code of your own; exactly one class must result. Other queries' `data` is available inside. */
    protected fun customClass(block: (DexKitBridge) -> List<ClassData>): ClassDefinition =
        ClassDefinition(this, ClassLocator.Custom(block), many = false)

    /** Candidates from code of your own; exactly one method must result. */
    protected fun customMethod(block: (DexKitBridge) -> List<MethodData>): MethodDefinition =
        MethodDefinition(this, MethodLocator.Custom(block), emptyList())

    /** Candidates from code of your own; at least one method must result. */
    protected fun customMethods(block: (DexKitBridge) -> List<MethodData>): MethodsDefinition =
        MethodsDefinition(this, MethodLocator.Custom(block), emptyList())

    /** Candidates from code of your own; exactly one field must result. */
    protected fun customField(block: (DexKitBridge) -> List<FieldData>): FieldDefinition =
        FieldDefinition(this, FieldLocator.Custom(block), emptyList())

    // A null element is an argument read from an object that is still being initialized.
    private fun <Q : Any> checkAlternatives(alternatives: Array<out Q>): List<Q> {
        require(alternatives.isNotEmpty()) { "firstOf of $label needs at least one alternative" }
        val elements: Array<out Any?> = alternatives
        elements.forEachIndexed { index, element ->
            requireNotNull(element) {
                "firstOf alternative #${index + 1} of $label is null: an object initialization cycle; reference it inside a lambda"
            }
        }
        return alternatives.toList()
    }
}

/** A namespace for standalone nodes; its members are searched in the whole dex by default. */
abstract class DexSchema : DexOwner() {
    // Names come from the catalog or the declaring property only.
    final override val name: String get() = super.name
}

/** Declares [this] owner inside [thisRef]: `val appApi by RewardAdApi(APP)` names its nodes `<parent>.appApi.<node>`. */
operator fun <O : DexOwner> O.provideDelegate(thisRef: DexOwner, property: KProperty<*>): ReadOnlyProperty<DexOwner, O> {
    bindParent(thisRef, property.name)
    thisRef.register(this)
    return ReadOnlyProperty { _, _ -> this }
}
