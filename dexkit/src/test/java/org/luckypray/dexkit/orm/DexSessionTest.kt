package org.luckypray.dexkit.orm

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.luckypray.dexkit.loadLibrary
import org.luckypray.dexkit.orm.fixture.ChatModel
import org.luckypray.dexkit.orm.fixture.Content
import org.luckypray.dexkit.orm.fixture.Listener
import org.luckypray.dexkit.orm.fixture.Sender
import org.luckypray.dexkit.orm.fixture.Twins
import org.luckypray.dexkit.query.enums.UsingType

class DexSessionTest {
    object Lookups : DexSchema() {
        val inPackage by method(inPackages = listOf("org.luckypray.dexkit.ormfixture")) { usingStrings("orm_fixture_send") }
        val outOfPackage by method(inPackages = listOf("com.nope")) { usingStrings("orm_fixture_send") }
        val missing by method { usingStrings("orm_fixture_missing") }
        val writer by method(searchIn = Content) { usingFields { add(Content.state, UsingType.Write) } }
        val echo by method(searchIn = findClass { interfaces { add(NamedListener) } }) { name = "sent" }
        val reset by method { declaredClass(Sender); name = "reset" }
        val byParam by method(searchIn = Sender) { params { add { type(NamedListener) } } }
        val byClassName by method(searchIn = Sender) { paramTypes(Content.className) }
        val byData by method(searchIn = Sender) { name = Sender.send.data.name }
        val boom by method { throw IllegalStateException("boom") }
        val todo by method { TODO("later") }
        val many: ClassDefinition = findClasses { usingStrings("orm_fixture_") }
        val manyRelation by method { returnType(many) }
    }

    // Unnamed definitions that refer to each other: resolution must report a cycle, not overflow the stack.
    object InlineCycle : DexSchema() {
        val a: ClassDefinition = findClass { superClass(b) }
        val b: ClassDefinition = findClass { superClass(a) }
        val node by method(searchIn = a) { name = "x" }
    }

    object NamedListener : DexEntity("org.luckypray.dexkit.ormfixture.Chat\$Listener")

    object Missing : DexEntity("org.luckypray.dexkit.ormfixture.Nope") {
        val any by method { paramCount = 0 }
    }

    object NoLocate : DexEntity()

    object CycleA : DexEntity() {
        override fun locate() = findClass { superClass(CycleB) }
        val link by method { name = "x" }
    }

    object CycleB : DexEntity() {
        override fun locate() = findClass { superClass(CycleA) }
    }

    companion object {
        init {
            loadLibrary("dexkit")
            ChatModel.catalog
        }

        val catalog = DexCatalog(
            "session", "Lookups" to Lookups, "NamedListener" to NamedListener, "Missing" to Missing,
            "NoLocate" to NoLocate, "CycleA" to CycleA, "CycleB" to CycleB, "InlineCycle" to InlineCycle,
        )
    }

    private fun located(node: DexNode<*>) = withSession { s, _ -> s.resolve(node) as DexOutcome.Located }.descriptors

    private fun reason(node: DexNode<*>) = withSession { s, _ -> (s.resolve(node) as DexOutcome.Failed).reason }

    @Test
    fun entitiesAndMembers() {
        assertEquals(listOf("${FX}Content;"), located(Content))
        assertEquals(listOf("${FX}Sender;"), located(Sender))
        assertEquals(listOf("${FX}Sender;->send(${FX}Listener;)V"), located(Sender.send))
        assertEquals(listOf("${FX}Sender;->content(${FX}Content;)${FX}Sender;"), located(Sender.setContent))
        assertEquals(listOf("${FX}Sender;->create(Ljava/util/Map;)${FX}Sender;"), located(Sender.factory))
        assertEquals(listOf("${FX}Sender;-><init>(Ljava/util/Map;)V"), located(Sender.init))
        assertEquals(listOf("${FX}Content;->state:I"), located(Content.state))
        assertEquals(listOf("${FX}Sender;->content:${FX}Content;"), located(Sender.contentField))
        assertEquals(setOf("${FX}Sender;->reset()V", "${FX}Sender;->clear()V"), located(Sender.noArgVoids).toSet())
    }

    @Test
    fun relationsAndSessionValues() {
        assertEquals(listOf("${FX}Content;->markRead()V"), located(Lookups.writer))
        assertEquals(listOf("${FX}EchoListener;->sent(${FX}Content;)V"), located(Lookups.echo))
        assertEquals(listOf("${FX}Sender;->reset()V"), located(Lookups.reset))
        assertEquals(located(Sender.send), located(Lookups.byParam))
        assertEquals(located(Sender.setContent), located(Lookups.byClassName))
        assertEquals(located(Sender.send), located(Lookups.byData))
        assertEquals(located(Sender.send), located(Lookups.inPackage))
    }

    @Test
    fun failures() {
        assertEquals("found no method", reason(Lookups.outOfPackage))
        assertEquals("found no method", reason(Lookups.missing))
        assertTrue(reason(Twins.ambiguous).startsWith("expected one method, found 2: "))
        assertEquals("found no class", reason(Missing))
        assertEquals("depends on Missing: found no class", reason(Missing.any))
        assertEquals("java.lang.IllegalStateException: boom", reason(Lookups.boom))
        assertEquals(
            "java.lang.IllegalStateException: NoLocate must override locate() or pass a class name",
            reason(NoLocate),
        )
        assertTrue(reason(CycleA.link).endsWith("cycle: CycleA -> CycleB -> CycleA"))
    }

    @Test
    fun aCycleThroughUnnamedQueriesIsAFailureNotAStackOverflow() {
        assertEquals("cycle: <unnamed query> -> <unnamed query>", reason(InlineCycle.node))
    }

    @Test
    fun errorsThrownByOneNodeOnlyFailThatNode() = withSession { s, _ ->
        assertEquals(
            "kotlin.NotImplementedError: An operation is not implemented: later",
            (s.resolve(Lookups.todo) as DexOutcome.Failed).reason,
        )
        assertTrue(s.resolve(Lookups.inPackage) is DexOutcome.Located)
    }

    @Test
    fun dependenciesAreReportedOnce() = withSession { s, reports ->
        s.resolve(Sender.send)
        s.resolve(Sender.setContent)
        assertEquals(setOf("Sender", "Sender.send", "Content", "Sender.setContent"), reports.keys)
    }

    @Test
    fun sessionValuesNeedASession() {
        assertEquals(
            "Content can only be resolved during a Dex analysis",
            assertThrows(IllegalStateException::class.java) { Content.className }.message,
        )
    }

    @Test
    fun unnamedQueriesDescribeThemselves() {
        assertEquals("Sender.send.paramTypes[0]", Listener.locate().toString())
        assertEquals("findClasses in Lookups", Lookups.many.toString())
        assertEquals(
            "java.lang.IllegalStateException: findClasses in Lookups located 3 classes; a relation needs exactly one",
            reason(Lookups.manyRelation),
        )
    }
}
