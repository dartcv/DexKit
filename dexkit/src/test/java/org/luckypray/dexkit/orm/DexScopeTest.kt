package org.luckypray.dexkit.orm

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.luckypray.dexkit.loadLibrary
import org.luckypray.dexkit.orm.fixture.ChatModel
import org.luckypray.dexkit.orm.fixture.Content
import org.luckypray.dexkit.orm.fixture.Listener
import org.luckypray.dexkit.orm.fixture.Nav
import org.luckypray.dexkit.orm.fixture.Sender
import org.luckypray.dexkit.orm.fixture.Twins
import org.luckypray.dexkit.ormfixture.Chat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class DexScopeTest {
    companion object {
        init {
            loadLibrary("dexkit")
        }

        val repository = DexRepository(ChatModel.catalog, MemoryDexStore(), "scope", DexKitAnalyzer({}) { fixtureBridge() })
    }

    private val loader = Chat::class.java.classLoader

    class Feature(override val dex: DexScope, label: Boolean, helper: DexUser? = null) : DexUser {
        val send by Sender.send
        val init by Sender.init
        val state by Content.state
        val attach by Sender.attach
        val voids by Sender.noArgVoids
        val sender by Sender
        val maybe by Listener.sent.takeIf { label }

        init {
            helper?.let { dex.include(it) }
        }
    }

    class Helper(override val dex: DexScope) : DexUser {
        val reset by Nav.sendOwner
    }

    @Test
    fun delegatesLoadTypedAccessibleMembers() {
        val f = Feature(repository.scope(loader), label = false)
        assertEquals(Chat.Sender::class.java.getMethod("send", Chat.Listener::class.java), f.send)
        assertEquals(Chat.Sender::class.java.getConstructor(Map::class.java), f.init)
        // state is private: reading it only works because the loader made the field accessible.
        assertEquals(0, f.state.getInt(Chat.Content("t")))
        assertEquals("state", f.state.name)
        assertEquals(Chat.Sender::class.java.getMethod("attach", Array<String>::class.java), f.attach)
        assertEquals(setOf("reset", "clear"), f.voids.map { it.name }.toSet())
        assertSame(Chat.Sender::class.java, f.sender)
        assertNull(f.maybe)
        assertSame(f.send, f.send)
    }

    @Test
    fun dependenciesAreDeclaredByConstruction() {
        val helper = Helper(repository.scope(loader))
        val f = Feature(repository.scope(loader), label = true, helper = helper)
        assertEquals(
            listOf(Sender.send, Sender.init, Content.state, Sender.attach, Sender.noArgVoids, Sender, Listener.sent, Nav.sendOwner),
            f.dex.nodes,
        )
        assertEquals(
            listOf(Sender.send, Sender.init, Content.state, Sender.attach, Sender.noArgVoids, Sender),
            Feature(repository.scope(loader), false).dex.nodes,
        )
        assertTrue(f.unusable(listOf(Sender.send)))
    }

    @Test
    fun readingAnUndeclaredNodeFails() {
        val scope = repository.scope(loader)
        assertEquals(
            "Dex node Sender.send is used but was not declared in this scope",
            assertThrows(IllegalStateException::class.java) { scope[Sender.send] }.message,
        )
        scope.uses(Sender.send)
        assertEquals("send", scope[Sender.send].name)
    }

    @Test
    fun firstAccessPrefetchesInOneCallAndIsThreadSafe() {
        var calls = 0
        val counting = object : DexAnalyzer {
            override fun analyze(
                nodes: List<DexNode<*>>,
                stored: (DexNode<*>) -> DexOutcome?,
                onStep: (DexAnalysisStep) -> Unit,
                onOutcome: (DexNode<*>, DexOutcome) -> Unit,
            ) {
                calls++
                DexKitAnalyzer({}) { fixtureBridge() }.analyze(nodes, stored, onStep, onOutcome)
            }
        }
        val f = Feature(DexRepository(ChatModel.catalog, MemoryDexStore(), "threads", counting).scope(loader), label = true)
        val pool = Executors.newFixedThreadPool(8)
        val start = CyclicBarrier(8)
        val results = (1..8).map { pool.submit<List<Any>> { start.await(); listOf(f.send, f.state) } }.map { it.get() }
        pool.shutdown()
        assertEquals(1, calls)
        for (result in results) {
            assertSame(results[0][0], result[0])
            assertSame(results[0][1], result[1])
        }
    }

    @Test
    fun loadedDelegatesAreReadWithoutTheScopeLock() {
        val f = Feature(repository.scope(loader), label = false)
        val first = f.send
        val locked = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holder = Thread {
            synchronized(f.dex) {
                locked.countDown()
                release.await()
            }
        }
        holder.start()
        locked.await()
        val reader = Executors.newSingleThreadExecutor()
        try {
            assertSame(first, reader.submit<Any> { f.send }.get(5, TimeUnit.SECONDS))
        } finally {
            release.countDown()
            holder.join()
            reader.shutdownNow()
        }
    }

    @Test
    fun unavailableUnloadableAndMultiClassNodes() {
        val fake = DexRepository(ChatModel.catalog, MemoryDexStore(), "fake", mapAnalyzer {
            when (it) {
                Sender.send -> listOf("${FX}Sender;->gone()V")
                Twins -> listOf("${FX}Twins;", "${FX}Sender;")
                else -> null
            }
        })
        val scope = fake.scope(loader)
        scope.uses(Sender.send, Sender.init, Twins)
        assertTrue(
            assertThrows(DexLoadException::class.java) { scope[Sender.send] }.message!!
                .startsWith("Dex node Sender.send located "),
        )
        assertEquals(
            "Dex node Sender.init is unavailable: not located",
            assertThrows(DexUnavailableException::class.java) { scope[Sender.init] }.message,
        )
        assertEquals(
            "Dex node Twins located 2 classes; it cannot be used as a Class",
            assertThrows(IllegalStateException::class.java) { scope[Twins] }.message,
        )
    }

    @Test
    fun nodesOutsideTheCatalogCannotBeDeclared() {
        assertThrows(IllegalArgumentException::class.java) { repository.scope(loader).uses(DexSessionTest.Lookups.missing) }
    }
}
