package org.luckypray.dexkit.orm

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.luckypray.dexkit.loadLibrary
import org.luckypray.dexkit.orm.fixture.ChatModel
import org.luckypray.dexkit.orm.fixture.Listener
import org.luckypray.dexkit.orm.fixture.Nav
import org.luckypray.dexkit.orm.fixture.Sender
import org.luckypray.dexkit.orm.fixture.SenderBase

class DexNavigationTest {
    object Counted : DexEntity() {
        var calls = 0
        override fun locate() = customClass { bridge ->
            calls++
            bridge.findClass { matcher { usingStrings("orm_fixture_send") } }
        }
        val one by method { name = "reset" }
        val two by method { name = "clear" }
    }

    companion object {
        init {
            loadLibrary("dexkit")
            ChatModel.catalog
        }

        val catalog = DexCatalog("counted", "Counted" to Counted)
    }

    @Before
    fun reset() {
        catalog
        Counted.calls = 0
    }

    private fun located(node: DexNode<*>) = withSession { s, _ -> (s.resolve(node) as DexOutcome.Located).descriptors }

    @Test
    fun navigation() {
        assertEquals(listOf("${FX}Listener;"), located(Listener))
        assertEquals(listOf("${FX}Listener;->failed(${FX}Content;I)V"), located(Listener.failed))
        assertEquals(listOf("${FX}Base;"), located(SenderBase))
        assertEquals(listOf("${FX}Sender;->reset()V"), located(Nav.sendOwner))
        assertEquals(listOf("${FX}Sender;->clear()V"), located(Nav.factoryResult))
        assertEquals(listOf("${FX}Content;->markRead()V"), located(Nav.contentType))
        assertEquals(listOf("${FX}Twins;->left()V"), located(Nav.twinsOwner))
        assertEquals(listOf("${FX}Listener;->sent(${FX}Content;)V"), located(Nav.invoked))
        assertEquals(listOf("${FX}Sender;->content(${FX}Content;)${FX}Sender;"), located(Nav.caller))
        assertEquals(listOf("${FX}Sender;->attach([Ljava/lang/String;)V"), located(Nav.declared))
        assertEquals(listOf("${FX}Sender;->clear()V"), located(Nav.filtered))
        assertEquals(listOf("${FX}Sender;->reset()V"), located(Nav.firstVoid))
        assertEquals(listOf("${FX}Sender;->clear()V"), located(Nav.clearOnly))
        assertEquals(located(Sender.send), located(Nav.fallback))
    }

    @Test
    fun allAlternativesFailing() = withSession { s, _ ->
        assertEquals(
            "all alternatives failed: [1] found no method; [2] found no method",
            (s.resolve(Nav.hopeless) as DexOutcome.Failed).reason,
        )
    }

    @Test
    fun inlineAlternativesAreNotReported() = withSession { s, reports ->
        s.resolve(Nav.fallback)
        assertEquals(setOf("Nav.fallback"), reports.keys)
    }

    @Test
    fun anOwnerLocatorRunsOncePerSession() = withSession { s, _ ->
        s.resolve(Counted.one)
        s.resolve(Counted.two)
        s.resolve(Counted)
        assertEquals(1, Counted.calls)
    }

    @Test
    fun storedOwnersAreRehydratedNotSearched() {
        val stored = { n: DexNode<*> -> if (n === Counted) DexOutcome.Located(listOf("${FX}Sender;")) else null }
        withSession(stored) { s, reports ->
            assertEquals(listOf("${FX}Sender;->reset()V"), (s.resolve(Counted.one) as DexOutcome.Located).descriptors)
            assertEquals(setOf("Counted.one"), reports.keys)
        }
        assertEquals(0, Counted.calls)
    }

    @Test
    fun unknownStoredDescriptorsAreSearchedAgain() {
        val stored = { n: DexNode<*> -> if (n === Counted) DexOutcome.Located(listOf("Lgone/Nope;")) else null }
        withSession(stored) { s, reports ->
            s.resolve(Counted.one)
            assertTrue("Counted" in reports.keys)
        }
        assertEquals(1, Counted.calls)
    }

    @Test
    fun storedFailuresFailDependentsWithoutSearching() {
        val stored = { n: DexNode<*> -> if (n === Counted) DexOutcome.Failed("found no class") else null }
        withSession(stored) { s, _ ->
            assertEquals("depends on Counted: found no class", (s.resolve(Counted.two) as DexOutcome.Failed).reason)
        }
        assertEquals(0, Counted.calls)
    }
}
