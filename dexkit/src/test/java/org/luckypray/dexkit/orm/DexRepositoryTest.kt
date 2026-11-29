package org.luckypray.dexkit.orm

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.luckypray.dexkit.loadLibrary
import org.luckypray.dexkit.orm.fixture.ChatModel
import org.luckypray.dexkit.orm.fixture.Content
import org.luckypray.dexkit.orm.fixture.Nav
import org.luckypray.dexkit.orm.fixture.Sender
import org.luckypray.dexkit.orm.fixture.Twins
import org.luckypray.dexkit.orm.internal.OutcomeCodec

class DexRepositoryTest {
    companion object {
        init {
            loadLibrary("dexkit")
        }

        val catalog = ChatModel.catalog
    }

    private val located = mapOf(Content to listOf("${FX}Content;"), Sender to listOf("${FX}Sender;"))
    private var calls = mutableListOf<List<String>>()
    private val analyzer = object : DexAnalyzer {
        override fun analyze(
            nodes: List<DexNode<*>>,
            stored: (DexNode<*>) -> DexOutcome?,
            onStep: (DexAnalysisStep) -> Unit,
            onOutcome: (DexNode<*>, DexOutcome) -> Unit,
        ) {
            calls.add(nodes.map { it.name })
            mapAnalyzer { located[it] }.analyze(nodes, stored, onStep, onOutcome)
        }
    }

    private fun repository(store: DexStore = MemoryDexStore(), scope: String = "s1") =
        DexRepository(catalog, store, scope, analyzer)

    @Test
    fun analysisStoresBothOutcomesAndReportsProgress() {
        val repo = repository()
        val progress = mutableListOf<Triple<DexAnalysisStep, Int, Int>>()
        val analysis = repo.analyze { step, done, total -> progress.add(Triple(step, done, total)) }
        val total = catalog.nodes.size
        assertEquals(total, analysis.searched)
        assertEquals(
            listOf(DexAnalysisStep.LOADING_NATIVE, DexAnalysisStep.OPENING_DEX, DexAnalysisStep.SEARCHING),
            progress.map { it.first }.distinct(),
        )
        assertEquals(
            (1..total).toList(),
            progress.filter { it.first == DexAnalysisStep.SEARCHING && it.second > 0 }.map { it.second },
        )
        assertEquals(DexStatus(total, 2, total - 2, 0), repo.status())
        assertEquals("not located", repo.failures()[Sender.send])
        repo.analyze()
        assertEquals(1, calls.size)
    }

    @Test
    fun nothingPendingNeverCallsTheAnalyzer() {
        val repo = repository()
        repo.analyze()
        calls.clear()
        assertEquals(DexAnalysis(0, emptyMap()), repo.analyze())
        assertTrue(calls.isEmpty())
    }

    @Test
    fun aScopeChangeClearsTheStore() {
        val store = MemoryDexStore()
        repository(store).analyze()
        assertTrue(repository(store, "s1").pending().isEmpty())
        assertEquals(catalog.nodes, repository(store, "s2").pending())
        assertEquals("s2|chat", store.get("#scope"))
    }

    @Test
    fun resolveReturnsThrowsAndBatchesMisses() {
        val repo = repository()
        assertEquals(
            mapOf(Content to listOf("${FX}Content;"), Sender to listOf("${FX}Sender;")),
            repo.resolve(listOf(Content, Sender)),
        )
        assertEquals(listOf(listOf("Content", "Sender")), calls)
        val error = assertThrows(DexUnavailableException::class.java) { repo.resolve(listOf(Sender.send)) }
        assertEquals("Dex node Sender.send is unavailable: not located", error.message)
        assertThrows(IllegalArgumentException::class.java) { repo.resolve(listOf(DexSessionTest.Lookups.missing)) }
    }

    @Test
    fun oddReasonsRoundTripAndAreTruncated() {
        val reasons = mapOf(Content to "line1\nline2", Sender to "+plus", Twins to "-minus", Sender.send to "x".repeat(600))
        val odd = object : DexAnalyzer {
            override fun analyze(
                nodes: List<DexNode<*>>,
                stored: (DexNode<*>) -> DexOutcome?,
                onStep: (DexAnalysisStep) -> Unit,
                onOutcome: (DexNode<*>, DexOutcome) -> Unit,
            ) = nodes.forEach { onOutcome(it, DexOutcome.Failed(reasons[it] ?: "plain")) }
        }
        val repo = DexRepository(catalog, MemoryDexStore(), "s", odd)
        repo.analyze()
        val copy = DexRepository.readOnly(catalog, repo.snapshot())
        for (r in listOf(repo, copy)) {
            assertEquals("line1\nline2", r.failures()[Content])
            assertEquals("+plus", r.failures()[Sender])
            assertEquals("-minus", r.failures()[Twins])
            assertEquals(500, r.failures().getValue(Sender.send).length)
        }
        assertFalse("#scope" in repo.snapshot())
    }

    @Test
    fun readOnlyNeverSearches() {
        val main = repository()
        main.resolve(listOf(Content))
        calls.clear()
        val child = DexRepository.readOnly(catalog, main.snapshot())
        assertEquals(listOf("${FX}Content;"), child.resolve(listOf(Content)).getValue(Content))
        assertEquals(
            "Dex node Sender is unavailable: not analysed by the main process",
            assertThrows(DexUnavailableException::class.java) { child.resolve(listOf(Sender)) }.message,
        )
        assertEquals(DexAnalysis(0, emptyMap()), child.analyze())
        assertThrows(IllegalStateException::class.java) { child.reset() }
        assertTrue(calls.isEmpty())
    }

    @Test
    fun resetForgetsEverythingButTheScope() {
        val store = MemoryDexStore()
        val repo = repository(store)
        repo.analyze()
        repo.reset()
        assertEquals(catalog.nodes, repo.pending())
        assertEquals("s1|chat", store.get("#scope"))
    }

    @Test
    fun dexKitAnalyzerRunsTheSession() {
        var loaded = 0
        val repo = DexRepository(catalog, MemoryDexStore(), "real", DexKitAnalyzer({ loaded++ }) { fixtureBridge() })
        repo.analyze()
        assertEquals(1, loaded)
        assertEquals(listOf("${FX}Sender;->send(${FX}Listener;)V"), repo.resolve(listOf(Sender.send)).getValue(Sender.send))
        assertEquals(setOf<DexNode<*>>(Twins.ambiguous, Nav.hopeless), repo.failures().keys)
    }

    object Outsider : DexEntity("org.luckypray.dexkit.ormfixture.Chat\$Twins")

    object UsesOutsider : DexSchema() {
        val left by method(searchIn = Outsider) { name = "left" }
    }

    @Test
    fun dependenciesOutsideTheCatalogFailAsNotInCatalog() {
        val repo = DexRepository(
            DexCatalog("outsider", "UsesOutsider" to UsesOutsider), MemoryDexStore(), "o",
            DexKitAnalyzer({}) { fixtureBridge() },
        )
        repo.analyze()
        assertEquals(mapOf<DexNode<*>, String>(UsesOutsider.left to "depends on Outsider: not in catalog"), repo.failures())
    }

    @Test
    fun anEmptySuccessRoundTrips() {
        val empty = DexOutcome.Located(emptyList())
        assertEquals(empty, OutcomeCodec.decode(OutcomeCodec.encode(empty)))
    }

    @Test
    fun bridgeFailuresFailTheWholeAnalysis() {
        val repo = DexRepository(catalog, MemoryDexStore(), "broken", DexKitAnalyzer({}) {
            throw IllegalStateException("cannot open")
        })
        assertEquals("cannot open", assertThrows(IllegalStateException::class.java) { repo.analyze() }.message)
        assertEquals(catalog.nodes, repo.pending())
    }
}
