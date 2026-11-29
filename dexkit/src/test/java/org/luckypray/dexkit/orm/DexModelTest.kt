package org.luckypray.dexkit.orm

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DexModelTest {
    object Shelf : DexSchema() {
        val first by method { usingStrings("orm_model_first") }
        private val hidden by field { type = "int" }
        val many by methods { paramCount = 0 }
        val rack by Rack("orm_model_rack")
        val last by constructor { paramTypes("int") }
    }

    class Rack(tag: String) : DexSchema() {
        val item by method { usingStrings(tag) }
    }

    object Book : DexEntity("x.Book") {
        val read by method { name = "read" }
    }

    // Mutual references inside locate() and member arguments that are not cyclic at init time.
    object Left : DexEntity() {
        override fun locate() = Right
        val link by method { name = "l" }
    }

    object Right : DexEntity() {
        override fun locate() = Left
        val link by method(searchIn = Left) { name = "r" }
    }

    object Loner : DexSchema() {
        val alone by method { name = "alone" }
    }

    object Renamed : DexSchema() {
        val x by method { name = "x" }
    }

    // Kotlin assigns an object's INSTANCE before its properties, so referencing the object itself is safe; reading a
    // property of an object that is still initializing yields null, which must fail loudly instead of meaning default.
    object EagerA : DexEntity("x.A") {
        val a by method(searchIn = EagerB.types) { name = "a" }
        val types: ClassQuery = findClass { usingStrings("orm_model_eager_a") }
    }

    object EagerB : DexEntity("x.B") {
        val types: ClassQuery = findClass { usingStrings("orm_model_eager_b") }
        val b by method(searchIn = EagerA.types) { name = "b" }
    }

    object DupA : DexSchema() {
        val a by method { name = "a" }
    }

    object DupB : DexSchema() {
        val a by method { name = "a" }
    }

    // Kotlin assigns INSTANCE before running property initializers, so objects may name each other eagerly.
    object MutualA : DexEntity("x.MA") {
        val a by method(searchIn = MutualB) { name = "a" }
    }

    object MutualB : DexEntity("x.MB") {
        val b by method(searchIn = MutualA) { name = "b" }
    }

    class Leaf : DexSchema() {
        val c by method { name = "c" }
    }

    object Outer : DexSchema() {
        val b by Leaf()
    }

    object Clash : DexSchema() {
        val c by method { name = "c" }
    }

    object Listed : DexSchema() {
        val x by method { name = "x" }
    }

    object Rebinder : DexSchema() {
        val listed by Listed
    }

    object NoAlternatives : DexSchema() {
        val none by firstOf(*emptyArray<MethodQuery>())
    }

    private val catalog = DexCatalog("model", "Shelf" to Shelf, "Book" to Book, "Right" to Right, "Left" to Left)

    @Test
    fun objectsMayEagerlyReferToEachOther() {
        val catalog = DexCatalog("mutual", "MutualA" to MutualA, "MutualB" to MutualB)
        assertEquals(listOf("MutualA", "MutualA.a", "MutualB", "MutualB.b"), catalog.nodes.map { it.name })
    }

    @Test
    fun clashingNodeNamesAreRejectedBeforeAnyNameIsBound() {
        assertThrows(IllegalArgumentException::class.java) { DexCatalog("clash", "A" to Outer, "A.b" to Clash) }
        assertThrows(IllegalStateException::class.java) { Outer.name }
        assertThrows(IllegalStateException::class.java) { Clash.name }
    }

    @Test
    fun aCataloguedOwnerCannotAlsoBeDeclaredInsideAnother() {
        DexCatalog("listed", "Listed" to Listed)
        val error = assertThrows(ExceptionInInitializerError::class.java) { Rebinder.name }
        assertEquals("Listed is in a DexCatalog as Listed and cannot also be declared inside Rebinder", error.cause!!.message)
    }

    @Test
    fun firstOfNeedsAnAlternative() {
        val error = assertThrows(ExceptionInInitializerError::class.java) { NoAlternatives.name }
        assertEquals("firstOf of NoAlternatives needs at least one alternative", error.cause!!.message)
    }

    @Test
    fun nodesAreNamedAndOrderedByOwnerThenDeclaration() = assertEquals(
        listOf(
            "Book", "Book.read", "Left", "Left.link", "Right", "Right.link",
            "Shelf.first", "Shelf.hidden", "Shelf.many", "Shelf.rack.item", "Shelf.last",
        ),
        catalog.nodes.map { it.name },
    )

    @Test
    fun lookupAndMembership() {
        assertSame(Shelf.rack.item, catalog.node("Shelf.rack.item"))
        assertTrue(Book.read in catalog)
        assertFalse(Loner.alone in catalog)
    }

    @Test
    fun anUncataloguedNodeHasNoName() {
        val error = assertThrows(IllegalStateException::class.java) { Loner.alone.name }
        assertEquals("Loner is not in a DexCatalog", error.message)
    }

    @Test
    fun ownersKeepOneName() {
        DexCatalog("again", "Book" to Book)
        DexCatalog("first", "Renamed" to Renamed)
        assertThrows(IllegalStateException::class.java) { DexCatalog("second", "Other" to Renamed) }
    }

    @Test
    fun duplicatesAreRejectedBeforeAnyNameIsBound() {
        assertThrows(IllegalArgumentException::class.java) { DexCatalog("dup", "Book" to Book, "Book2" to Book) }
        assertThrows(IllegalArgumentException::class.java) { DexCatalog("dup2", "Dup" to DupA, "Dup" to DupB) }
        assertEquals("Book", Book.name)
        assertThrows(IllegalStateException::class.java) { DupA.name }
    }

    @Test
    fun eagerMutualReferencesFailLoudly() {
        val error = assertThrows(ExceptionInInitializerError::class.java) { EagerA.name }
        assertTrue(error.cause is NullPointerException)
        assertTrue(error.cause!!.message!!.contains("searchIn"))
    }
}
