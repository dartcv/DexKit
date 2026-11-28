package org.luckypray.dexkit.orm

import org.luckypray.dexkit.DexKitBridge
import org.luckypray.dexkit.orm.internal.DexSession
import java.io.File

// Descriptor prefix of the nested fixture classes in org.luckypray.dexkit.ormfixture.Chat.
const val FX = "Lorg/luckypray/dexkit/ormfixture/Chat\$"

fun fixtureBridge(): DexKitBridge =
    DexKitBridge.create(arrayOf(File(System.getProperty("orm.fixture.dex.path")).readBytes()))

// Runs block in a session over the fixture dex; the map collects every reported outcome by node name.
internal fun <T> withSession(
    stored: (DexNode<*>) -> DexOutcome? = { null },
    block: (DexSession, Map<String, DexOutcome>) -> T,
): T {
    val reports = LinkedHashMap<String, DexOutcome>()
    return fixtureBridge().use { bridge ->
        DexSession(bridge, stored) { node, outcome -> reports[node.name] = outcome }.use { session -> block(session, reports) }
    }
}
