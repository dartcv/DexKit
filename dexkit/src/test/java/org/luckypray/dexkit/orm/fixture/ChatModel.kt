package org.luckypray.dexkit.orm.fixture

import org.luckypray.dexkit.orm.DexCatalog
import org.luckypray.dexkit.orm.DexEntity
import org.luckypray.dexkit.orm.add
import org.luckypray.dexkit.orm.paramTypes
import org.luckypray.dexkit.orm.returnType
import org.luckypray.dexkit.orm.type
import java.lang.reflect.Modifier

// The ORM view of org.luckypray.dexkit.ormfixture.Chat, shared by the engine, repository and binding tests.

object Content : DexEntity("org.luckypray.dexkit.ormfixture.Chat\$Content") {
    val markRead by method { name = "markRead" }
    val state by field { type = "int"; writeMethods { add(markRead) } }
    val text by field { type = "java.lang.String" }
}

object Sender : DexEntity() {
    override fun locate() = findClass { usingStrings("orm_fixture_send") }
    val init by constructor { paramTypes("java.util.Map") }
    val factory by method { modifiers(Modifier.STATIC); returnType(Sender) }
    val setContent by method { returnType(Sender); paramTypes(Content) }
    val setUser by method { returnType(Sender); paramTypes("java.lang.String") }
    val send by method { returnType = "void"; paramCount = 1; usingStrings("orm_fixture_send") }
    val attach by method { paramTypes("java.lang.String[]") }
    val contentField by field { type(Content) }
    val noArgVoids by methods { returnType = "void"; paramCount = 0 }
}

object Twins : DexEntity("org.luckypray.dexkit.ormfixture.Chat\$Twins") {
    val both by methods { usingStrings("orm_fixture_twins") }
    val ambiguous by method { usingStrings("orm_fixture_twins") }
}

object ChatModel {
    val catalog = DexCatalog("chat", "Content" to Content, "Sender" to Sender, "Twins" to Twins)
}
