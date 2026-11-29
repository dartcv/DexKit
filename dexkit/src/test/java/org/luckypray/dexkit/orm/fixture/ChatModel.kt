package org.luckypray.dexkit.orm.fixture

import org.luckypray.dexkit.orm.DexCatalog
import org.luckypray.dexkit.orm.DexEntity
import org.luckypray.dexkit.orm.DexSchema
import org.luckypray.dexkit.orm.add
import org.luckypray.dexkit.orm.callers
import org.luckypray.dexkit.orm.declaringClass
import org.luckypray.dexkit.orm.declaringClasses
import org.luckypray.dexkit.orm.invokes
import org.luckypray.dexkit.orm.methods
import org.luckypray.dexkit.orm.paramTypes
import org.luckypray.dexkit.orm.returnType
import org.luckypray.dexkit.orm.superClass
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

object Listener : DexEntity() {
    override fun locate() = Sender.send.paramTypes[0]
    val sent by method { paramCount = 1 }
    val failed by method { paramCount = 2 }
}

object SenderBase : DexEntity() {
    override fun locate() = Sender.superClass
    val describe by method { usingStrings("orm_fixture_base") }
}

object Nav : DexSchema() {
    val sendOwner by method(searchIn = Sender.send.declaringClass) { name = "reset" }
    val factoryResult by method(searchIn = Sender.factory.returnType) { name = "clear" }
    val contentType by method(searchIn = Sender.contentField.type) { name = "markRead" }
    val twinsOwner by method(searchIn = Twins.both.declaringClasses) { name = "left" }
    val invoked by Sender.send.invokes.single { it.name == "sent" }
    val caller by Content.markRead.callers.single { true }
    val declared by Sender.methods.single { it.name == "attach" }
    val filtered by methods(searchIn = Sender) { returnType = "void"; paramCount = 0 }.filter { it.name == "clear" }
    val firstVoid by Sender.noArgVoids.single { it.name == "reset" }
    val clearOnly by Sender.noArgVoids.filter { it.name == "clear" }
    val fallback by firstOf(method { usingStrings("orm_fixture_missing") }, method { usingStrings("orm_fixture_send") })
    val hopeless by firstOf(method { usingStrings("orm_fixture_missing") }, method { usingStrings("orm_fixture_gone") })
}

object ChatModel {
    val catalog = DexCatalog(
        "chat", "Content" to Content, "Sender" to Sender, "Twins" to Twins,
        "Listener" to Listener, "SenderBase" to SenderBase, "Nav" to Nav,
    )
}
