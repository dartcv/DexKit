# DexKit ORM Library Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the `org.luckypray.dexkit.orm` layer to this DexKit fork. It covers entity mapping, a memoized resolution
session, a repository that stores outcomes, and consumer delegates. Then publish the fork as
`org.luckypray:dexkit:2.3.1-orm`.

**Architecture:** The public API lives in one package, `org.luckypray.dexkit.orm`, inside `dexkit/src/main/java`, so it
ships in the `dexkit-android` AAR. The parts depend on each other in one direction:

1. Owners and definitions are plain data.
2. An internal `DexSession` interprets them against one `DexKitBridge`.
3. `DexRepository` stores each node's outcome in a `DexStore`.
4. `DexScope` turns stored descriptors into reflection objects.

Tests run on the desktop against a D8-compiled fixture dex. The JVM test can also load the same fixture classes by
reflection.

**Tech Stack:** Kotlin (languageVersion 1.5, JVM 11), DexKit's Kotlin API, JUnit 4.13.2, D8 from the Android SDK build
tools, Gradle.

**Spec:** `design/specs/2026-11-28-dexkit-orm-design.md`. This plan covers spec sections 4 through 8, 10, 11 (the DexKit
part), and Plan 1 of section 12. The Nuke-OSS migration (Plan 2) gets its own plan, written after this one lands.

## Global Constraints

- **Packages.** Public API goes in `org.luckypray.dexkit.orm`. Implementation goes in `org.luckypray.dexkit.orm.internal`
  and is `internal`.
- **Kotlin level.** `languageVersion = 1.5` with the stdlib API floor at 1.5. Do not use `buildList`, `buildMap`,
  `kotlin.time` or any other stdlib API that became stable after 1.5.
- **No opt-in.** Do not annotate ORM APIs with `@DexKitExperimentalApi`; Nuke must not need an opt-in.
- **Upstream files.** Change only these existing files:
  - `dexkit/build.gradle` (fixture dex task)
  - `dexkit-android/build.gradle` (version and signing guard)
  - `README.md`, `README_zh.md`
  - `doc-source/src/.vuepress/configs/template.ts`
  - `dexkit/src/test/java/org/luckypray/dexkit/KtReadMeTest.kt`

  Everything else is a new file.
- **ASCII.** New files are ASCII. The exceptions are `doc-source/src/zh-cn/**` and `README_zh.md`, which are already
  Chinese.
- **Names.**
  - A member node is named `<owner name>.<property name>`.
  - A child owner is named `<parent name>.<property name>`.
  - An entity node has its owner's name.
  - Top-level owner names come only from `DexCatalog`.
- **Failure reasons, exact strings.**
  - `found no class`, `found no method`, `found no constructor`, `found no field`
  - `expected one <kind>, found <n>: <d1>, <d2>, ...`: list the first 8 descriptors joined by `, `, and append `, ...`
    when there are more than 8.
  - `depends on <name>: <reason>`
  - `cycle: <n1> -> <n2> -> ... -> <n1>`
  - `all alternatives failed: [1] <r1>; [2] <r2>`
  - otherwise the exception's `toString()`
- **Store format.**
  - Key: the node's full name.
  - Success: `"+" + descriptors.joinToString("\n")`.
  - Failure: `"-" + reason.take(500)`.
  - Reserved key `#scope`, holding `"$cacheScope|${catalog.fingerprint}"`.
- **Commits.**
  - Use `feat(orm): ...`, `test(orm): ...`, `docs(orm): ...` or `build(orm): ...`.
  - End every message with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Tests.**
  - Run with `./gradlew :dexkit:test --tests '<class>'`.
  - The task depends on `:demo:assembleRelease` and the CMake build, so the first run is slow.

## Review Focus

These are situations the spec implies but no other test covers. Each one has a test in the task named in parentheses.

1. **Concurrent first access.** Hook threads read the same delegate for the first time at the same moment. Expect one
   load, the same object on every thread, and one analyzer call. (Task 5)
2. **Owner objects that reference each other.** If the references are inside lambdas or `locate()`, the catalog builds
   normally. If they are eager builder arguments and form an initialization cycle, the failure is loud and names the
   parameter; it never silently uses the default. (Task 1)
3. **Odd failure reasons.** Reasons containing newlines, or starting with `+` or `-`, round-trip through the store and
   `snapshot()` unchanged, up to the 500-character cut. (Task 4)
4. **Nothing pending.** In that case `analyze()` never calls the analyzer. Opening a 360 MB APK for nothing is the cost
   being avoided. (Task 4)
5. **Unusual descriptors.** Descriptors with nested classes (`$`) and array parameters load through reflection.
   (Task 5)

---

### Task 1: Owners, definitions, nodes and the catalog

**Files:**
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/Queries.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/Definitions.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexNode.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexOwner.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexEntity.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexCatalog.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/internal/Locators.kt`
- Test: `dexkit/src/test/java/org/luckypray/dexkit/orm/DexModelTest.kt`

**Interfaces:**
- Consumes: DexKit `ClassMatcher`, `MethodMatcher`, `FieldMatcher`, `DexKitBridge`, `ClassData`, `MethodData` and
  `FieldData`.
- Produces:
  - Query interfaces, in `Queries.kt`:
    - `sealed interface ClassQuery`, `MethodQuery`, `MethodsQuery`, `ConstructorQuery`, `FieldQuery`
    - `internal object OwnerScope : ClassQuery`, the sentinel meaning "the declaring entity".
  - Definitions, in `Definitions.kt`. Each has an `internal constructor(owner: DexOwner?, locator, filters)`:
    - `class ClassDefinition : ClassQuery`. It also has `internal val many: Boolean`.
    - `class MethodDefinition : MethodQuery`, with `fun filter(predicate: (MethodData) -> Boolean): MethodDefinition`
      and `operator fun provideDelegate(thisRef: DexOwner, property: KProperty<*>): ReadOnlyProperty<DexOwner, MethodNode>`.
    - `class MethodsDefinition : MethodsQuery`, with `filter`, `fun single(predicate: (MethodData) -> Boolean): MethodDefinition`,
      and `provideDelegate`, which gives a `MethodsNode`.
    - `class ConstructorDefinition : ConstructorQuery`, with `filter` and `provideDelegate`, which gives a
      `ConstructorNode`.
    - `class FieldDefinition : FieldQuery`, with `filter((FieldData) -> Boolean)` and `provideDelegate`, which gives a
      `FieldNode`.
    - `ClassDefinition` has no `provideDelegate`. Because only definitions can be bound with `by`, re-binding an
      existing node does not compile.
  - Nodes, in `DexNode.kt`:
    - `sealed interface DexNode<T> { val name: String; val owner: DexOwner }`
    - `class MethodNode : DexNode<Method>, MethodQuery`
    - `class MethodsNode : DexNode<List<Method>>, MethodsQuery`
    - `class ConstructorNode : DexNode<Constructor<*>>, ConstructorQuery`
    - `class FieldNode : DexNode<Field>, FieldQuery`
    - Each node has `internal val definition` and `override fun toString() = name`.
  - Owners, in `DexOwner.kt`:
    - `abstract class DexOwner internal constructor()` with:
      - `val name: String`. Throws `IllegalStateException("<simple class name> is not in a DexCatalog")` if the owner
        has no name yet.
      - `internal fun bindName(name: String)`. Idempotent for the same name; a different name throws
        `IllegalStateException`.
      - `internal val members: List<Any>`, holding nodes and child owners in declaration order.
    - Protected builders. `searchIn` defaults to `OwnerScope`, which means "the declaring entity" inside a `DexEntity`
      and "the whole dex" inside a `DexSchema`:
      - `method(searchIn: ClassQuery = OwnerScope, inPackages: List<String> = emptyList(), matcher: MethodMatcher.() -> Unit): MethodDefinition`
      - `methods(...)` with the same parameters, giving `MethodsDefinition`
      - `constructor(searchIn: ClassQuery = OwnerScope, matcher: MethodMatcher.() -> Unit = {}): ConstructorDefinition`
      - `field(searchIn, inPackages, matcher: FieldMatcher.() -> Unit): FieldDefinition`
      - `findClass(inPackages: List<String> = emptyList(), matcher: ClassMatcher.() -> Unit): ClassDefinition`
      - `findClasses(...)`, with the same parameters, giving a definition with `many = true`
      - `named(className: String): ClassDefinition`
    - `abstract class DexSchema : DexOwner()`.
    - Child owners:
      `operator fun <O : DexOwner> O.provideDelegate(thisRef: DexOwner, property: KProperty<*>): ReadOnlyProperty<DexOwner, O>`.
  - Entities, in `DexEntity.kt`: `abstract class DexEntity : DexOwner, ClassQuery, DexNode<Class<*>>` with:
    - `constructor()` and `constructor(className: String)`
    - `open fun locate(): ClassQuery`. By default it returns `named(className)`, or throws
      `IllegalStateException("<name> must override locate() or pass a class name")` if no class name was given.
  - Catalog, in `DexCatalog.kt`: `class DexCatalog(val fingerprint: String, vararg owners: Pair<String, DexOwner>)`
    with:
    - `val nodes: List<DexNode<*>>`
    - `operator fun contains(node: DexNode<*>): Boolean`
    - `fun node(name: String): DexNode<*>?`
  - Locators, in `internal/Locators.kt`: `internal sealed class ClassLocator`, `MethodLocator` and `FieldLocator`, with
    one subclass per strategy. Task 1 adds `Search`, `Named` and `Ref`. Tasks 2 and 3 add the rest.

- [ ] **Step 1: Write the failing test**

```kotlin
package org.luckypray.dexkit.orm

class DexModelTest {
    object Shelf : DexSchema() {
        val first by method { usingStrings("orm_model_first") }
        private val hidden by field { type = "int" }
        val many by methods { paramCount = 0 }
        val rack by Rack("orm_model_rack")
        val last by constructor { paramTypes("int") }
    }
    class Rack(tag: String) : DexSchema() { val item by method { usingStrings(tag) } }
    object Book : DexEntity("x.Book") { val read by method { name = "read" } }
    // Mutual references inside locate() and member arguments that are not cyclic at init time.
    object Left : DexEntity() { override fun locate() = Right; val link by method { name = "l" } }
    object Right : DexEntity() { override fun locate() = Left; val link by method(searchIn = Left) { name = "r" } }
    object Loner : DexSchema() { val alone by method { name = "alone" } }
    object Renamed : DexSchema() { val x by method { name = "x" } }
    object EagerA : DexEntity("x.A") { val a by method(searchIn = EagerB) { name = "a" } }
    object EagerB : DexEntity("x.B") { val b by method(searchIn = EagerA) { name = "b" } }

    private val catalog = DexCatalog("model", "Shelf" to Shelf, "Book" to Book, "Right" to Right, "Left" to Left)

    @Test fun nodesAreNamedAndOrderedByOwnerThenDeclaration() = assertEquals(
        listOf("Book", "Book.read", "Left", "Left.link", "Right", "Right.link",
            "Shelf.first", "Shelf.hidden", "Shelf.many", "Shelf.rack.item", "Shelf.last"),
        catalog.nodes.map { it.name })

    @Test fun lookupAndMembership() {
        assertSame(Shelf.rack.item, catalog.node("Shelf.rack.item"))
        assertTrue(Book.read in catalog)
        assertFalse(Loner.alone in catalog)
    }

    @Test fun anUncataloguedNodeHasNoName() {
        val error = assertThrows(IllegalStateException::class.java) { Loner.alone.name }
        assertEquals("Loner is not in a DexCatalog", error.message)
    }

    @Test fun ownersKeepOneName() {
        DexCatalog("again", "Book" to Book)                       // same name: allowed
        DexCatalog("first", "Renamed" to Renamed)
        assertThrows(IllegalStateException::class.java) { DexCatalog("second", "Other" to Renamed) }
    }

    object DupA : DexSchema() { val a by method { name = "a" } }
    object DupB : DexSchema() { val a by method { name = "a" } }

    @Test fun duplicatesAreRejectedBeforeAnyNameIsBound() {
        assertThrows(IllegalArgumentException::class.java) { DexCatalog("dup", "Book" to Book, "Book2" to Book) }
        assertThrows(IllegalArgumentException::class.java) { DexCatalog("dup2", "Dup" to DupA, "Dup" to DupB) }
        assertEquals("Book", Book.name)
        assertThrows(IllegalStateException::class.java) { DupA.name }
    }

    @Test fun eagerMutualReferencesFailLoudly() {
        val error = assertThrows(ExceptionInInitializerError::class.java) { EagerA.name }
        assertTrue(error.cause is NullPointerException)
        assertTrue(error.cause!!.message!!.contains("searchIn"))
    }
}
```

Imports: `org.junit.Assert.*` and `org.junit.Test`.

- [ ] **Step 2: Run it to verify it fails**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.DexModelTest'`
Expected: compilation FAIL, `Unresolved reference: DexSchema`.

- [ ] **Step 3: Implement the types listed under Produces**

- `provideDelegate` on a definition creates the node, appends it to `thisRef.members`, and returns a
  `ReadOnlyProperty { _, _ -> node }`.
- The child-owner `provideDelegate` records `parent` and `propertyName` on the child and appends the child to the
  parent's members. A child's `name` is `"${parent.name}.${propertyName}"`.
- `bindName` on an owner that has a parent throws `IllegalStateException`.
- `DexCatalog` binds the names and sorts the owners by name. It then walks each owner and collects nodes: the entity
  node first, then the members in order, with child owners expanded where they are declared.
- `DexCatalog` throws `IllegalArgumentException` when an owner is listed twice or when two nodes share a full name. It
  runs these checks on the given names before binding any of them, so a rejected catalog leaves every owner unchanged.
- The non-null `searchIn` parameter with the `OwnerScope` default is what makes a cyclic eager argument fail with
  Kotlin's parameter null-check, instead of silently picking the default.

- [ ] **Step 4: Run the test to verify it passes**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.DexModelTest'`
Expected: PASS, 6 tests.

- [ ] **Step 5: Commit**

```bash
git add dexkit/src/main/java/org/luckypray/dexkit/orm dexkit/src/test/java/org/luckypray/dexkit/orm/DexModelTest.kt
git commit -m "feat(orm): add owners, nodes and the catalog"
```

---

### Task 2: Resolve matcher queries in a DexSession

**Files:**
- Modify: `dexkit/build.gradle`. Inside `afterEvaluate`, after the `accessFlagsFixtureDex` block, add an `ormFixtureDex`
  task.
- Create: `dexkit/src/test/java/org/luckypray/dexkit/ormfixture/Chat.java`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexOutcome.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/Relations.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/internal/DexSession.kt`
- Modify: `dexkit/src/main/java/org/luckypray/dexkit/orm/internal/Locators.kt`
- Test: `dexkit/src/test/java/org/luckypray/dexkit/orm/fixture/ChatModel.kt`
- Test: `dexkit/src/test/java/org/luckypray/dexkit/orm/OrmFixtures.kt`
- Test: `dexkit/src/test/java/org/luckypray/dexkit/orm/DexSessionTest.kt`

**Interfaces:**
- Consumes: Task 1, all of it.
- Produces:
  - `sealed class DexOutcome` with `data class Located(val descriptors: List<String>)` and
    `data class Failed(val reason: String)`.
  - `internal class DexSession(val bridge: DexKitBridge, stored: (DexNode<*>) -> DexOutcome?, report: (DexNode<*>, DexOutcome) -> Unit) : Closeable`,
    with:
    - `fun resolve(node: DexNode<*>): DexOutcome`
    - `fun classes(query: ClassQuery): List<ClassData>`
    - `fun methods(query: MethodQuery): List<MethodData>`, with overloads for `MethodsQuery` and `ConstructorQuery`
    - `fun fields(query: FieldQuery): List<FieldData>`
    - `companion object { fun current(): DexSession }`
    - The query lookups throw `internal class ResolutionFailure(val reason: String) : RuntimeException`.
  - Relation extensions, in `Relations.kt`:
    - `MethodMatcher.declaredClass(ClassQuery)`, `.returnType(ClassQuery)`, `.paramTypes(vararg ClassQuery)`
    - `FieldMatcher.declaredClass(ClassQuery)`, `.type(ClassQuery)`; `ParameterMatcher.type(ClassQuery)`
    - `ClassMatcher.superClass(ClassQuery)`; `InterfacesMatcher.add(ClassQuery)`
    - `MethodsMatcher.add(MethodQuery)`; `UsingFieldMatcherList.add(field: FieldQuery, usingType: UsingType = UsingType.Any)`
    - `val ClassQuery.className: String`, `val ClassQuery.data: ClassData`, `val MethodQuery.data: MethodData`,
      `val FieldQuery.data: FieldData`
  - Test helpers, in `OrmFixtures.kt`:
    - `const val FX = "Lorg/luckypray/dexkit/ormfixture/Chat\$"`
    - `fun fixtureBridge(): DexKitBridge`, which opens `System.getProperty("orm.fixture.dex.path")`
    - `fun <T> withSession(stored: (DexNode<*>) -> DexOutcome? = { null }, block: (DexSession, Map<String, DexOutcome>) -> T): T`.
      The map passed to `block` collects every report, keyed by node name.
  - `ChatModel.kt` declares the fixture owners `Content`, `Sender` and `Twins` exactly as in Step 1, plus
    `object ChatModel { val catalog: DexCatalog }`. Later tasks add owners to this catalog.

- [ ] **Step 1: Add the fixture dex and the fixture model**

Copy the existing `accessFlagsFixtureDex` registration into `dexkit/build.gradle` and change four things:

| Field | Value |
|---|---|
| Task name | `ormFixtureDex` |
| Include pattern | `org/luckypray/dexkit/ormfixture/*.class` |
| Output | `layout.buildDirectory.dir("orm-fixture")` |
| System property | `tasks.test.systemProperty("orm.fixture.dex.path", <output>/classes.dex)` |

Add `tasks.test.dependsOn(ormFixtureDex)` and `tasks.test.inputs.dir(<output>)`.

`Chat.java`. The fixture has to be exactly this, because the tests assert on it:

```java
package org.luckypray.dexkit.ormfixture;

import java.util.Map;

// Target types for the ORM tests: D8 compiles these class files into the fixture dex,
// and the JVM tests load the same classes by reflection.
public final class Chat {
    private Chat() {}
    static void mark(String tag) {}

    public static final class Content {
        public String text;
        private int state;
        public Content(String text) { this.text = text; }
        void markRead() { state = 1; }
        public int state() { return state; }
    }
    public interface Listener {
        void sent(Content content);
        void failed(Content content, int code);
    }
    public static final class EchoListener implements Listener {
        public void sent(Content content) {}
        public void failed(Content content, int code) {}
    }
    public static class Base {
        public String describe() { mark("orm_fixture_base"); return "base"; }
    }
    public static final class Sender extends Base {
        private final Map<String, Object> extras;
        private Content content;
        public Sender(Map<String, Object> extras) { this.extras = extras; }
        public static Sender create(Map<String, Object> extras) { return new Sender(extras); }
        public Sender content(Content content) { content.markRead(); this.content = content; return this; }
        public Sender user(String uid) { extras.put("uid", uid); return this; }
        public void send(Listener listener) { mark("orm_fixture_send"); listener.sent(content); }
        public void attach(String[] paths) { extras.put("paths", paths); }
        public void reset() { content = null; }
        public void clear() { extras.clear(); }
    }
    public static final class Twins {
        public void left() { mark("orm_fixture_twins"); }
        public void right() { mark("orm_fixture_twins"); }
    }
}
```

`ChatModel.kt`, in package `org.luckypray.dexkit.orm.fixture`:

```kotlin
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
object ChatModel { val catalog = DexCatalog("chat", "Content" to Content, "Sender" to Sender, "Twins" to Twins) }
```

- [ ] **Step 2: Write the failing test**

```kotlin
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
    }
    object NamedListener : DexEntity("org.luckypray.dexkit.ormfixture.Chat\$Listener")
    object Missing : DexEntity("org.luckypray.dexkit.ormfixture.Nope") { val any by method { paramCount = 0 } }
    object NoLocate : DexEntity()
    object CycleA : DexEntity() { override fun locate() = findClass { superClass(CycleB) }; val link by method { name = "x" } }
    object CycleB : DexEntity() { override fun locate() = findClass { superClass(CycleA) } }

    companion object {
        init { loadLibrary("dexkit"); ChatModel.catalog }
        val catalog = DexCatalog("session", "Lookups" to Lookups, "NamedListener" to NamedListener, "Missing" to Missing,
            "NoLocate" to NoLocate, "CycleA" to CycleA, "CycleB" to CycleB)
    }

    private fun located(node: DexNode<*>) = withSession { s, _ -> s.resolve(node) as DexOutcome.Located }.descriptors
    private fun reason(node: DexNode<*>) = withSession { s, _ -> (s.resolve(node) as DexOutcome.Failed).reason }

    @Test fun entitiesAndMembers() {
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

    @Test fun relationsAndSessionValues() {
        assertEquals(listOf("${FX}Content;->markRead()V"), located(Lookups.writer))
        assertEquals(listOf("${FX}EchoListener;->sent(${FX}Content;)V"), located(Lookups.echo))
        assertEquals(listOf("${FX}Sender;->reset()V"), located(Lookups.reset))
        assertEquals(located(Sender.send), located(Lookups.byParam))
        assertEquals(located(Sender.setContent), located(Lookups.byClassName))
        assertEquals(located(Sender.send), located(Lookups.byData))
        assertEquals(located(Sender.send), located(Lookups.inPackage))
    }

    @Test fun failures() {
        assertEquals("found no method", reason(Lookups.outOfPackage))
        assertEquals("found no method", reason(Lookups.missing))
        assertTrue(reason(Twins.ambiguous).startsWith("expected one method, found 2: "))
        assertEquals("found no class", reason(Missing))
        assertEquals("depends on Missing: found no class", reason(Missing.any))
        assertEquals("java.lang.IllegalStateException: boom", reason(Lookups.boom))
        assertEquals("java.lang.IllegalStateException: NoLocate must override locate() or pass a class name", reason(NoLocate))
        assertTrue(reason(CycleA.link).endsWith("cycle: CycleA -> CycleB -> CycleA"))
    }

    @Test fun dependenciesAreReportedOnce() = withSession { s, reports ->
        s.resolve(Sender.send); s.resolve(Sender.setContent)
        assertEquals(setOf("Sender", "Sender.send", "Content", "Sender.setContent"), reports.keys)
    }

    @Test fun sessionValuesNeedASession() {
        assertThrows(IllegalStateException::class.java) { Content.className }
    }
}
```

The test also needs `import org.luckypray.dexkit.loadLibrary`, `org.luckypray.dexkit.orm.fixture.*`,
`org.luckypray.dexkit.query.enums.UsingType`, `org.luckypray.dexkit.orm.internal.DexSession`, and JUnit.

- [ ] **Step 3: Run it to verify it fails**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.DexSessionTest'`
Expected: compilation FAIL, `Unresolved reference: DexSession`.

- [ ] **Step 4: Implement `DexSession`, `DexOutcome`, the relation extensions, and the `Search`/`Named`/`Ref` locators**

- **Thread-local session.** The `DexSession` constructor installs itself as the thread's current session and `close()`
  removes it. If a session is already active on the thread, the constructor throws
  `IllegalStateException("A Dex analysis is already running on this thread")`.
- **`resolve(node)`.** Checks in this order:
  1. the memo, keyed by node identity;
  2. `stored(node)` (Task 3 adds rehydration; in this task only `Failed` short-circuits);
  3. the resolution stack. If the node is already on it, throw
     `ResolutionFailure("cycle: " + path.joinToString(" -> "))`, where `path` runs from the node's first stack entry to
     the node itself.

  Otherwise it pushes the node, resolves its definition, pops it, memoizes the result, and reports it. An entity
  resolves its `locate()` query with a `many = false` check.
- **Errors while resolving a definition.** A `ResolutionFailure` gives its reason; any other `Exception` gives
  `e.toString()`.
- **Member search.** A member's `searchIn` set to `OwnerScope` maps to `searchInClass(classes(owner))` when the owner is
  a `DexEntity`, and to no restriction when the owner is a `DexSchema`. Build the `FindMethod`, `FindClass` or
  `FindField` object, with `matcher { if (constructor) name = "<init>"; userMatcher() }`, before calling the bridge.
- **Dependency failures.** `classes()`, `methods()` and `fields()` on a named node that failed throw
  `ResolutionFailure("depends on ${node.name}: ${reason}")`. An unnamed definition that fails passes its reason through
  unchanged.
- **Relation extensions.** Each one calls `DexSession.current()` and passes the resolved name or descriptor to DexKit's
  own overload:
  - `returnType(single.name)`
  - `declaredClass(single.name)`
  - `descriptor(...)` for `MethodsMatcher.add` and `UsingFieldMatcherList.add`
  - `className` and `data` require exactly one result and throw `IllegalStateException` outside a session.

- [ ] **Step 5: Run the test to verify it passes**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.DexSessionTest' --tests 'org.luckypray.dexkit.orm.DexModelTest'`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add dexkit/build.gradle dexkit/src/main/java/org/luckypray/dexkit/orm dexkit/src/test/java/org/luckypray/dexkit/ormfixture dexkit/src/test/java/org/luckypray/dexkit/orm
git commit -m "feat(orm): resolve matcher queries in a DexSession"
```

---

### Task 3: Navigation, combinators and stored outcomes

**Files:**
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/Navigation.kt`
- Modify: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexOwner.kt`. Add `firstOf` and `custom*`.
- Modify: `dexkit/src/main/java/org/luckypray/dexkit/orm/internal/Locators.kt` and `internal/DexSession.kt`
- Modify: `dexkit/src/test/java/org/luckypray/dexkit/orm/fixture/ChatModel.kt`. Add the owners from Step 1 to
  `ChatModel.catalog`.
- Test: `dexkit/src/test/java/org/luckypray/dexkit/orm/DexNavigationTest.kt`

**Interfaces:**
- Consumes: `DexSession`, `withSession` and the `ChatModel` owners from Task 2.
- Produces:
  - Navigation, in `Navigation.kt`:
    - `val MethodQuery.declaringClass: ClassDefinition`, `.returnType`, `.paramTypes: ParamTypes`, `.invokes: MethodsDefinition`,
      `.callers: MethodsDefinition`
    - `class ParamTypes { operator fun get(index: Int): ClassDefinition }`
    - `val FieldQuery.type: ClassDefinition`, `.declaringClass: ClassDefinition`
    - `val ClassQuery.superClass: ClassDefinition`, `.methods: MethodsDefinition`
    - `val MethodsQuery.declaringClasses: ClassDefinition`, with `many = true` and results distinct by descriptor
  - Protected builders on `DexOwner`:
    - `firstOf(vararg alternatives: ClassQuery): ClassDefinition`, plus overloads for `MethodQuery`, `MethodsQuery`,
      `ConstructorQuery` and `FieldQuery`. Each alternative is checked with `requireNotNull`, and the message says
      `firstOf alternative #<i> of <owner> is null: an object initialization cycle; reference it inside a lambda`.
    - `customClass(block: (DexKitBridge) -> List<ClassData>): ClassDefinition`
    - `customMethod((DexKitBridge) -> List<MethodData>)`, `customMethods(...)`, `customField((DexKitBridge) -> List<FieldData>)`
  - Session: when `stored(node)` returns `Located`, `resolve` now rehydrates it.

- [ ] **Step 1: Write the failing test**

Add these owners to `ChatModel.kt`, and add them to `ChatModel.catalog` as `"Listener"`, `"SenderBase"` and `"Nav"`:

```kotlin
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
    val fallback by firstOf(method { usingStrings("orm_fixture_missing") }, method { usingStrings("orm_fixture_send") })
    val hopeless by firstOf(method { usingStrings("orm_fixture_missing") }, method { usingStrings("orm_fixture_gone") })
}
```

Then the test:

```kotlin
class DexNavigationTest {
    object Counted : DexEntity() {
        var calls = 0
        override fun locate() = customClass { bridge -> calls++; bridge.findClass { matcher { usingStrings("orm_fixture_send") } } }
        val one by method { name = "reset" }
        val two by method { name = "clear" }
    }
    companion object {
        init { loadLibrary("dexkit"); ChatModel.catalog }
        val catalog = DexCatalog("counted", "Counted" to Counted)
    }
    @Before fun reset() { Counted.calls = 0 }
    private fun located(node: DexNode<*>) = withSession { s, _ -> (s.resolve(node) as DexOutcome.Located).descriptors }

    @Test fun navigation() {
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
        assertEquals(located(Sender.send), located(Nav.fallback))
    }

    @Test fun allAlternativesFailing() = withSession { s, _ ->
        assertEquals("all alternatives failed: [1] found no method; [2] found no method",
            (s.resolve(Nav.hopeless) as DexOutcome.Failed).reason)
    }

    @Test fun inlineAlternativesAreNotReported() = withSession { s, reports ->
        s.resolve(Nav.fallback)
        assertEquals(setOf("Nav.fallback"), reports.keys)
    }

    @Test fun anOwnerLocatorRunsOncePerSession() = withSession { s, _ ->
        s.resolve(Counted.one); s.resolve(Counted.two); s.resolve(Counted)
        assertEquals(1, Counted.calls)
    }

    @Test fun storedOwnersAreRehydratedNotSearched() {
        val stored = { n: DexNode<*> -> if (n === Counted) DexOutcome.Located(listOf("${FX}Sender;")) else null }
        withSession(stored) { s, reports ->
            assertEquals(listOf("${FX}Sender;->reset()V"), (s.resolve(Counted.one) as DexOutcome.Located).descriptors)
            assertEquals(setOf("Counted.one"), reports.keys)
        }
        assertEquals(0, Counted.calls)
    }

    @Test fun unknownStoredDescriptorsAreSearchedAgain() {
        val stored = { n: DexNode<*> -> if (n === Counted) DexOutcome.Located(listOf("Lgone/Nope;")) else null }
        withSession(stored) { s, reports -> s.resolve(Counted.one); assertTrue("Counted" in reports.keys) }
        assertEquals(1, Counted.calls)
    }

    @Test fun storedFailuresFailDependentsWithoutSearching() {
        val stored = { n: DexNode<*> -> if (n === Counted) DexOutcome.Failed("found no class") else null }
        withSession(stored) { s, _ ->
            assertEquals("depends on Counted: found no class", (s.resolve(Counted.two) as DexOutcome.Failed).reason)
        }
        assertEquals(0, Counted.calls)
    }
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.DexNavigationTest'`
Expected: compilation FAIL, `Unresolved reference: paramTypes` on `MethodQuery`.

- [ ] **Step 3: Implement navigation, `firstOf`, the `custom*` builders and rehydration**

- **Navigation locators** use the resolved data:
  - `MethodData.declaredClass`, `returnType`, `paramTypes[i]`, `invokes`, `callers`
  - `FieldData.type`, `declaredClass`
  - `ClassData.superClass`, `methods`
  - A missing value (a null `superClass`, an index out of range) is an empty candidate list.
  - `invokes`, `callers` and `declaringClasses` remove duplicates by descriptor.
- **`firstOf`** resolves the alternatives in order and catches each one's `ResolutionFailure`. If all fail, the reason
  is `"all alternatives failed: " + reasons.mapIndexed { i, r -> "[${i + 1}] $r" }.joinToString("; ")`.
- **Rehydration.** For a stored `Located(ds)`, map each descriptor with `bridge.getClassData`, `getMethodData` or
  `getFieldData`, depending on the node kind. If any lookup returns null, search as if nothing were stored. Rehydrated
  results are memoized but not reported.

- [ ] **Step 4: Run the test to verify it passes**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.*'`
Expected: PASS for all ORM tests so far.

- [ ] **Step 5: Commit**

```bash
git add dexkit/src/main/java/org/luckypray/dexkit/orm dexkit/src/test/java/org/luckypray/dexkit/orm
git commit -m "feat(orm): add navigation, firstOf, custom queries and rehydration"
```

---

### Task 4: Store, analyzers and DexRepository

**Files:**
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexStore.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexAnalyzer.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexRepository.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexExceptions.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/internal/OutcomeCodec.kt`
- Test: `dexkit/src/test/java/org/luckypray/dexkit/orm/DexRepositoryTest.kt`

**Interfaces:**
- Consumes: `DexCatalog`, `DexNode`, `DexOutcome` and `DexSession`.
- Produces:
  - `interface DexStore { fun get(key: String): String?; fun put(key: String, value: String); fun clear() }` and
    `class MemoryDexStore(initial: Map<String, String> = emptyMap()) : DexStore`, which is thread-safe.
  - `enum class DexAnalysisStep { LOADING_NATIVE, OPENING_DEX, SEARCHING }`.
  - `interface DexAnalyzer { fun analyze(nodes: List<DexNode<*>>, stored: (DexNode<*>) -> DexOutcome?, onStep: (DexAnalysisStep) -> Unit, onOutcome: (DexNode<*>, DexOutcome) -> Unit) }`.
  - `class DexKitAnalyzer(loadNative: () -> Unit = { System.loadLibrary("dexkit") }, openBridge: () -> DexKitBridge) : DexAnalyzer`.
  - `fun mapAnalyzer(answer: (DexNode<*>) -> List<String>?): DexAnalyzer`. A null answer gives `Failed("not located")`.
  - `data class DexStatus(val total: Int, val located: Int, val failed: Int, val pending: Int)` and
    `data class DexAnalysis(val searched: Int, val failures: Map<DexNode<*>, String>)`.
  - `class DexUnavailableException(val node: DexNode<*>, val reason: String) : IllegalStateException("Dex node ${node.name} is unavailable: $reason")`.
  - `class DexRepository(catalog: DexCatalog, store: DexStore, cacheScope: String, analyzer: DexAnalyzer)`, with:
    - `pending()`, `status()`, `failures()`
    - `analyze(onProgress: (DexAnalysisStep, Int, Int) -> Unit = { _, _, _ -> })`
    - `resolve(nodes: Collection<DexNode<*>>): Map<DexNode<*>, List<String>>`
    - `internal fun resolveAll(nodes: Collection<DexNode<*>>): Map<DexNode<*>, DexOutcome>`
    - `snapshot(): Map<String, String>`, `reset()`
    - `companion object { fun readOnly(catalog: DexCatalog, snapshot: Map<String, String>): DexRepository }`
  - Internal codec: `encode(outcome: DexOutcome): String` and `decode(value: String): DexOutcome?`. An unknown prefix
    decodes to null.

- [ ] **Step 1: Write the failing test**

```kotlin
class DexRepositoryTest {
    companion object { init { loadLibrary("dexkit") }; val catalog = ChatModel.catalog }
    private val located = mapOf(Content to listOf("${FX}Content;"), Sender to listOf("${FX}Sender;"))
    private var calls = mutableListOf<List<String>>()
    private val analyzer = object : DexAnalyzer {
        override fun analyze(nodes: List<DexNode<*>>, stored: (DexNode<*>) -> DexOutcome?, onStep: (DexAnalysisStep) -> Unit, onOutcome: (DexNode<*>, DexOutcome) -> Unit) {
            calls.add(nodes.map { it.name }); mapAnalyzer { located[it] }.analyze(nodes, stored, onStep, onOutcome)
        }
    }
    private fun repository(store: DexStore = MemoryDexStore(), scope: String = "s1") = DexRepository(catalog, store, scope, analyzer)

    @Test fun analysisStoresBothOutcomesAndReportsProgress() {
        val repo = repository(); val progress = mutableListOf<Triple<DexAnalysisStep, Int, Int>>()
        val analysis = repo.analyze { step, done, total -> progress.add(Triple(step, done, total)) }
        val total = catalog.nodes.size
        assertEquals(total, analysis.searched)
        assertEquals(listOf(DexAnalysisStep.LOADING_NATIVE, DexAnalysisStep.OPENING_DEX, DexAnalysisStep.SEARCHING),
            progress.map { it.first }.distinct())
        assertEquals((1..total).toList(), progress.filter { it.first == DexAnalysisStep.SEARCHING && it.second > 0 }.map { it.second })
        assertEquals(DexStatus(total, 2, total - 2, 0), repo.status())
        assertEquals("not located", repo.failures()[Sender.send])
        repo.analyze(); assertEquals(1, calls.size)                    // failures are not rescanned
    }

    @Test fun nothingPendingNeverCallsTheAnalyzer() {
        val repo = repository(); repo.analyze(); calls.clear()
        assertEquals(DexAnalysis(0, emptyMap()), repo.analyze())
        assertTrue(calls.isEmpty())
    }

    @Test fun aScopeChangeClearsTheStore() {
        val store = MemoryDexStore(); repository(store).analyze()
        assertTrue(repository(store, "s1").pending().isEmpty())
        assertEquals(catalog.nodes, repository(store, "s2").pending())
        assertEquals("s2|chat", store.get("#scope"))
    }

    @Test fun resolveReturnsThrowsAndBatchesMisses() {
        val repo = repository()
        assertEquals(mapOf(Content to listOf("${FX}Content;"), Sender to listOf("${FX}Sender;")), repo.resolve(listOf(Content, Sender)))
        assertEquals(listOf(listOf("Content", "Sender")), calls)
        val error = assertThrows(DexUnavailableException::class.java) { repo.resolve(listOf(Sender.send)) }
        assertEquals("Dex node Sender.send is unavailable: not located", error.message)
        assertThrows(IllegalArgumentException::class.java) { repo.resolve(listOf(DexSessionTest.Lookups.missing)) }
    }

    @Test fun oddReasonsRoundTripAndAreTruncated() {
        val reasons = mapOf(Content to "line1\nline2", Sender to "+plus", Twins to "-minus", Sender.send to "x".repeat(600))
        val odd = object : DexAnalyzer {
            override fun analyze(nodes: List<DexNode<*>>, stored: (DexNode<*>) -> DexOutcome?, onStep: (DexAnalysisStep) -> Unit, onOutcome: (DexNode<*>, DexOutcome) -> Unit) =
                nodes.forEach { onOutcome(it, DexOutcome.Failed(reasons[it] ?: "plain")) }
        }
        val repo = DexRepository(catalog, MemoryDexStore(), "s", odd); repo.analyze()
        val copy = DexRepository.readOnly(catalog, repo.snapshot())
        for (r in listOf(repo, copy)) {
            assertEquals("line1\nline2", r.failures()[Content]); assertEquals("+plus", r.failures()[Sender])
            assertEquals("-minus", r.failures()[Twins]); assertEquals(500, r.failures().getValue(Sender.send).length)
        }
        assertFalse("#scope" in repo.snapshot())
    }

    @Test fun readOnlyNeverSearches() {
        val main = repository(); main.resolve(listOf(Content)); calls.clear()
        val child = DexRepository.readOnly(catalog, main.snapshot())
        assertEquals(listOf("${FX}Content;"), child.resolve(listOf(Content)).getValue(Content))
        assertEquals("Dex node Sender is unavailable: not analysed by the main process",
            assertThrows(DexUnavailableException::class.java) { child.resolve(listOf(Sender)) }.message)
        assertEquals(DexAnalysis(0, emptyMap()), child.analyze())
        assertThrows(IllegalStateException::class.java) { child.reset() }
        assertTrue(calls.isEmpty())
    }

    @Test fun resetForgetsEverythingButTheScope() {
        val store = MemoryDexStore(); val repo = repository(store); repo.analyze(); repo.reset()
        assertEquals(catalog.nodes, repo.pending()); assertEquals("s1|chat", store.get("#scope"))
    }

    @Test fun dexKitAnalyzerRunsTheSession() {
        var loaded = 0
        val repo = DexRepository(catalog, MemoryDexStore(), "real", DexKitAnalyzer({ loaded++ }) { fixtureBridge() })
        repo.analyze()
        assertEquals(1, loaded)
        assertEquals(listOf("${FX}Sender;->send(${FX}Listener;)V"), repo.resolve(listOf(Sender.send)).getValue(Sender.send))
        assertEquals(setOf<DexNode<*>>(Twins.ambiguous, Nav.hopeless), repo.failures().keys)
    }

    @Test fun bridgeFailuresFailTheWholeAnalysis() {
        val repo = DexRepository(catalog, MemoryDexStore(), "broken", DexKitAnalyzer({}) { throw IllegalStateException("cannot open") })
        assertEquals("cannot open", assertThrows(IllegalStateException::class.java) { repo.analyze() }.message)
        assertEquals(catalog.nodes, repo.pending())
    }
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.DexRepositoryTest'`
Expected: compilation FAIL, `Unresolved reference: DexRepository`.

- [ ] **Step 3: Implement the types listed under Produces**

- **Locking.** Every public `DexRepository` method runs inside `synchronized(lock)`.
- **Construction (main process only).** If `store.get("#scope") != "$cacheScope|${catalog.fingerprint}"`, call
  `clear()` and then write `#scope`.
- **`analyze`.**
  - The targets are `pending()`. If there are none, return `DexAnalysis(0, emptyMap())` without calling the analyzer.
  - `onStep(step)` maps to `onProgress(step, done, targets.size)`.
  - Each `onOutcome` for a node in the catalog is encoded and stored. When the node is one of the targets and this is
    its first outcome, increment `done` and call `onProgress(SEARCHING, done, targets.size)`. Outcomes for nodes
    outside the catalog are ignored.
  - Afterwards, any target still without an outcome makes it throw
    `IllegalStateException("Dex analysis reported $done of ${targets.size} nodes")`.
- **`resolve` and `resolveAll`.**
  - Any node not in the catalog throws `IllegalArgumentException("Dex node ${node.name} is not in the catalog")`. Use
    `runCatching { node.name }.getOrDefault(node.javaClass.simpleName)` for the name.
  - `resolveAll` analyzes all missing nodes in one analyzer call. In read-only mode a missing node maps to
    `Failed("not analysed by the main process")`.
  - `resolve` throws `DexUnavailableException` for the first `Failed` outcome.
- **`readOnly`.** Backed by `MemoryDexStore(snapshot)`, with no analyzer and no scope check. `reset()` throws
  `IllegalStateException("A read-only DexRepository cannot be reset")`.
- **`snapshot()`.** The stored entries of the catalog's nodes, keyed by name, without `#scope`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.*'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add dexkit/src/main/java/org/luckypray/dexkit/orm dexkit/src/test/java/org/luckypray/dexkit/orm/DexRepositoryTest.kt
git commit -m "feat(orm): add DexRepository with stored outcomes and analyzers"
```

---

### Task 5: Bind nodes to consumers through DexScope

**Files:**
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexScope.kt`
- Create: `dexkit/src/main/java/org/luckypray/dexkit/orm/internal/Loaders.kt`
- Modify: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexExceptions.kt`. Add `DexLoadException`.
- Modify: `dexkit/src/main/java/org/luckypray/dexkit/orm/DexRepository.kt`. Add `scope(classLoader)`.
- Test: `dexkit/src/test/java/org/luckypray/dexkit/orm/DexScopeTest.kt`

**Interfaces:**
- Consumes: `DexRepository.resolveAll`, `DexCatalog.contains`, the node kinds, and `DexMethod`, `DexField` and
  `DexClass` from `org.luckypray.dexkit.wrap`.
- Produces:
  - `interface DexUser { val dex: DexScope; fun unusable(missing: List<DexNode<*>>): Boolean = missing.isNotEmpty() }`.
  - `class DexScope internal constructor(repository: DexRepository, classLoader: ClassLoader)`, with:
    - `val nodes: List<DexNode<*>>`
    - `fun uses(vararg nodes: DexNode<*>)`, `fun include(other: DexUser)`
    - `operator fun <T> get(node: DexNode<T>): T`
  - A member function on `DexRepository`: `fun scope(classLoader: ClassLoader): DexScope`. It returns a new, empty
    scope on each call.
  - Delegates:
    - `operator fun <T> DexNode<T>.provideDelegate(thisRef: DexUser, property: KProperty<*>): ReadOnlyProperty<DexUser, T>`
    - `operator fun <T> DexNode<T>?.provideDelegate(thisRef: DexUser, property: KProperty<*>): ReadOnlyProperty<DexUser, T?>`
  - `class DexLoadException(val node: DexNode<*>, val descriptor: String, cause: Throwable) : IllegalStateException("Dex node ${node.name} located $descriptor but it cannot be loaded", cause)`.

- [ ] **Step 1: Write the failing test**

```kotlin
class DexScopeTest {
    companion object {
        init { loadLibrary("dexkit") }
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
        init { helper?.let { dex.include(it) } }
    }
    class Helper(override val dex: DexScope) : DexUser { val reset by Nav.sendOwner }

    @Test fun delegatesLoadTypedAccessibleMembers() {
        val f = Feature(repository.scope(loader), label = false)
        assertEquals(Chat.Sender::class.java.getMethod("send", Chat.Listener::class.java), f.send)
        assertEquals(Chat.Sender::class.java.getConstructor(Map::class.java), f.init)
        assertTrue(f.state.isAccessible); assertEquals("state", f.state.name)
        assertEquals(Chat.Sender::class.java.getMethod("attach", Array<String>::class.java), f.attach)
        assertEquals(setOf("reset", "clear"), f.voids.map { it.name }.toSet())
        assertSame(Chat.Sender::class.java, f.sender)
        assertNull(f.maybe)
        assertSame(f.send, f.send)
    }

    @Test fun dependenciesAreDeclaredByConstruction() {
        val helper = Helper(repository.scope(loader))
        val f = Feature(repository.scope(loader), label = true, helper = helper)
        assertEquals(listOf(Sender.send, Sender.init, Content.state, Sender.attach, Sender.noArgVoids, Sender, Listener.sent, Nav.sendOwner), f.dex.nodes)
        assertEquals(listOf(Sender.send, Sender.init, Content.state, Sender.attach, Sender.noArgVoids, Sender), Feature(repository.scope(loader), false).dex.nodes)
        assertTrue(f.unusable(listOf(Sender.send)))
    }

    @Test fun readingAnUndeclaredNodeFails() {
        val scope = repository.scope(loader)
        assertEquals("Dex node Sender.send is used but was not declared in this scope",
            assertThrows(IllegalStateException::class.java) { scope[Sender.send] }.message)
        scope.uses(Sender.send); assertEquals("send", scope[Sender.send].name)
    }

    @Test fun firstAccessPrefetchesInOneCallAndIsThreadSafe() {
        var calls = 0
        val counting = object : DexAnalyzer {
            override fun analyze(nodes: List<DexNode<*>>, stored: (DexNode<*>) -> DexOutcome?, onStep: (DexAnalysisStep) -> Unit, onOutcome: (DexNode<*>, DexOutcome) -> Unit) {
                calls++; DexKitAnalyzer({}) { fixtureBridge() }.analyze(nodes, stored, onStep, onOutcome)
            }
        }
        val f = Feature(DexRepository(ChatModel.catalog, MemoryDexStore(), "threads", counting).scope(loader), label = true)
        val pool = java.util.concurrent.Executors.newFixedThreadPool(8)
        val results = (1..8).map { pool.submit<Any> { listOf(f.send, f.state) } }.map { it.get() }
        pool.shutdown()
        assertEquals(1, calls)
        assertTrue(results.all { it == results.first() })
    }

    @Test fun unavailableUnloadableAndMultiClassNodes() {
        val fake = DexRepository(ChatModel.catalog, MemoryDexStore(), "fake", mapAnalyzer {
            when (it) { Sender.send -> listOf("${FX}Sender;->gone()V"); Twins -> listOf("${FX}Twins;", "${FX}Sender;"); else -> null }
        })
        val scope = fake.scope(loader); scope.uses(Sender.send, Sender.init, Twins)
        assertTrue(assertThrows(DexLoadException::class.java) { scope[Sender.send] }.message!!.startsWith("Dex node Sender.send located "))
        assertEquals("Dex node Sender.init is unavailable: not located", assertThrows(DexUnavailableException::class.java) { scope[Sender.init] }.message)
        assertEquals("Dex node Twins located 2 classes; it cannot be used as a Class", assertThrows(IllegalStateException::class.java) { scope[Twins] }.message)
    }

    @Test fun nodesOutsideTheCatalogCannotBeDeclared() {
        assertThrows(IllegalArgumentException::class.java) { repository.scope(loader).uses(DexSessionTest.Lookups.missing) }
    }
}
```

Imports: `org.luckypray.dexkit.ormfixture.Chat`, `org.luckypray.dexkit.orm.fixture.*` and JUnit.

- [ ] **Step 2: Run it to verify it fails**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.DexScopeTest'`
Expected: compilation FAIL, `Unresolved reference: DexUser`.

- [ ] **Step 3: Implement the types listed under Produces**

- **Registering.** `register` dedupes by identity. A node not in the catalog throws the repository's
  `IllegalArgumentException`.
- **Loading.**
  - `get` runs inside `synchronized(this)`.
  - On the first load it calls `repository.resolveAll(nodes)` once and keeps the result.
  - A node registered later is resolved alone.
  - `Failed` throws `DexUnavailableException`.
- **Reflection** goes through `Loaders.kt`:
  - entity: `DexClass(d).getInstance(loader)`. More than one descriptor throws
    `IllegalStateException("Dex node <name> located <n> classes; it cannot be used as a Class")`.
  - method: `DexMethod(d).getMethodInstance(loader)`
  - constructor: `getConstructorInstance(loader)`
  - field: `DexField(d).getFieldInstance(loader)`
  - methods node: each descriptor in turn
  - Set `isAccessible = true` on methods, constructors and fields.
  - A reflection failure (any `Exception`) is wrapped in `DexLoadException(node, descriptor, e)`.
- **Delegates.**
  - The non-null `provideDelegate` registers the node and returns `ReadOnlyProperty { ref, _ -> ref.dex[node] }`.
  - The nullable variant registers nothing for null and returns `ReadOnlyProperty { _, _ -> null }`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.orm.*'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add dexkit/src/main/java/org/luckypray/dexkit/orm dexkit/src/test/java/org/luckypray/dexkit/orm/DexScopeTest.kt
git commit -m "feat(orm): bind nodes to consumers through DexScope"
```

---

### Task 6: Documentation and the README example

**Files:**
- Modify: `README.md`. Add `## ORM Layer` after `## Modifiers and DEX Access Flags`.
- Modify: `README_zh.md`. Add the same section in Chinese, at the matching place.
- Create: `doc-source/src/en/guide/orm.md`, `doc-source/src/zh-cn/guide/orm.md`
- Modify: `doc-source/src/.vuepress/configs/template.ts`. Add `'/guide/orm'` after `'/guide/cache-bridge'`.
- Modify: `dexkit/src/test/java/org/luckypray/dexkit/KtReadMeTest.kt`

**Interfaces:**
- Consumes: the public API from Tasks 1 to 5.
- Produces: docs only, plus the test `KtReadMeTest.ormReadmeExample`.

- [ ] **Step 1: Write the failing README test**

Add this to `KtReadMeTest`, using the class's existing `demo.apk` path:

```kotlin
object PlayActivity : DexEntity("org.luckypray.dexkit.demo.PlayActivity") {
    val onCreate by method { name = "onCreate"; paramTypes("android.os.Bundle") }
}

@Test
fun ormReadmeExample() {
    val apkPath = File(System.getProperty("apk.path"), "demo.apk").absolutePath
    val catalog = DexCatalog("readme", "PlayActivity" to PlayActivity)
    val repository = DexRepository(catalog, MemoryDexStore(), "demo:1.0", DexKitAnalyzer(loadNative = {}) {
        DexKitBridge.create(apkPath)
    })
    repository.analyze()
    val onCreate = repository.resolve(listOf(PlayActivity.onCreate)).getValue(PlayActivity.onCreate).single()
    assert(onCreate == "Lorg/luckypray/dexkit/demo/PlayActivity;->onCreate(Landroid/os/Bundle;)V")
}
```

- [ ] **Step 2: Run it**

Run: `./gradlew :dexkit:test --tests 'org.luckypray.dexkit.KtReadMeTest'`
Expected: PASS, since Tasks 1 to 5 already exist. It fails only if `PlayActivity.onCreate` is not found in
`demo.apk`. If so, compare against `bridge.getClassData("org.luckypray.dexkit.demo.PlayActivity")!!.methods` before
changing anything.

- [ ] **Step 3: Write the docs**

- **README sections.** Show the `ormReadmeExample` code without the assertion. Add one paragraph: entities map host
  classes, nodes are delegated properties, and one analysis resolves each node once. Link to the guide page.
- **Guide pages.** Subsections, in this order:
  1. Owners and nodes. Use spec 5.1 and 5.2 and the 5.8 examples.
  2. Class queries and navigation (spec 5.3 and 5.4).
  3. Relations inside matchers (spec 5.5).
  4. `firstOf` and the `custom*` builders (spec 5.6).
  5. Analysis and the repository: `DexStore`, `cacheScope`, `analyze`, `resolve`, `snapshot`/`readOnly`, and the
     failure reason formats (spec section 7).
  6. Consumers: `DexUser`, `DexScope`, delegates, `takeIf`, `include`, `unusable` (spec section 8).
  7. Catalogs: hand-written `DexCatalog(...)`, and the note that names have to survive R8, so generate them or write
     them as literals.

  The zh-cn page has the same structure, in Chinese.

- [ ] **Step 4: Verify the docs build**

Run: `cd doc-source && yarn install && yarn docs:build`
Expected: exit code 0. The output goes to `../docs/`, which is git-ignored. Do not commit it.

- [ ] **Step 5: Commit**

```bash
git add README.md README_zh.md doc-source/src/en/guide/orm.md doc-source/src/zh-cn/guide/orm.md doc-source/src/.vuepress/configs/template.ts dexkit/src/test/java/org/luckypray/dexkit/KtReadMeTest.kt
git commit -m "docs(orm): document the ORM layer"
```

---

### Task 7: Fork version, full verification and local publication

**Files:**
- Modify: `dexkit-android/build.gradle:13`, so it reads `def libVersion = "2.3.1-orm"`.
- Modify: `dexkit-android/build.gradle`. In `mavenPublishing`, replace `signAllPublications()` with
  `if (!libVersion.endsWith("-orm")) signAllPublications()`. The fork never publishes to Maven Central, and local
  publication must not need release keys.

**Interfaces:**
- Consumes: everything above.
- Produces: `~/.m2/repository/org/luckypray/dexkit/2.3.1-orm/dexkit-2.3.1-orm.aar`, which Nuke-OSS consumes in Plan 2.

- [ ] **Step 1: Run the checks AGENTS.md requires**

Run: `./gradlew :dexkit:cmakeBuild :dexkit:jar :dexkit:test :dexkit-android:assembleRelease`
Expected: BUILD SUCCESSFUL. All existing DexKit tests pass as well as the ORM tests.

- [ ] **Step 2: Apply the version and signing changes, then publish**

Run: `./gradlew :dexkit-android:publishToMavenLocal`
Expected: BUILD SUCCESSFUL, and no signing task fails.

- [ ] **Step 3: Verify the artifact contains the ORM classes**

Run: `cd /tmp && rm -rf orm-aar && mkdir orm-aar && cd orm-aar && unzip -q ~/.m2/repository/org/luckypray/dexkit/2.3.1-orm/dexkit-2.3.1-orm.aar classes.jar && unzip -l classes.jar | grep -c 'org/luckypray/dexkit/orm/'`
Expected: a count above 0, which includes `org/luckypray/dexkit/orm/DexRepository.class`.

- [ ] **Step 4: Commit**

```bash
git add dexkit-android/build.gradle
git commit -m "build(orm): publish the fork as 2.3.1-orm without signing"
```
