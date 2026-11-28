# DexKit ORM Layer Design

- Date: 2026-11-28
- Status: draft for review
- Scope: this DexKit fork, plus the migration of Nuke-OSS (`~/Projects/Nuke-OSS`)

## 1. Background

Nuke-OSS finds obfuscated Douyin members through DexKit using `@DexQueries` objects. The infrastructure is in
`apps/module/.../app/shared/dex`; the queries are in `app/tiktok/query/*.kt` and `app/tiktok/protocol/ProtocolQueries.kt`.
In total there are 20 objects, 212 queries and about 2300 lines.

- Each query is `DexQuery(version) { bridge -> descriptor }` and returns a single descriptor string.
- `DexResolver` caches each descriptor under the key `scope|name|vN`.
- `core/hook-ksp` generates the `generatedDexQueries` catalog.

Problems, counted in the current sources:

- **Shared lookups are repeated.** 11 private `DexKitBridge` extension helpers (`builder()`, `sendListener()`,
  `handlerName()`, `dispatch()`, ...) run again in every query that needs them. The rule is that a query must not depend on another
  query's cached result, so nothing can be shared.
- **Classes are second-class.** Only member descriptors are cached. Code gets classes back with
  `substringBefore("->")` or `declaredClassName`.
- **Boilerplate on the query side.**
  - 27 hand-written `check(size == 1)`
  - 14 multi-results joined with `"\n"`
  - 10 manual `version = 2` bumps
- **Boilerplate on the consumer side.**
  - 117 `resolver.methods/fields/constructors/methodLists` calls, 68 of them followed by `.single()`
  - 185 `isAccessible = true`
  - 96 `override val dexQueries = listOf(...)` lists that repeat what `install` resolves
  - 45 `check(... declaringClass == ...)` calls that re-check structure at run time
  - positional destructuring of up to six results

## 2. Goals and non-goals

Goals:

- Map a host class to an entity and its members to properties. Express relations directly: parameter, return, super and
  field types, plus callers and invocations.
- Resolve every node at most once per analysis. A failure propagates to every node that depends on it, and the root
  cause stays visible.
- Consumers get typed, already-accessible reflection objects through property delegates. Declaring the delegate is what
  declares the dependency.
- Keep Nuke's current behavior:
  - cache invalidation by scope
  - failures are cached too
  - one node failing does not affect the others
  - analysis progress reporting
  - read-only child processes
  - names that survive R8
  - `unusable(missing)`
- Use idiomatic Kotlin: delegated properties, extensions on DexKit's own matcher receivers, and collection-style
  navigation.

Non-goals:

- Upstreaming to LuckyPray/DexKit, and Java callers.
- DAO-style typed invocation wrappers (calling host methods with typed arguments).
- Native or C++ changes.
- Distributing the fork artifact to CI. The user handles this; local development uses `mavenLocal()`.
- Invalidating only part of the cache, per file or per dependency. Any edit to a query file re-analyzes everything,
  and that is accepted.

## 3. Confirmed decisions

| Topic | Decision |
|---|---|
| Audience | A fork for self-use only. Nuke-specific semantics may live in DexKit |
| Scope | Both the declaration side and the consumer side |
| Migration | Rewrite all Nuke queries and consumers in one go; no compatibility layer |
| API style | Entity mapping with delegated properties (revised option A) |
| Placement | Inside the DexKit library sources, shipped in the `dexkit-android` AAR |
| Catalog | A KSP processor in Nuke's `core:hook-ksp` generates the catalog, names and fingerprint |
| Verification | Parity check against Douyin 40.7.0, 40.8.0 and 41.0.0 |

## 4. Architecture and placement

```
DexKit (fork)
  dexkit/src/main/java/org/luckypray/dexkit/orm/            public API, one package
  dexkit/src/main/java/org/luckypray/dexkit/orm/internal/   session, store codec, loaders
  dexkit/src/test/java/org/luckypray/dexkit/orm/            tests (demo.apk + desktop native)

Nuke-OSS
  core/hook-ksp/                       DexQueryProcessor replaced by DexCatalogProcessor
  apps/module/.../app/shared/dex/      only FastKvDexStore and Nuke matcher helpers (annotatedWith) remain
  apps/module/.../app/tiktok/dex/      owner files that replace tiktok/query/*.kt and protocol/ProtocolQueries.kt
```

- **Packaging.** `dexkit-android` compiles `dexkit/src/main/java`, so the new package ships in the AAR. The desktop
  `:dexkit:test` pipeline (desktop native library plus `dexkit/apk/demo.apk`) runs the ORM tests against real DexKit.
- **Fork version.** `libVersion` in `dexkit-android/build.gradle` becomes `2.3.1-orm`. Nuke depends on
  `org.luckypray:dexkit:2.3.1-orm` from `mavenLocal()`, with a content filter on the `org.luckypray` group.
- **Compiler settings.** The library compiles with `languageVersion = 1.5` and a stdlib floor of 1.5, and the ORM code
  follows those settings.
  - Available: delegates and `provideDelegate`, `fun interface`, sealed interfaces.
  - Avoid: stdlib APIs stabilized after 1.5, such as `buildList` and `kotlin.time`.
- **Upstream files.** The only existing files that change are these, and everything else is new files:
  - `dexkit-android/build.gradle`: the `libVersion` line, and a guard so `-orm` versions are not signed
  - `dexkit/build.gradle`: a test-only task that builds the ORM fixture dex
  - `README.md`, `README_zh.md`, the doc-source sidebar config, and `KtReadMeTest` (section 12)
- **Why KSP stays in Nuke.** The DexKit build uses Kotlin 1.9.20 and cannot compile a processor against KSP 2.3. The
  rule of one catalog per host package is also a Nuke convention. DexKit only defines `DexCatalog`, which can also be
  written by hand.
- **Exports.** All public types live in `org.luckypray.dexkit.orm`. Implementation lives in
  `org.luckypray.dexkit.orm.internal`. The ORM types are not marked `@DexKitExperimentalApi`, so Nuke needs no opt-in.

Data flow in Nuke's main process:

1. The host adapter builds `DexRepository(generatedDexCatalog, FastKvDexStore(dir), cacheScope, DexKitAnalyzer(...))`.
2. If `pending()` is not empty, the existing init flow runs `analyze(progress)` and restarts the host. One bridge is
   opened, and `DexSession` resolves nodes on demand and writes every outcome to the store.
3. Features are constructed. Their delegates register the nodes they use in their `DexScope`.
4. `holdUnlocated` compares each feature's nodes with `failures()` and asks `unusable(missing)`.
5. In `install`, the first access to a delegate reads the descriptor from the store, loads it through the host class
   loader and makes it accessible.
6. Child processes receive `snapshot()` through the existing ProcessMirror and use `DexRepository.readOnly(...)`. They
   never search.

## 5. Model and DSL

### 5.1 Owners

Nodes belong to owners. An owner registers its nodes in declaration order. `DexSchema` and `DexEntity` are both
subclasses of `DexOwner`.

| Declaration | Meaning | Default member search scope |
|---|---|---|
| `object Feed : DexSchema()` | Namespace for standalone nodes | Whole dex |
| `object Aweme : DexEntity("com...Aweme")` | Entity whose class name is known | That class |
| `object X : DexEntity() { override fun locate() = ... }` | Entity that has to be located | The located class(es) |
| `val appApi by RewardAdApi(APP)` | Parameterized owner (a class instance); its name comes from the property | Same as its kind |

- A `DexEntity` is itself a class node. `DexEntity(className)` is shorthand for `locate() = named(className)`.
- `locate()` is a function, so it runs only when the entity is resolved. Cross-object references therefore never cause
  object initialization order problems.

### 5.2 Nodes

A node is a named definition. It is always declared with `by` inside an owner, and its name is
`<owner name>.<property name>`.

| Definition | Consumer type | Cardinality |
|---|---|---|
| `method { MethodMatcher }` | `Method` | exactly one |
| `constructor { MethodMatcher }` | `Constructor<*>` | exactly one; the name `<init>` is implied |
| `field { FieldMatcher }` | `Field` | exactly one |
| `methods { MethodMatcher }` | `List<Method>` | at least one |
| an entity | `Class<*>` | exactly one class; accessing a multi-class entity as `Class<*>` is an error |

- **Matcher lambda.** The receiver is DexKit's own `MethodMatcher` or `FieldMatcher`. There is no `matcher { }` wrapper.
- **Builder parameters.**
  - `searchIn = <class query>` restricts the search to the given classes (`FindMethod.searchInClass` /
    `FindField.searchInClass`). Inside an entity it defaults to the entity itself.
  - `inPackages = listOf(...)` maps to `searchPackages`.
- **Post-filter.** `.filter { data -> Boolean }` runs on the candidates before the cardinality check, for example
  `methods { ... }.filter { it.hasSinglePlainConstructor() }`.

### 5.3 Class queries

These are the return value of `locate()`, the argument of `searchIn`, or the argument of a matcher relation extension.

- `findClass { ClassMatcher }` finds exactly one class; `findClasses { ClassMatcher }` finds at least one.
  Both accept `inPackages`.
- `named("a.b.C")` finds the class with that name, through `bridge.getClassData`.
- Navigation from another query:
  - `m.declaringClass`, `m.returnType`, `m.paramTypes[i]`
  - `f.type`, `f.declaringClass`
  - `c.superClass`
  - `ms.declaringClasses` (distinct by name)
- `firstOf(a, b, ...)` returns the first alternative that succeeds.
- Any entity can be used where a class query is expected.

### 5.4 Derived members

Navigation works like Kotlin collections. The result can be bound with `by` like any other definition.

- `x.invokes` and `x.callers` are method collections, distinct by descriptor.
- `c.methods` is a class's declared methods.
- `.single { predicate }` requires exactly one match; `.filter { predicate }` requires at least one.

Example: `val progressBarGate by defaultState.invokes.single { it.returnTypeName == "boolean" }`.

### 5.5 Relation extensions on DexKit matchers

These are extension functions on DexKit's existing receivers. No upstream class changes. Each one resolves the referenced
query inside the current session and passes the resolved value on to DexKit.

- `MethodMatcher.declaredClass(ClassQuery)`, `.returnType(ClassQuery)`, `.paramTypes(vararg ClassQuery)`
- `FieldMatcher.declaredClass(ClassQuery)`, `.type(ClassQuery)`; `ParameterMatcher.type(ClassQuery)`
- `ClassMatcher.superClass(ClassQuery)`; `InterfacesMatcher.add(ClassQuery)`
- `MethodsMatcher.add(MethodQuery)`, which covers `invokeMethods`, `callerMethods`, `readMethods` and `writeMethods`
- `UsingFieldMatcherList.add(FieldQuery, usingType = UsingType.Any)`
- `ClassQuery.className`, for mixing with literal names: `paramTypes(SmartClientModel.className, AWEME)`
- `query.data`, the resolved `ClassData`, `MethodData` or `FieldData`, for example `entry.data.name`

`className` and `data` only work inside an analysis session. Calling them outside one throws (section 10).

DexKit marks its query classes with `@DexKitDsl`. `DexOwner` is not marked, so an owner's members (for example `onCreate`
in `writeMethods { add(onCreate) }`) stay reachable inside nested matcher lambdas.

### 5.6 Escape hatches

`customClass`, `customMethod`, `customMethods` and `customField` each take a `{ bridge -> List<XxxData> }` block. The
block returns candidates; the node applies the cardinality check. Inside the block, `bridge` is the session's
`DexKitBridge`, and `.data` and `.className` of other queries are available.

### 5.7 Rules

- **Naming.** Owners are PascalCase and nodes are lowerCamelCase. This replaces the old UPPER_SNAKE_CASE rule. KSP
  enforces the node rule (section 9); owner names follow the normal Kotlin convention and are not checked.
- **Private nodes.** A `private` node is a shared intermediate result. It is cached and appears in status and
  diagnostics like any other node.
- **Inline alternatives.** A query written inline inside `firstOf(...)` or `searchIn = ...` has no name. It is memoized
  per session but not stored, and its failures are not reported separately.
- **Where nodes can be declared.** Only as owner member properties. A local delegated property does not compile,
  because `thisRef` must be a `DexOwner`. Binding an existing node again inside an owner (an alias) does not compile
  either: only unnamed definitions can be bound with `by`. A node whose owner cannot be reached from the catalog fails
  with `not in catalog` when it is resolved.
- **Eager arguments.** A builder argument may reference another owner object directly, for example
  `searchIn = Other`. Kotlin assigns an object's `INSTANCE` before it runs the property initializers, so this works
  even when two objects refer to each other.
  - Reading a *property* of an object that is still being initialized, for example `searchIn = Other.types`, yields
    null.
  - That failure is loud: `searchIn` is non-null with a sentinel default, so it fails Kotlin's null check, and
    `firstOf` checks every alternative for null.
  - Property references that could form a cycle belong inside lambdas or `locate()`.
- **Reshaping is allowed.** Because this is a one-shot rewrite, a query that only joined two methods into one value
  (for example `FEED_RESULTS`) becomes two nodes that the consumer binds separately.

### 5.8 Examples

```kotlin
// Known class name: members are searched in that class.
object VerifyInputDialog : DexEntity("com.minigame.merge.miniapp.game.health.ui.dialog.verifyinput.VerifyInputDialog") {
    val onCreate by method { name = "onCreate"; paramTypes("android.os.Bundle"); usingEqStrings("VERIFY_STATUS") }
    val onStart by method { name = "onStart"; paramCount = 0 }
    val state by field {
        type = "int"
        writeMethods { add(onCreate) }                // relation: the field that onCreate writes
    }
}

// Obfuscated class: described with DexKit's own ClassMatcher.
object MessageSender : DexEntity() {
    override fun locate() = findClass {
        methods {
            add { name = "<init>"; paramTypes("java.util.Map") }
            add { paramTypes(PLATFORM_CONTENT) }
            add { returnType = "void"; invokeMethods { add { usingEqStrings(SEND_LOG) } } }
        }
    }

    val setContent by method { returnType(MessageSender); paramTypes(PLATFORM_CONTENT) }
    val setUser by method { returnType(MessageSender); paramTypes("java.lang.String") }
    val send by method {
        returnType = "void"
        paramCount = 1
        invokeMethods { add { usingEqStrings(SEND_LOG) } }
        params { add { type { modifiers(Modifier.INTERFACE); methods { add { paramTypes(CONVERSATION, MESSAGE, IM_ERROR) } } } } }
    }
}

// Navigation: the listener is the first parameter type of send, resolved once.
object SendListener : DexEntity() {
    override fun locate() = MessageSender.send.paramTypes[0]

    val sent by method { returnType = "void"; paramTypes(CONVERSATION, MESSAGE) }
    val failed by method { returnType = "void"; paramTypes(CONVERSATION, MESSAGE, IM_ERROR) }
}

// Standalone nodes live in a schema.
object Feed : DexSchema() {
    val bottomTabBar by method { usingStrings("HsBottomTabVisibility", ", endColor ", "]changeColor: color ") }

    // A one-off class scope, with no entity declared for it.
    val resumeGate by method(searchIn = findClasses { usingEqStrings("feed_recommend_fragment_resume_duration") }) {
        paramCount = 1; usingNumbers(564)
    }

    // Fallback: newer hosts go through the coroutine continuation, older hosts through a log string.
    val profileVisit by firstOf(
        method(searchIn = findClasses { annotatedWith("com.ss.android.ugc.aweme.profile.panda.network.PandaNetApi\$6\$1") }) {
            usingStrings("call to 'resume' before 'invoke' with coroutine")
        },
        method { usingEqStrings("RecordEnterProfile failed t: ") },
    )

    private val defaultState by method { usingStrings("getDefaultState, aweme.duration = ", "shouldHide: true, duration = ") }
    val progressBarGate by defaultState.invokes.single { it.returnTypeName == "boolean" && it.paramTypeNames == listOf(AWEME) }

    val unavailableVideoSkip by methods {
        returnType = "void"; modifiers(Modifier.PUBLIC or Modifier.FINAL)
        paramTypes(SmartClientModel.className, AWEME)
    }.filter { it.hasSinglePlainConstructor() }
}

// Parameterized owners: two SDKs share one declaration; node names look like MiniApp.appApi.create.
class RewardAdApi(sdk: Sdk) : DexSchema() { /* nodes and child owners */ }
object MiniApp : DexSchema() {
    val appApi by RewardAdApi(Sdk.APP)
    val gameApi by RewardAdApi(Sdk.GAME)
}
```

## 6. Resolution engine (`DexSession`, internal)

One session spans one opened `DexKitBridge` and runs on one thread.

```
analyze(pending nodes)
  SendListener.sent: needs its owner SendListener
    SendListener.locate() = MessageSender.send.paramTypes[0]
      MessageSender.send: needs its owner MessageSender
        MessageSender.locate() -> findClass { ... }       <- runs once per analysis
      <- MethodData of send -> paramTypes[0] -> ClassData
  <- findMethod { searchInClass(SendListener classes); matcher { ... } }
```

1. **Memoization.** An `IdentityHashMap` keyed by query object holds the outcome of every named node and every inline
   query, including failures, for the rest of the session.
2. **Dependencies are found while running.** A node's dependencies are discovered when its lambda or `locate()` runs.
   - The engine builds the `FindClass`, `FindMethod` or `FindField` object first, with the session installed as the
     thread's current session, and only then calls DexKit. Nested resolution therefore always completes before the
     outer native call starts.
   - The relation extensions, `className` and `data` look up the current session. They throw if no session is
     active.
3. **Stored outcomes are reused.**
   - A dependency stored as a success is rehydrated with `bridge.getClassData`, `getMethodData` or `getFieldData` on
     its descriptor(s).
   - A dependency stored as a failure makes its dependents fail at once, with `depends on <name>: <reason>`. This
     matches the rule that failures are not rescanned within a scope.
   - If rehydration returns null, which should be rare, the node is treated as unknown, searched again, and the stored
     value is overwritten.
4. **Cardinality.** The engine takes the candidates, applies `.filter`, then checks the count.
   - Zero candidates is `NotFound`.
   - More than one where one is required is `Ambiguous`, which lists the first 8 descriptors.
5. **Failure kinds.** `NotFound`, `Ambiguous`, `DependencyFailed`, `Cycle`, `LookupError`. A `LookupError` is any
   `Exception` thrown by user code or DexKit while one node is being resolved.
   - One node's failure never stops the analysis.
   - Only failing to load the native library or to open the dex stops it: `analyze` throws, as `DexKitSearch` does
     today.
6. **Cycles.** If a node appears twice on the resolution stack, it fails with `cycle: A -> B -> A`. Resolution never
   overflows the stack.
7. **`firstOf`.** Alternatives are tried in order and the first success wins. If all of them fail, the reason is
   `all alternatives failed: [1] ...; [2] ...`.
8. **Progress.** The total is the number of pending named nodes. The count goes up by one whenever any of them gets an
   outcome, whether as a target or as a dependency, so it is monotonic and ends at the total.
9. **Session lifetime.** `data` objects belong to the open bridge and must not outlive the session. Outside a session
   only descriptor strings exist.
10. **On-demand resolution.** Install-time resolution of nodes that were never analyzed uses the same engine. It opens
    one session for exactly the missing nodes.

## 7. Persistence and lifecycle

```kotlin
interface DexStore {
    fun get(key: String): String?
    fun put(key: String, value: String)
    fun clear()
}

class DexCatalog(fingerprint: String, vararg owners: Pair<String, DexOwner>)

class DexRepository(
    catalog: DexCatalog,
    store: DexStore,
    cacheScope: String,                 // Nuke: buildId|apk.length|apk.lastModified
    analyzer: DexAnalyzer,
) {
    fun pending(): List<DexNode<*>>
    fun status(): DexStatus             // total, located, failed, pending
    fun failures(): Map<DexNode<*>, String>
    fun analyze(onProgress: (DexAnalysisStep, done: Int, total: Int) -> Unit = { _, _, _ -> }): DexAnalysis
    fun resolve(nodes: Collection<DexNode<*>>): Map<DexNode<*>, List<String>>
    fun snapshot(): Map<String, String>
    fun reset()
    fun scope(classLoader: ClassLoader): DexScope

    companion object {
        fun readOnly(catalog: DexCatalog, snapshot: Map<String, String>): DexRepository
    }
}

enum class DexAnalysisStep { LOADING_NATIVE, OPENING_DEX, SEARCHING }
data class DexStatus(val total: Int, val located: Int, val failed: Int, val pending: Int)
data class DexAnalysis(val searched: Int, val failures: Map<DexNode<*>, String>)

interface DexAnalyzer          // runs one analysis over pending nodes, given a lookup of stored outcomes
class DexKitAnalyzer(loadNative: () -> Unit, openBridge: () -> DexKitBridge) : DexAnalyzer
fun mapAnalyzer(answer: (DexNode<*>) -> List<String>?): DexAnalyzer   // tests; null means "not located"
```

The constructor parameter is called `cacheScope` so it is not confused with `DexScope`.

1. **Scope.** The effective scope is `cacheScope + "|" + catalog.fingerprint`. When the main-process repository is
   created and the stored `#scope` value differs, it calls `store.clear()` and writes the new scope. This logic moves
   here from `FastKvDexCache`. Keys carry no scope or version.
2. **Fingerprint instead of versions.** The fingerprint comes from the KSP processor (section 9). Editing any owner file
   re-analyzes everything on the next launch. This only happens during development, because `buildId` changes with
   every release anyway.
3. **Keys and values.** There is one key per named node: its full name, for example `MessageSender.send`.
   - A success is stored as `"+" + descriptors.joinToString("\n")`. Descriptors never contain a newline.
   - A failure is stored as `"-" + reason`, where the reason is cut to 500 characters.
   - Inline queries are not stored. `#scope` is reserved.
4. **`analyze`.**
   - It only covers pending nodes, in one session.
   - Each named node's outcome is stored as soon as it is known, and progress is reported.
   - It returns `DexAnalysis(searched, failures)`.
   - Failures are stored too, so a scope never rescans them.
5. **`resolve` (install time).**
   - A stored success returns the descriptors.
   - A stored failure throws `DexUnavailableException(node, reason)`.
   - A missing node triggers one session for all missing nodes; their outcomes are stored and then judged by the two
     rules above.
   - Internally there is also a non-throwing `resolveAll`, which `DexScope` uses for prefetching.
6. **Read-only.**
   - `snapshot()` exports every node entry, successes and failures. Today only successes are exported; the failure
     reasons make child diagnostics exact.
   - `readOnly(...)` serves lookups from the snapshot. A missing node throws
     `DexUnavailableException(node, "not analysed by the main process")`, and `analyze` does nothing.
7. **Status.**
   - `total` counts every named node in the catalog, private nodes and entities included.
   - `located` and `failed` count stored entries; `pending` is the rest.
8. **Threading.** All repository operations are serialized by one lock.
9. **Naming.** The catalog assigns each owner the name given by KSP; a child owner is named `<parent>.<property>`.
   Registering the same object twice, or two nodes with the same full name, throws when the catalog is constructed.

## 8. Consumer binding

```kotlin
interface DexUser {
    val dex: DexScope
    fun unusable(missing: List<DexNode<*>>): Boolean = missing.isNotEmpty()
}

class DexScope internal constructor(/* repository, classLoader */) {
    val nodes: List<DexNode<*>>                   // declaration order, deduplicated
    fun uses(vararg nodes: DexNode<*>)
    fun include(other: DexUser)
    operator fun <T> get(node: DexNode<T>): T     // throws if the node was not registered
}

operator fun <T> DexNode<T>.provideDelegate(thisRef: DexUser, property: KProperty<*>): ReadOnlyProperty<DexUser, T>
operator fun <T> DexNode<T>?.provideDelegate(thisRef: DexUser, property: KProperty<*>): ReadOnlyProperty<DexUser, T?>
```

```kotlin
@HookEntry
internal class VideoBottomInfo(
    override val dex: DexScope,
    private val events: VideoChangeEvents,              // a shared helper that is itself a DexUser
    line: Boolean, hostLabel: Boolean,
) : RuntimeFeature, DexUser {
    private val authorHome by Feed.authorHome                       // Method
    private val timeBind by Views.timeBind.takeIf { hostLabel }     // Method?, not registered when null
    init { if (line) dex.include(events) }
}
```

1. **Registering.** `provideDelegate` runs during construction and registers the node in `thisRef.dex`. Conditional
   dependencies use the standard library's `node.takeIf { ... }`: when the result is null nothing is registered and the
   property is null.
2. **Loading.** On the first `getValue` in a scope, every node registered so far goes to `resolveAll` at once, so all
   missing nodes share one session; nodes registered later are resolved one at a time.
   - Loading uses `DexClass`, `DexMethod` and `DexField` with `getInstance` / `getMethodInstance` /
     `getConstructorInstance` / `getFieldInstance` on the scope's class loader.
   - Methods, constructors and fields get `isAccessible = true`.
   - Results are memoized per node, thread-safe.
3. **Types.** A method node gives `Method`, a constructor node `Constructor<*>`, a field node `Field`, a methods node
   `List<Method>`, an entity `Class<*>`.
4. **Gating.** `holdUnlocated` takes `user.dex.nodes`, intersects them with `repository.failures()`, and asks
   `unusable(missing)`. The default stays "any missing node holds the feature". Features like `HideCommentButtons`
   still override it.
5. **Complete declarations.** Delegates and `uses` are the only ways to register a node. `dex[node]` on a node that was
   never registered throws, so a forgotten declaration shows up as soon as a test constructs and installs the feature.
6. **Helpers.**
   - Constructing a helper is cheap: it registers and does not load.
   - Helpers are shared instances provided by the services.
   - A feature calls `dex.include(helper)` in `init`.
   - A helper that features use only in part is split by capability, for example `FeedEvents` into `VideoChangeEvents`
     and `PlaybackProgress`, so gating stays exact.
   - A generic feature such as `FixedResult` calls `dex.uses(*nodes)`.
7. **Services.** `TikTokFeatureServices` replaces `resolver` with `fun dex(): DexScope`, which returns a new scope each
   time. `hostClassLoader` stays for unrelated uses.
8. **Removed from consumers.**
   - `UsesDexQueries`, `dexQueries` lists and `*.QUERIES` constants
   - `resolver.methods / fields / constructors / methodLists`
   - `.single()` and `isAccessible = true`
   - structural `declaringClass` checks and positional destructuring
   - Semantic checks such as `Runnable::class.java.isAssignableFrom(...)` stay, or move into matchers where possible.

## 9. Catalog generation (Nuke `core:hook-ksp`)

`DexCatalogProcessor` replaces `DexQueryProcessor`. Like the old one, it matches type names as strings.

- **Owners.** Every `object`, including objects nested in objects, whose supertypes include
  `org.luckypray.dexkit.orm.DexSchema` or `DexEntity`, directly or transitively. No annotation is needed. Parameterized
  owner classes are not listed; they hang off their parents at run time.
- **Output.** One file per host package, `io.github.nuke.oss.app.<host>.GeneratedDexCatalog`:

  ```kotlin
  // Generated by core/hook-ksp from every DexSchema/DexEntity object in io.github.nuke.oss.app.tiktok. Do not edit.
  package io.github.nuke.oss.app.tiktok

  internal val generatedDexCatalog = org.luckypray.dexkit.orm.DexCatalog(
      fingerprint = "3f9a0c2b7d41e865",
      "Feed" to io.github.nuke.oss.app.tiktok.dex.Feed,
      "MessageSender" to io.github.nuke.oss.app.tiktok.dex.MessageSender,
      "Streak.Listener" to io.github.nuke.oss.app.tiktok.dex.Streak.Listener,
  )
  ```

- **Names and R8.**
  - An owner's name is its object path inside the package (`Outer.Inner` for nested objects), written as a string
    literal.
  - A node's name comes from its delegated property. Kotlin keeps the property name as a string constant in
    `$$delegatedProperties`; R8 does not rewrite it, and kotlin-reflect is not needed.
  - The R8 Release smoke test (section 11) confirms both.
- **Fingerprint.**
  - SHA-256 over `"dexkit-orm-catalog/1\n"` followed by, for each file that declares a `DexOwner` subclass (object or
    class), sorted by `<package>/<file name>`: the path, a newline, the content with LF line endings, and a newline.
  - The first 16 hex characters are used.
  - No absolute paths are involved, so the same sources give the same fingerprint on every machine.
  - Limitation: a matcher helper declared outside these files (for example `annotatedWith` in `shared/dex`) is not
    covered. Constants used by queries live in owner files.
- **Incremental builds.** The output is aggregating over the owner files, so editing or adding one regenerates it.
- **Compile-time errors.**
  1. An owner object, or a declaration that encloses it, is `private`.
  2. An owner is outside `io.github.nuke.oss.app.<host>`, is in the `shared` host, or is a companion object.
  3. Two owners in one host have the same name.
  4. A property of an owner, object or parameterized class, whose type is a node or an owner is not lowerCamelCase.
- **What is not checked.**
  - Private nodes are fine, because the generated code only references owners.
  - A node declared outside an owner does not compile anyway, because `provideDelegate` requires a `DexOwner`.
- **Test compilations.** A compilation that declares no owners generates nothing, so an empty catalog never shadows
  main. This is the current behavior.

## 10. Error handling and diagnostics

| Situation | Result |
|---|---|
| A node is unavailable: stored failure, not located, or not analysed in a child | `DexUnavailableException(node, reason) : IllegalStateException`. Diagnostics use this type to tell it apart from a feature failure; it replaces Nuke's `DexQueryUnavailable` |
| A descriptor exists but the class loader cannot load it | `DexLoadException(node, cause) : IllegalStateException`, treated as a feature failure; the message includes the node name and descriptor |
| The native library fails to load, or the dex cannot be opened | `analyze()` throws; the whole analysis fails |
| API misuse: duplicate names, an object registered twice, a node not in the catalog, `className` or `data` used outside a session, `dex[node]` on an unregistered node, a multi-class entity used as `Class<*>` | `IllegalStateException` or `IllegalArgumentException` immediately, naming the node or owner |

Stored reasons use fixed formats:

- `found no method`
- `expected one method, found 3: Lx;->a()V, ...`
- `depends on MessageSender: found no class`
- `cycle: A -> B -> A`
- `all alternatives failed: [1] ...; [2] ...`
- or the `toString()` of the exception

A dependency failure names one level of dependency plus that dependency's own reason, so diagnostics show the root
cause.

## 11. Testing

DexKit fork, run with `./gradlew :dexkit:test`:

- **Model (pure JVM).**
  - Registration order, and names coming from delegates.
  - Child owner names, duplicate detection, alias rejection, catalog validation.
  - `takeIf` returning null.
- **Engine (real native, fixture dex).** D8 compiles Java fixture classes from the test sources into a dex, the same
  way `AccessFlagsTest` does. The JVM test can therefore search the dex with DexKit and also load the same classes by
  reflection.
  - Locating: named entity; matcher entity; navigation (`paramTypes[i]`, `returnType`, `declaringClass`, `superClass`,
    `invokes.single {}`, `callers`); `searchIn`, `firstOf`, `.filter`, `custom*`.
  - Failures: `NotFound`, `Ambiguous` (including the descriptor sample), `DependencyFailed` propagation, `Cycle`.
  - Memoization: a counting custom query shows that a shared owner's locator runs exactly once per session.
  - Rehydration: with the owner already stored and only a member pending, the owner is not searched again.
  - The fixtures live in `dexkit/src/test/java/org/luckypray/dexkit/ormfixture/`; `demo/` is not changed.
- **Repository.**
  - With an in-memory store and `mapAnalyzer`:
    - A scope change clears the store.
    - Failures are cached and never rescanned.
    - `pending`, `status` and `failures` are correct.
    - `resolve` throws `DexUnavailableException`, and missing nodes share one session.
    - Read-only snapshots work.
    - Progress is monotonic and ends at the total.
    - Reasons are truncated.
  - The same flows run once with `DexKitAnalyzer` on the fixture dex.
- **Binding.** Test-only JVM classes plus `mapAnalyzer` cover:
  - loading of every node type, and `isAccessible`
  - memoization, and first-access prefetch as one batch
  - `takeIf`, `include`, and `uses`
  - the errors for unregistered access and multi-class entities
- **README.** If the README gains an ORM example, `KtReadMeTest` mirrors it, as AGENTS.md requires.

Nuke-OSS:

- **Unit tests.**
  - `DexResolverTest` is deleted; its behavior is covered in DexKit.
  - `TikTokDexQueriesTest` becomes a catalog test: names are valid and unique, and every owner is named.
  - `UsesDexQueriesTest` constructs every feature on a fake repository. It asserts that each registered node is in the
    catalog and that installs read no undeclared node.
  - Feature tests replace `mapSearch` with `mapAnalyzer`, keyed by node.
  - Processor tests are added if `core:hook-ksp` already has test infrastructure.
- **Parity check (the main safety net for the one-shot rewrite).**
  - APKs, found in the user's XDG download directory (`xdg-user-dir DOWNLOAD`) and identified with
    `aapt2 dump badging`:
    - `com.ss.android.ugc.aweme` 40.7.0 (400701)
    - 40.8.0 (400801, the file whose name starts with `106_12b776d708cab372bdc70eb70b798cd5`)
    - 41.0.0 (410001)
  - The harness is a JVM test that only runs when `NUKE_DEX_PARITY_APKS` (APK paths separated by the platform path
    separator) and `DEXKIT_NATIVE_LIB` (the desktop native library built by `:dexkit:cmakeBuild`) are set. It analyzes
    each APK on the desktop.
  - Baseline:
    1. Switch Nuke to `dexkit:2.3.1-orm` first, so the Java classes and the native library match.
    2. Run the old `generatedDexQueries` and write `artifacts/dex-orm-parity/<versionName>.json`, holding located
       names mapped to descriptors and failed names mapped to reasons. `artifacts/` is git-ignored in Nuke.
  - After the rewrite, the new catalog runs on the same APKs and is compared through
    `apps/module/src/test/resources/dex-parity-map.tsv`.
    - Each line is `OldName<TAB>NewName[,NewName...]`, or `OldName<TAB>-<TAB>reason` for a query that was dropped.
    - Comparison ignores order.
    - The target is zero differences. Any difference, including an old failure that now succeeds, is listed for the
      user to approve.
  - Wall time per APK is recorded for the old run and the new run.
- **R8 Release smoke test** on a device or emulator with Douyin installed:
  - the first launch finishes the analysis;
  - `status` shows every node located;
  - the main features install;
  - logs and diagnostics show readable names such as `MessageSender.send`.
- **Nuke's own checks** listed in Nuke-OSS `AGENTS.md`: unit tests, Debug and R8 Release builds, and the artifact
  checks.

## 12. Migration plan outline

There are two implementation plans, run in order.

Plan 1, DexKit fork:

1. Implement `org.luckypray.dexkit.orm` test-first, in this order: model and DSL, engine, repository, binding.
2. Add docs: a guide page under `doc-source/src/en/guide/` and `doc-source/src/zh-cn/guide/` with its sidebar entry,
   and a short section in `README.md` and `README_zh.md`. Keep `KtReadMeTest` in step.
3. Run `./gradlew :dexkit:cmakeBuild`, `:dexkit:jar`, `:dexkit:test` and `:dexkit-android:assembleRelease`, and build
   the docs site (`cd doc-source && yarn install && yarn docs:build`).
4. Set `libVersion = "2.3.1-orm"`, change `signAllPublications()` to `if (!libVersion.endsWith("-orm")) signAllPublications()`
   so the fork needs no release keys, and run `./gradlew :dexkit-android:publishToMavenLocal`.

Plan 2, Nuke-OSS:

1. Switch `org.luckypray:dexkit` to `2.3.1-orm` from `mavenLocal()`.
2. Write the parity harness and capture the baselines.
3. Replace `DexQueryProcessor` with `DexCatalogProcessor`.
4. Rewrite the 20 query files as owner files under `app/tiktok/dex/`, and write `dex-parity-map.tsv` along the way.
5. Reduce `shared/dex` (table below).
6. Rewire `TikTokHostAdapter`: repository construction, init analysis, `holdUnlocated`, the mirror snapshot, the
   read-only child, settings status and reset, and the services.
7. Rewrite the consumers, about 100 sites, splitting helpers by capability where needed.
8. Update the tests.
9. Run the parity check until there are zero differences, or every difference is approved.
10. Run Nuke's required checks, then the R8 Release smoke test on a device.

| Nuke file | Fate |
|---|---|
| `shared/dex/DexQuery.kt`, `DexResolver.kt`, `DexKitSearch.kt`, `UsesDexQueries.kt` | Deleted; replaced by DexKit ORM types |
| `shared/dex/FastKvDexCache.kt` | Becomes `FastKvDexStore : DexStore`; the scope logic moves into `DexRepository` |
| `shared/dex/Annotations.kt` | Kept (`ClassMatcher.annotatedWith`) |
| `tiktok/query/*.kt`, `tiktok/protocol/ProtocolQueries.kt` | Rewritten as owner files under `tiktok/dex/` |
| `core/hook-ksp/.../DexQueryProcessor.kt` | Replaced by `DexCatalogProcessor.kt` |
| `TikTokHostAdapter.kt`, `TikTokFeatureServices` | New wiring (section 4, section 8) |
| Features and helpers | Delegates; helpers split by capability |
| `gradle/libs.versions.toml`, `settings.gradle.kts` | `dexkit = "2.3.1-orm"`; `mavenLocal()` filtered to `org.luckypray` |

Mapping from old patterns to new ones:

| Old | New |
|---|---|
| `method { matcher { ... } }`, `uniqueMethod { ... }` | `val x by method { ... }` |
| `methods { ... }`, `joinDescriptors(...)` | `val xs by methods { ... }` |
| `private fun DexKitBridge.builder()` reused by several queries | an entity, or a `private val` node |
| `searchInClass(owners)` | an entity's members, or `searchIn = findClasses { ... }` |
| `declaredClass = CONST` repeated on every member | `object X : DexEntity(CONST)` with members |
| `.paramTypeNames[0]`, `.declaredClassName`, `.superClass` lookups | navigation: `send.paramTypes[0]`, `m.declaringClass`, `c.superClass` |
| `if (found.isEmpty()) fallback` | `firstOf(a, b)` |
| `DexQuery(version = 2)` | removed (fingerprint) |
| `resolver.methods(loader, Q).single().apply { isAccessible = true }` | `private val m by X.q` |
| `override val dexQueries = ...` | automatic through delegates, `uses` or `include` |
| `check(a.declaringClass == b.declaringClass)` | guaranteed by entity membership |

## 13. Risks

| Risk | Mitigation |
|---|---|
| Kotlin 1.5 language and stdlib floor in the library | The features used were checked during design; library compilation enforces it |
| R8 dropping or renaming delegated property names | Names are string constants in the metadata; the R8 Release smoke test confirms it |
| K2 (Nuke, Kotlin 2.4) resolving the DSL overloads differently from K1 (DexKit, 1.9) | DexKit tests use the extensions inside nested matchers; Nuke's compilation is the second check |
| Behavior drift while rewriting 212 queries | Parity check against three host versions |
| Thread-local session misuse | Every session-only accessor fails fast outside a session, naming the node |
| Analysis cost on first launch | Shared nodes run once; the parity run records old and new wall time |
