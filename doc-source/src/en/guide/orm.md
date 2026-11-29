# ORM Layer

> `org.luckypray.dexkit.orm` describes obfuscated host classes as entities and their members as properties. One
> analysis resolves every node once and stores the outcome; consumers then get typed, accessible reflection objects.

All public types live in `org.luckypray.dexkit.orm`, so one `import org.luckypray.dexkit.orm.*` is enough.

## Owners and nodes

Nodes belong to owners and are declared with `by`, in the order they appear. A node is named
`<owner>.<property>`, which is also its key in the store.

| Declaration | Meaning | Members are searched in |
|---|---|---|
| `object Feed : DexSchema()` | a namespace for standalone nodes | the whole dex |
| `object Content : DexEntity("com.example.Content")` | an entity whose class name is known | that class |
| `object Sender : DexEntity() { override fun locate() = ... }` | an entity that has to be located | the located class(es) |
| `val appApi by RewardApi(Sdk.APP)` | a parameterized owner (a class instance) | as for its kind |

| Builder | What a consumer gets | Cardinality |
|---|---|---|
| `method { }` | `Method` | exactly one |
| `constructor { }` | `Constructor<*>` | exactly one; `<init>` is implied |
| `field { }` | `Field` | exactly one |
| `methods { }` | `List<Method>` | at least one |
| the entity itself | `Class<*>` | exactly one class |

The builder lambda's receiver is DexKit's own `MethodMatcher` or `FieldMatcher`. Builders also accept
`searchIn = <class query>` to restrict the search and `inPackages = listOf(...)`, which maps to `searchPackages`.
`.filter { }` drops candidates before the count is checked.

```kotlin
// A known class: members are searched in it.
object Content : DexEntity("com.example.chat.Content") {
    val markRead by method { name = "markRead" }
    val state by field {
        type = "int"
        writeMethods { add(markRead) }           // the field markRead writes
    }
}

// An obfuscated class, described with DexKit's ClassMatcher.
object Sender : DexEntity() {
    override fun locate() = findClass { usingStrings("send_message_failed") }

    val setContent by method { returnType(Sender); paramTypes(Content) }
    val send by method { returnType = "void"; paramCount = 1; usingStrings("send_message_failed") }
}
```

`locate()` runs only while an analysis resolves the entity, so it may refer to any other owner. A builder argument
may name another owner object directly (`searchIn = Other`). Reading a property of an object that is still being
initialized yields null; that fails loudly. Put such references inside a lambda or `locate()`.

## Class queries and navigation

These can be returned from `locate()` or passed as `searchIn`:

- `findClass { }` finds exactly one class, `findClasses { }` finds at least one, and `named("a.b.C")` finds the class
  with that name.
- Navigation from another query:
  - `m.declaringClass`, `m.returnType`, `m.paramTypes[i]`
  - `f.type`, `f.declaringClass`
  - `c.superClass`
  - `ms.declaringClasses`
- Any entity.

Navigation also yields methods and works like Kotlin collections:

```kotlin
object Listener : DexEntity() {
    override fun locate() = Sender.send.paramTypes[0]    // resolved once, from send's data
    val sent by method { paramCount = 1 }
}

object Feed : DexSchema() {
    private val defaultState by method { usingStrings("getDefaultState, duration = ") }
    val gate by defaultState.invokes.single { it.returnTypeName == "boolean" }
    val clear by Sender.methods.single { it.name == "clear" }
}
```

`invokes`, `callers` and `declaringClasses` remove duplicates by descriptor. A private node is a shared intermediate
result: it is cached and reported like any other node. A named `methods { }` node can be narrowed by its dependents
with `.single { }` or `.filter { }`, without searching again.

## Relations inside matchers

These extensions on DexKit's matchers resolve the query they name first:

- `MethodMatcher`: `declaredClass(X)`, `returnType(X)`, `paramTypes(X, Y)`
- `FieldMatcher`: `declaredClass(X)`, `type(X)`
- `ParameterMatcher`: `type(X)`
- `ClassMatcher`: `superClass(X)`
- `interfaces { add(X) }`
- `invokeMethods`, `callerMethods`, `readMethods` and `writeMethods`: `{ add(node) }`
- `usingFields { add(field, UsingType.Read) }`

To mix a resolved type with literal names, write `X.className`; to reach the resolved data, write `node.data` (for
example `entry.data.name`). These only work during an analysis.

## Fallbacks and custom code

```kotlin
val profileVisit by firstOf(
    method(searchIn = findClasses { usingStrings("ProfileContinuation") }) { usingStrings("resume") },
    method { usingStrings("RecordEnterProfile failed") },
)
val progress by customMethod { bridge -> bridge.findMethod { matcher { usingStrings("progress") } }.filter { it.paramCount == 3 } }
```

- **`firstOf`** takes the first alternative that is located. Inline alternatives are not reported on their own. When
  all fail, the reason lists each one.
- **`customClass`, `customMethod`, `customMethods` and `customField`** return candidates from your own code. The node
  still applies its cardinality check.

## Analysis and the repository

```kotlin
val repository = DexRepository(catalog, store, cacheScope = "$appVersion|$apkSize|$apkTime", DexKitAnalyzer {
    DexKitBridge.create(apkPath)
})
if (repository.pending().isNotEmpty()) repository.analyze { step, done, total -> showProgress(step, done, total) }
val descriptors = repository.resolve(listOf(Sender.send))
```

- **`DexStore`** keeps one string per node. `MemoryDexStore` is the in-memory implementation; on Android, back the
  interface with MMKV, FastKV or similar.
- **Scope.** A different `cacheScope`, or a different catalog fingerprint, clears the store.
- **`analyze`** searches every pending node in one session and stores successes and failures alike. A failure is not
  rescanned until the scope changes. Nothing pending means no dex is opened.
- **`resolve`** returns descriptors, searches the nodes that are missing together, and throws
  `DexUnavailableException` for a node that was not located.
- **Other processes.** `snapshot()` exports every outcome, and `DexRepository.readOnly(catalog, snapshot)` serves a
  process that must never search.
- **Stored reasons:**
  - `found no method`
  - `expected one method, found 2: ...`
  - `depends on Sender: found no class`
  - `cycle: A -> B -> A`
  - `all alternatives failed: [1] ...; [2] ...`
  - an exception's `toString()`

## Consumers

```kotlin
class HideBadge(override val dex: DexScope, showCount: Boolean) : DexUser {
    private val send by Sender.send                               // Method, accessible, loaded on first access
    private val state by Content.state                            // Field
    private val markRead by Content.markRead.takeIf { showCount } // Method?, not declared when null
}

val feature = HideBadge(repository.scope(hostClassLoader), showCount = true)
val missing = feature.dex.nodes.filter { it in repository.failures() }
if (feature.unusable(missing)) holdOff(feature)
```

- A delegate declares its node when the user is constructed, so `dex.nodes` is complete without a hand-written list.
- The first access resolves every declared node at once.
- `dex.uses(node)` declares a node that is read with `dex[node]`. `dex.include(helper)` adds what a shared helper
  declared.
- Reading a node that was not declared throws.
- A class loader that cannot load a located descriptor raises `DexLoadException`.

## Catalogs

A `DexCatalog` names the top-level owners and collects their nodes:

```kotlin
val catalog = DexCatalog(fingerprint = "v1", "Content" to Content, "Sender" to Sender, "Feed" to Feed)
```

Names must survive code shrinking, so give them as literals or generate the catalog at build time; do not derive them
from class names. Change `fingerprint` whenever the declarations change, which invalidates analyses stored for the old
ones. A generator can hash the files that declare owners.
