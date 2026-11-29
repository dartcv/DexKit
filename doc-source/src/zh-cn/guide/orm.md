# ORM 层

> `org.luckypray.dexkit.orm` 把混淆后的宿主类描述为实体，把它的成员描述为属性。一次分析中每个节点只解析一次，
> 结果会存下来；使用方直接拿到类型化、已设为可访问的反射对象。

所有公共类型都在 `org.luckypray.dexkit.orm` 包里，一个 `import org.luckypray.dexkit.orm.*` 就够了。

## 所有者与节点

节点属于所有者，用 `by` 声明，按声明顺序登记。节点名是 `<所有者名>.<属性名>`，同时也是它在存储里的键。

| 写法 | 含义 | 成员默认查找范围 |
|---|---|---|
| `object Feed : DexSchema()` | 命名空间，放独立节点 | 整个 dex |
| `object Content : DexEntity("com.example.Content")` | 类名已知的实体 | 该类 |
| `object Sender : DexEntity() { override fun locate() = ... }` | 需要定位的实体 | 定位到的一个或多个类 |
| `val appApi by RewardApi(Sdk.APP)` | 参数化的所有者（class 实例） | 同其类型 |

| 构造器 | 使用方拿到的类型 | 数量要求 |
|---|---|---|
| `method { }` | `Method` | 恰好一个 |
| `constructor { }` | `Constructor<*>` | 恰好一个，隐含 `<init>` |
| `field { }` | `Field` | 恰好一个 |
| `methods { }` | `List<Method>` | 至少一个 |
| 实体本身 | `Class<*>` | 恰好一个类 |

构造器 lambda 的接收者就是 DexKit 原生的 `MethodMatcher` / `FieldMatcher`。构造器还可以带两个参数：
`searchIn = <类查询>` 用来限定查找范围，`inPackages = listOf(...)` 对应 `searchPackages`。
`.filter { }` 会在检查数量之前先过滤候选。

```kotlin
// 类名已知：成员在这个类里查找。
object Content : DexEntity("com.example.chat.Content") {
    val markRead by method { name = "markRead" }
    val state by field {
        type = "int"
        writeMethods { add(markRead) }           // 被 markRead 写入的字段
    }
}

// 混淆类：用 DexKit 的 ClassMatcher 描述。
object Sender : DexEntity() {
    override fun locate() = findClass { usingStrings("send_message_failed") }

    val setContent by method { returnType(Sender); paramTypes(Content) }
    val send by method { returnType = "void"; paramCount = 1; usingStrings("send_message_failed") }
}
```

`locate()` 只在分析解析该实体时才执行，所以里面可以引用任何其他所有者。构造器参数可以直接引用另一个所有者
object，例如 `searchIn = Other`。如果读取的是另一个还在初始化中的 object 的属性，会得到 null，这时会直接报错。
这类引用请写进 lambda 或 `locate()` 里。

## 类查询与导航

以下写法可以作为 `locate()` 的返回值，也可以传给 `searchIn`：

- `findClass { }` 找恰好一个类，`findClasses { }` 找至少一个类，`named("a.b.C")` 按类名找。
- 从其他查询导航：
  - `m.declaringClass`、`m.returnType`、`m.paramTypes[i]`
  - `f.type`、`f.declaringClass`
  - `c.superClass`
  - `ms.declaringClasses`
- 任意实体。

导航也能得到方法，用法和 Kotlin 集合一样：

```kotlin
object Listener : DexEntity() {
    override fun locate() = Sender.send.paramTypes[0]    // 由 send 的解析结果得到，只算一次
    val sent by method { paramCount = 1 }
}

object Feed : DexSchema() {
    private val defaultState by method { usingStrings("getDefaultState, duration = ") }
    val gate by defaultState.invokes.single { it.returnTypeName == "boolean" }
    val clear by Sender.methods.single { it.name == "clear" }
}
```

`invokes`、`callers`、`declaringClasses` 的结果按描述符去重。`private` 节点用来存共享的中间结果，它和其他节点一样
会被缓存、出现在诊断里。具名的 `methods { }` 节点可以被依赖它的节点用 `.single { }` 或 `.filter { }` 进一步筛选，
不会重新搜索。

## matcher 里的关系

下面这些扩展挂在 DexKit 的 matcher 上，会先解析它们引用的查询：

- `MethodMatcher`：`declaredClass(X)`、`returnType(X)`、`paramTypes(X, Y)`
- `FieldMatcher`：`declaredClass(X)`、`type(X)`
- `ParameterMatcher`：`type(X)`
- `ClassMatcher`：`superClass(X)`
- `interfaces { add(X) }`
- `invokeMethods`、`callerMethods`、`readMethods`、`writeMethods`：`{ add(节点) }`
- `usingFields { add(字段, UsingType.Read) }`

已定位的类型要和字面类名混用时，写 `X.className`；要拿解析结果时写 `node.data`，例如 `entry.data.name`。
这两者都只能在分析过程中使用。

## 备选与自定义代码

```kotlin
val profileVisit by firstOf(
    method(searchIn = findClasses { usingStrings("ProfileContinuation") }) { usingStrings("resume") },
    method { usingStrings("RecordEnterProfile failed") },
)
val progress by customMethod { bridge -> bridge.findMethod { matcher { usingStrings("progress") } }.filter { it.paramCount == 3 } }
```

- **`firstOf`**：取第一个定位成功的备选。内联写的备选不会单独报告；全部失败时，失败原因里会逐个列出。
- **`customClass`、`customMethod`、`customMethods`、`customField`**：用你自己的代码返回候选，数量检查仍由节点完成。

## 分析与仓库

```kotlin
val repository = DexRepository(catalog, store, cacheScope = "$appVersion|$apkSize|$apkTime", DexKitAnalyzer {
    DexKitBridge.create(apkPath)
})
if (repository.pending().isNotEmpty()) repository.analyze { step, done, total -> showProgress(step, done, total) }
val descriptors = repository.resolve(listOf(Sender.send))
```

- **`DexStore`**：每个节点存一个字符串。`MemoryDexStore` 是内存实现；Android 上可以用 MMKV、FastKV 等实现这个接口。
- **作用域**：`cacheScope` 或 catalog 指纹变了，存储就会被清空。
- **`analyze`**：在一次会话里搜索所有待分析的节点，成功和失败都会存下来。失败的节点在作用域变化之前不会重新扫描；
  没有待分析的节点时，根本不会打开 dex。
- **`resolve`**：返回描述符。缺结果的节点会放在一起搜索；没定位到的节点抛出 `DexUnavailableException`。
- **其他进程**：`snapshot()` 导出全部结果，`DexRepository.readOnly(catalog, snapshot)` 供不允许搜索的进程使用。
- **存储的失败原因有以下几种**：
  - `found no method`
  - `expected one method, found 2: ...`
  - `depends on Sender: found no class`
  - `cycle: A -> B -> A`
  - `all alternatives failed: [1] ...; [2] ...`
  - 异常的 `toString()`

## 使用方

```kotlin
class HideBadge(override val dex: DexScope, showCount: Boolean) : DexUser {
    private val send by Sender.send                               // Method，已可访问，首次访问时加载
    private val state by Content.state                            // Field
    private val markRead by Content.markRead.takeIf { showCount } // Method?，为 null 时不登记
}

val feature = HideBadge(repository.scope(hostClassLoader), showCount = true)
val missing = feature.dex.nodes.filter { it in repository.failures() }
if (feature.unusable(missing)) holdOff(feature)
```

- 委托在使用方构造时就登记了节点，所以 `dex.nodes` 天然完整，不需要手写依赖列表。
- 第一次访问时，所有已登记的节点会一次性解析。
- `dex.uses(node)` 用来登记那些通过 `dex[node]` 读取的节点；`dex.include(helper)` 用来并入共享辅助类登记的节点。
- 读取没有登记过的节点会抛错。
- 类加载器加载不了已定位的描述符时，抛出 `DexLoadException`。

## Catalog

`DexCatalog` 负责给顶层所有者命名，并收集它们的节点：

```kotlin
val catalog = DexCatalog(fingerprint = "v1", "Content" to Content, "Sender" to Sender, "Feed" to Feed)
```

名称必须在代码压缩后依然有效，所以要么写成字面量，要么在构建期生成 catalog，不要从类名推导。
声明有变化时就修改 `fingerprint`，旧声明对应的分析结果会随之作废。生成器可以对声明了所有者的文件求哈希来得到它。
