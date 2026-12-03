# DexKit FlatBuffer schema

## Generate Kotlin, Rust and C++ together

Use `flatc` **23.5.26**, matching the native and JVM runtimes. Download the executable for your
platform from the [official release](https://github.com/google/flatbuffers/releases/tag/v23.5.26)
and place it in this directory as `flatc` (`flatc.exe` on Windows). The local binary is gitignored.
Alternatively, set `FLATC` to its path or install the same version on `PATH`.

From the repository root:

```shell
python3 schema/gen_code.py
```

The script verifies the compiler version and regenerates all three languages, including Kotlin
package/type aliases and the schema rewrite the Rust output needs. Do not hand-edit the generated files.

The Rust code in `rust/dexkit-core/src/schema` is what the library ships. The C++ headers in
`Core/dexkit/include/schema` serve only the C++ reference core that `rust/dexkit-diff` compiles to
compare answers with the Rust core; keep them regenerated with the rest.

## Access flag fields

The Kotlin and Rust schema code are generated and released together. Matchers and result
metadata use the same adjacent fields: `modifiers` for Android Java reflection semantics and
`access_flags` (`accessFlags` in Kotlin) for raw DEX flags.

## kotlin

```shell
./flatc --kotlin -o ../dexkit/src/main/java/org/luckypray \
fbs/encode_value.fbs fbs/enums.fbs fbs/matchers.fbs fbs/querys.fbs fbs/ranges.fbs fbs/results.fbs
```

## rust

Only through `gen_code.py`: flatc 23.5.26 cannot generate Rust for vectors of unions, so the script
rewrites those fields in a temporary copy of the schema, then runs `flatc --rust --gen-all` on one
umbrella schema.

## c++ (reference core only)

```shell
./flatc -c --cpp-std c++17 --scoped-enums --no-emit-min-max-enum-values -o ../Core/dexkit/include/schema \
fbs/encode_value.fbs fbs/enums.fbs fbs/matchers.fbs fbs/querys.fbs fbs/ranges.fbs fbs/results.fbs
```
