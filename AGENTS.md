# DexKit Agent Guide

## Agent Quick Start

- For significant features, refactors, or cross-module fixes, sketch a short plan first and keep it updated while you work.
- Use `rg` for search, prefer small focused edits, and keep files ASCII unless the target file already uses non-ASCII text.
- Treat `rust/`, `schema/`, `dexkit/`, and `dexkit-android/` as one pipeline: API or schema changes usually require updates in multiple places.
- Run the component-specific checks below before handing work off; do not silently skip failing steps.
- Do not edit generated or local-only outputs unless the task is explicitly about them (`**/build/`, `rust/target/`, `.gradle/`, `doc-source/node_modules/`, `Core/cmake-build-*`, `local.properties`).

## Project Overview

DexKit is a high-performance dex parsing and search library with a shared Rust core, a desktop/JVM package, an Android AAR, a demo APK used as a test fixture, custom Android lint rules, and a VuePress documentation site.

## Repository Structure

```bash
/rust/                        # Cargo workspace: the parsing/search engine, the JNI library, the C++ comparison tests and the benchmark
/Core/                        # Former C++ engine, kept only as the reference of rust/dexkit-diff and rust/dexkit-bench
/dexkit/                      # JVM/desktop library, query DSL, results, and host-side tests
/dexkit-dev/                  # Desktop library built from dexkit/ sources with the internal metrics API
/dexkit-android/              # Android AAR wrapping the same sources; native libraries built with cargo-ndk
/demo/                        # Android demo app; release APK is reused by dexkit tests
/main/                        # Desktop sample app for quick manual verification
/lint-rules/                  # Android lint checks shipped with the library
/schema/                      # FlatBuffers schema sources and code generation script
/doc-source/                  # VuePress documentation source
/.github/workflows/           # CI workflows for native builds and docs deployment
```

## Core Concepts

- **Core engine**: `rust/dexkit-core` implements the shared parser/search engine and `rust/dexkit-jni` exports it as `libdexkit` through JNI. The same crates are built for the desktop (`cargo build`, through `:dexkit:cargoBuildJni`) and for Android (`cargo ndk`, through `:dexkit-android:cargoNdkBuild`), so native changes must be validated on both sides.
- **C++ reference**: `Core/` is no longer part of any product build. `rust/dexkit-diff` compiles it (with CMake, through the `cmake` crate) and compares its answers with the Rust core; `rust/dexkit-bench` times both. Change `Core/` only to keep that comparison working.
- **DexKitBridge**: `dexkit/src/main/java/org/luckypray/dexkit/DexKitBridge.kt` is the main entry point. It owns the native token, drives all query execution, and must preserve explicit lifecycle semantics (`create(...)` / `close()` / `use { ... }`).
- **Query/schema pipeline**: classes under `dexkit/.../query/` serialize requests into FlatBuffers defined in `schema/fbs/*.fbs`; generated Kotlin schema classes live in `dexkit/.../schema/`, generated Rust code in `rust/dexkit-core/src/schema/`, and generated C++ headers (for the reference only) in `Core/dexkit/include/schema/`.
- **DexKitCacheBridge**: `dexkit/src/main/java/org/luckypray/dexkit/DexKitCacheBridge.kt` adds reusable bridge pooling and caching. Be careful with lifecycle, concurrency, and weak/strong pool behavior when modifying it.
- **Demo APK fixture**: `demo/` builds the APK that Gradle copies to `dexkit/apk/demo.apk`. Host-side integration tests and README example tests depend on that artifact.
- **README-backed tests**: `dexkit/src/test/java/org/luckypray/dexkit/JavaReadMeTest.java` and `KtReadMeTest.kt` mirror public examples. If API examples change, update these tests in the same change.
- **Lint rules**: `lint-rules/` encodes library usage guidance such as avoiding repeated `DexKitBridge.create()` calls and discouraging non-unique result APIs.

## Component Workflows

Use the repo Gradle wrapper (`./gradlew`, or `gradlew.bat` on Windows).

### Shared schema (`schema/`)

If you change any FlatBuffers definitions under `schema/fbs/`, regenerate the Kotlin, Rust and C++ outputs:

```bash
python schema/gen_code.py
```

Do not update only one generated side; query/schema/native changes must stay in lockstep. The C++ headers are still needed: `rust/dexkit-diff` compiles `Core/` against them.

### Required tools

- JDK 17 and an Android SDK with NDK `26.1.10909125` (the `ndkVersion` of `dexkit-android`).
- rustup, which installs the toolchain pinned in `rust/rust-toolchain.toml` (with its Android targets) the first time cargo runs in `rust/`. Gradle calls `$CARGO_HOME/bin/cargo` (default `~/.cargo/bin/cargo`) so that the pin applies.
- cargo-ndk 4.1.2 for the Android AAR, and so also for `:dexkit:test`, whose demo APK fixture includes the AAR (`cargo install cargo-ndk --version 4.1.2 --locked`).
- CMake and a C++ compiler only for `rust/dexkit-diff` and `rust/dexkit-bench`, which compile `Core/`.

### Rust core (`rust/`)

For changes under `rust/`, run from `rust/`:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`cargo test --workspace` includes the C++ vs Rust comparison tests of `rust/dexkit-diff`.

### JVM library (`dexkit/`)

For changes in native code, JNI, query DSL, result objects, reflection wrappers, or desktop behavior, run:

```bash
./gradlew :dexkit:jar
./gradlew :dexkit:test
```

Notes:

- `:dexkit:jar` builds `rust/dexkit-jni` with `cargo build --release` (task `:dexkit:cargoBuildJni`) and copies `libdexkit` to `dexkit/build/library`.
- `:dexkit:test` depends on `:demo:assembleRelease` and copies the demo APK plus the native library before running tests. The native library is a declared test input, so a Rust change reruns the tests.
- `-PenableInternalMetricsApi=true` adds the internal metrics API (and the `internal-metrics` cargo feature); `-Pdexkit.record=true` records every test query for `rust/dexkit-diff`.
- Even host-side tests need a working Android SDK/NDK setup because the demo app is part of the test fixture pipeline.

### Android AAR (`dexkit-android/`, `lint-rules/`)

For Android packaging or public Android API changes, run:

```bash
./gradlew :dexkit-android:assembleRelease
```

If you touched lint checks, also run:

```bash
./gradlew :lint-rules:jar
```

### Demo app (`demo/`)

When you need to verify the APK fixture directly, run:

```bash
./gradlew :demo:assembleRelease
```

### Desktop sample (`main/`)

For a quick host-side smoke test after native or bridge changes, run:

```bash
./gradlew :main:run
```

### Documentation (`README*.md`, `doc-source/`)

- If public APIs, examples, or behavior change, update `README.md`, `README_zh.md`, and the relevant docs under `doc-source/src/en/` and `doc-source/src/zh-cn/`.
- Keep README examples aligned with `JavaReadMeTest` and `KtReadMeTest`.
- Validate the docs site with:

```bash
cd doc-source
yarn install
yarn docs:build
```

## Common Pitfalls

- `DexKitBridge.create(...)` is expensive; do not introduce repeated creation in hot paths unless the change explicitly requires it.
- Query matcher, enum, or result changes often require synchronized edits across `query/`, generated `schema/`, native decoding, docs, and tests.
- A fix verified only on desktop may still break the Android AAR, and vice versa, because both package the same native core through different build paths.
- Do not hand-edit generated schema files when the source of truth is under `schema/fbs/`; a schema change regenerates the Kotlin, Rust and C++ reference outputs together.
- `Core/` is a test reference, not product code: fix product bugs in `rust/`. A Rust change that is meant to differ from C++ fails `rust/dexkit-diff` until its tests account for the difference.
- Avoid committing local or generated artifacts from IDE, Gradle, Cargo (`rust/target/`), CMake, NDK, or `node_modules`.

## Git Commit

- Mirror recent history styles such as `feat(scope): ...`, `fix(scope): ...`, `refactor(scope): ...`, or `[Core] ...` for native-core-only changes.
- Use a short, specific scope when it helps (`CacheBridge`, `InstanceUtil`, `mingw`, `docs`, `dexkit-android`).
- Keep the subject concise and check recent history first with `git log --oneline -n 10` so your prefix and capitalization match the current repo style.
