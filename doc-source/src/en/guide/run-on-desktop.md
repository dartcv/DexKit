# Run on desktop platform

> Starting from version `1.1.0`, DexKit supports running on desktop platforms without
> the need for packaging as an APK for testing on Android.

## Install environment

The native core of DexKit is written in Rust, so building it on the desktop requires
[rustup](https://rustup.rs/). Follow the rustup installer's instructions for your platform; the
first build then installs the Rust toolchain pinned in `rust/rust-toolchain.toml`.

The Gradle build also requires JDK 17 and an Android SDK, because the repository contains
Android modules.

::: tip
CMake and Ninja/Make are no longer needed. The C++ core in `Core/` is only built by the
comparison tests in `rust/dexkit-diff`.
:::

## Clone DexKit

```shell
git clone https://github.com/LuckyPray/DexKit.git
```

## To begin using

Execute the submodule `:main` to perform testing.

```shell
gradle :main:run
```
