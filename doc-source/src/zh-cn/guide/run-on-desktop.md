# 在桌面平台运行

> 从 `1.1.0` 开始，`DexKit` 支持桌面平台运行，无需打包成 apk 在 Android 进行测试工作。

## 安装环境

DexKit 的底层核心使用 Rust 实现，因此在桌面平台构建需要安装 [rustup](https://rustup.rs/)。
请按照 rustup 安装程序针对您所用平台的说明进行安装，首次构建时会自动安装 `rust/rust-toolchain.toml`
中指定的 Rust 工具链。

由于仓库中包含 Android 模块，Gradle 构建还需要 JDK 17 以及 Android SDK。

::: tip
不再需要 CMake 以及 ninja/make。`Core/` 中的 C++ 核心只由 `rust/dexkit-diff` 中的对比测试构建。
:::

## 克隆 DexKit

```shell
git clone https://github.com/LuckyPray/DexKit.git
```

## 开始使用

执行子模块 `:main` 即可进行测试。

```shell
gradle :main:run
```
