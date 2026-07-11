# Contributing to Aegis

We welcome contributions to the Aegis framework. To maintain our high performance and latency guarantees, please adhere to the following standards.

## 1. Development Principles
* **Zero Runtime Allocation:** Do not call `new`, `delete`, `malloc`, or `free` on the packet processing fast path.
* **No Mutexes on Fast Path:** All thread handovers must use the lock-free SPSC queue implementations.
* **No Virtual Calls / Exceptions:** Keep the hot path clean, allowing compilation optimizations (inlining).
* **Platform Fallbacks:** Keep platform-specific code (e.g. CPU pinning) isolated with preprocessor checks.

## 2. Coding Style
Aegis follows a standard PascalCase for classes, camelCase for methods, and snake_case for variables/members (with trailing underscores for members).
Run `clang-format` before committing code:
```bash
clang-format -i include/*.h src/*.cpp
```

## 3. Pull Request Guidelines
1. **Tests:** All new features must include unit tests under `tests/`.
2. **Benchmark:** Run benchmarks and log performance metrics in the `Optimization Log` if your changes impact the data path.
3. **No Warnings:** Code must compile cleanly with `-Wall -Wextra -Werror -Wpedantic` on GCC/Clang.
