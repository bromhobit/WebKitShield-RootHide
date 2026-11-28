# WebKitShield v0.2 (Dopamine 3 RootHide — iOS 18.5 / A13)

Ультракомпактный защитный твик с точечным бэкпортом исправлений WebKit / JavaScriptCore / ANGLE для **iPhone 11 Pro (A13, `arm64e`)**, **iOS 18.5**, **Dopamine 3 RootHide** (с активацией джейлбрейка через **`kkearsword`** / ClearSword).

---

## Архитектура v0.2

Твик состоит из двух уровней без фоновых демонов, файлового I/O в песочнице и патчей ядра:

1. **Rust `#![no_std]`-ядро (`crates/shield-core`)** — собирается в минимальную статическую библиотеку `libshield_core.a` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`):
   - `lib.rs` — C FFI-контракт (`tweak/include/shield_core.h`), архитектурный `#[panic_handler]` (`brk #0x1` на `aarch64`, `ud2` на `x86_64`, `compiler_fence` fallback).
   - `angle_guard.rs` — полностью **stateless** оценка загрузок текстур для защиты от **CVE-2025-14174** (`evaluate_angle_upload`).
   - `pattern.rs` — масочный сканер ARM64-инструкций для `__TEXT,__text` (`find_arm64_pattern_with_hint`) с быстрым путём **O(1)** по `expected_rva` и ускорением перебора по якорь-слову (anchor word).
   - `jsc_guard.rs` — строгий whitelist XPC/ExtensionKit-процессов WebKit (`com.apple.WebKit.WebContent`, `com.apple.WebKit.WebContent.CaptivePortal`, `com.apple.WebKit.GPU`, `com.apple.WebKit.Networking`) и битовая маска активных патчей (`ShieldPatchBit`).
2. **C++20 / Obj-C++20 прослойка (`tweak/`)** и утилиты (`tools/`, `tests/`):
   - `tweak/include/pac_helpers.h` — динамическое разрешение `EKHookFunction` / `MSHookFunction` через `dlsym(RTLD_DEFAULT, ...)` и `SHIELD_STRIP_CODE_PTR` для дедупликации алиасов символов без единого гаджета подписи PAC.
   - `tweak/src/DyldResolver.mm` — O(1) фильтрация загружаемых образов через `dladdr(mh, &info)` и поиск секции `__TEXT,__text`.
   - `tweak/src/HookANGLE.mm` — защита всех 8 точек входа 2D/3D/`*RobustANGLE` в `libANGLE-shared.dylib` **без перехвата `glPixelStorei`**.
   - `tweak/src/HookJSC.mm` — немедленная защита от **CVE-2025-43529** через pre-`permanentlyFreeze()` FTL-guard в `JSC::Options::initialize()` плюс движок точечных DSC-сигнатур (`tweak/include/offsets_ios18_5_a13.h`).
   - `tweak/src/Tweak.mm` — инициализация по роли процесса и диагностика в системный `os_log` (`com.shield.webkit` / `roothide`).

---

## 6 ключевых оптимизаций v0.2 по сравнению с v0.1

| # | Оптимизация v0.2 | Что было в v0.1 | Что улучшено в v0.2 |
|---|---|---|---|
| 1 | **`#![cfg_attr(not(test), no_std)]` Rust-ядро** | Полный `libstd` с `gimli`, `addr2line`, `miniz_oxide`, `unwind` (~23 МБ в `.a`) | Чистый `no_std` (`brk #0x1` / `ud2` panic handler), ноль `std`/`alloc`/`unwind`-объектов, минимальный `.text` после `-Wl,-dead_strip` |
| 2 | **Stateless CVE-2025-14174 + все 8 ANGLE-функций** | Таблица на 64 потока, перехват `glPixelStorei`, хуки только на 3D без `*RobustANGLE` и 2D | Полное удаление `hooked_glPixelStorei` и таблицы состояний (закрыт байпас `GL_UNPACK_IMAGE_HEIGHT = -1` и рассинхрон `eglMakeCurrent`); хуки на **все 8** 2D/3D/`*RobustANGLE` функций с чтением реального состояния через `orig_glGetIntegerv` и `_Thread_local`-защитой от реентерабельности |
| 3 | **Работающая «из коробки» защита от CVE-2025-43529 (FTL Guard)** | Без заполненных DSC-сигнатур `HookJSC.mm` ничего не патчил | При `verified = 0` автоматически отключается **только FTL JIT** (`--useFTLJIT=false`) внутри `JSC::Options::initialize()` строго **до** `JSC::Config::permanentlyFreeze()`. **LLInt + Baseline JIT + DFG JIT + WebAssembly JIT полностью сохраняются** |
| 4 | **O(1) RVA-подсказка + anchor-word сканер + Mach-O парсер** | Линейный проход по всем 25 МБ бинаря; `extract_dsc_offsets.py` не парсил Mach-O | Проверка `expected_rva` за **O(1)**; при промахе — сканирование с выбором самого редкого не-прологового anchor-слова (пропуск `PACIBSP`/`NOP`). `extract_dsc_offsets.py` парсит `MH_MAGIC_64`/`LC_SEGMENT_64` (`__TEXT,__text`) и маскирует все 7 PC-relative классов инструкций |
| 5 | **Нулевые PAC-signing гаджеты и изоляция RootHide** | Локальный вызов `ptrauth_sign_unauthenticated` в заголовке | `ptrauth_sign_unauthenticated` полностью удалён; `SHIELD_STRIP_CODE_PTR` используется только для сравнения адресов `GL_*` / `gl*`; пути `/var/jb` не используются вообще |
| 6 | **O(1) фильтрация dyld-событий без шторма и дедлоков** | Потенциальные циклы `_dyld_image_count()` и `dlopen` в колбэках загрузки | `on_dyld_image_added` фильтрует образы за **O(1)** через `dladdr(mh, &info)` и никогда не вызывает `dlopen()` внутри `_dyld_register_func_for_add_image` |

---

## Подробное сравнение с `EolnMsuk/AntiDarkSword`

| Критерий | `EolnMsuk/AntiDarkSword` | `WebKitShield v0.2` |
|---|---|---|
| **Стратегия защиты** | Глобальное урезание функциональности (отключение JIT, WebGL, WebRTC и т.д.) | **Точечный backport** конкретных уязвимостей (`CVE-2025-14174`, `CVE-2025-43529`, каркас `CVE-2025-31277`) |
| **JavaScript JIT / Wasm** | Сильно замедляет JS и ломает веб-приложения | **Сохраняются LLInt, Baseline JIT, DFG JIT и Wasm JIT** (из коробки отключается только FTL до заполнения DSC-сигнатур; с DSC-сигнатурой сохраняется и FTL) |
| **WebGL / ANGLE** | Отключает WebGL или снижает совместимость | **WebGL полностью работает**, исправляется только некорректный размер staging-буфера Metal при `0 < GL_UNPACK_IMAGE_HEIGHT < height` |
| **Цель инъекции (`plist`)** | Затрагивает пользовательские процессы / приложения | **Только ExtensionKit/XPC-сервисы WebKit**: `com.apple.WebKit.WebContent`, `com.apple.WebKit.WebContent.CaptivePortal`, `com.apple.WebKit.GPU`, `com.apple.WebKit.Networking` |
| **RootHide blacklist (Telegram, банки)** | При исключении приложения защита в его браузере может не работать или конфликтовать | **Telegram и банковские приложения остаются в blacklist RootHide**, а XPC-процессы `WKWebView` защищаются отдельно |
| **Активация ядра (`kkearsword`)** | Не вмешивается в эксплойт ядра | **Не вмешивается в ядро и не мешает повторной активации Dopamine 3 через `kkearsword`** |
| **Размер и накладные расходы** | — | `#![no_std]` staticlib + zero `glPixelStorei` hook + O(1) `dladdr` / O(1) RVA check |

---

## Почему `kkearsword` (Dopamine 3) и RootHide blacklist остаются полностью нетронутыми

1. **Изоляция пользовательских приложений и банков (RootHide blacklist):**
   - `WebKitShield.plist` ограничивает инъекцию **исключительно** системными ExtensionKit/XPC-сервисами WebKit (`com.apple.WebKit.WebContent`, `com.apple.WebKit.WebContent.CaptivePortal`, `com.apple.WebKit.GPU`, `com.apple.WebKit.Networking`). Ни `Telegram`, ни `MobileSafari`, ни банковские приложения, ни `Sileo` в фильтр не включены.
   - Даже если твик будет принудительно загружен в сторонний процесс, `shield_init_for_process()` в `crates/shield-core/src/jsc_guard.rs` проверяет имя процесса строгим prefix-правилом (`com.apple.WebKit.WebContent`, `com.apple.WebKit.WebContent.CaptivePortal`, `com.apple.WebKit.GPU`, `com.apple.WebKit.Networking`) и при несовпадении возвращает `SHIELD_PROC_UNKNOWN (0)`, после чего `webkit_shield_ctor` немедленно завершается **до** установки каких-либо хуков и **без** обращения к файловой системе.
   - В iOS `WKWebView` (в том числе встроенный браузер внутри Telegram) рендерит страницы и запускает JS/WebGL в отдельных XPC-процессах `com.apple.WebKit.WebContent` и `com.apple.WebKit.GPU`. Поэтому Telegram остаётся полностью скрытым в blacklist RootHide, но ссылки внутри него защищены.
2. **Совместимость с `kkearsword` / Dopamine 3 RootHide:**
   - Твик не содержит ядерных хуков, не модифицирует `launchd`/AMFI/dyld-кэш на диске, не использует жёстко зашитые пути `/var/jb` (`dlsym(RTLD_DEFAULT, ...)` находит `EKHookFunction`/`MSHookFunction` динамически внутри рандомизированного `jbroot`), поэтому повторная активация джейлбрейка через `kkearsword` работает без конфликтов.

---

## Как работают защиты «из коробки»

### 1. CVE-2025-14174 — ANGLE Metal Backend (`HookANGLE.mm` + `angle_guard.rs`)

- **Причина уязвимости (ANGLE commit `95a32cb`):** при загрузке текстур через Metal (`TextureMtl::setPerSliceSubImage`) ANGLE вычислял размер staging-буфера из `GL_UNPACK_IMAGE_HEIGHT`, а не из фактической высоты `height`. Если задать `0 < GL_UNPACK_IMAGE_HEIGHT < height`, буфер выделялся меньше нужного размера, что приводило к heap OOB write.
- **Почему в v0.2 нет хука `glPixelStorei`:** в v0.1 теневая таблица ломалась при `glPixelStorei(GL_UNPACK_IMAGE_HEIGHT, -1)` (или смене контекста через `eglMakeCurrent`) и замедляла каждый вызов `glPixelStorei`. В v0.2 `orig_glPixelStorei` и `orig_glGetIntegerv` только разрешаются (без хука!).
- **Полное покрытие 8 точек входа в `libANGLE-shared.dylib`:**
  1. `GL_TexImage2D` / `glTexImage2D` (`depth = 1`, `is_robust = false`)
  2. `GL_TexSubImage2D` / `glTexSubImage2D` (`depth = 1`, `is_robust = false`)
  3. `GL_TexImage3D` / `glTexImage3D` (`depth = depth`, `is_robust = false`)
  4. `GL_TexSubImage3D` / `glTexSubImage3D` (`depth = depth`, `is_robust = false`)
  5. `GL_TexImage2DRobustANGLE` / `glTexImage2DRobustANGLE` (`depth = 1`, `is_robust = true`)
  6. `GL_TexSubImage2DRobustANGLE` / `glTexSubImage2DRobustANGLE` (`depth = 1`, `is_robust = true`)
  7. `GL_TexImage3DRobustANGLE` / `glTexImage3DRobustANGLE` (`depth = depth`, `is_robust = true`)
  8. `GL_TexSubImage3DRobustANGLE` / `glTexSubImage3DRobustANGLE` (`depth = depth`, `is_robust = true`)
- **Анти-дублирование и реентерабельность:** адреса `GL_*` и `gl*` сравниваются через `SHIELD_STRIP_CODE_PTR`; если это алиасы одного кода, ставится один хук. `_Thread_local bool tls_in_angle_guard` гарантирует защиту от повторного входа при внутреннем форвардинге `gl* -> GL_*` и сбрасывается на всех путях возврата.
- **Логика `shield_angle_evaluate_upload`:**
  - `width < 0 || height < 0 || depth < 0` → `SHIELD_ANGLE_REJECT_INVALID_VALUE` (загрузка блокируется, ошибка пишется в `os_log_fault`).
  - `!has_pixels` (ни `pixels != NULL`, ни привязанного PBO `0x88EF`) или любое измерение `== 0` → `SHIELD_ANGLE_ALLOW`.
  - При `0 < actual_unpack_image_height < height` (узнаём реальное значение контекста через `orig_glGetIntegerv(0x806Eu, ...)`):
    - `depth == 1` → `SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT`: временно ставим `GL_UNPACK_IMAGE_HEIGHT = 0`, вызываем оригинал, восстанавливаем сохранённое значение.
    - `depth > 1 && is_robust` → `SHIELD_ANGLE_CLAMP_UNPACK_IMG_HEIGHT`: временно ставим `GL_UNPACK_IMAGE_HEIGHT = height` (безопасно, так как `*RobustANGLE` уже проверяет `bufSize >= depth * height * rowPitch`).
    - `depth > 1 && !is_robust` → `SHIELD_ANGLE_REJECT_INVALID_VALUE`: блокировка (защищает сразу от heap OOB write в Metal и OOB read из буфера клиента при подмене `GL_UNPACK_IMAGE_HEIGHT < height`).

### 2. CVE-2025-43529 — JavaScriptCore (`HookJSC.mm` + `pattern.rs`)

- **Двухуровневая защита:**
  1. **По умолчанию (из коробки, `verified = 0`):** уязвимость (`Phi`/`Upsilon` escape UAF в `performGlobalStoreBarrierInsertion`) существует **только в FTL SSA pipeline** (`performSSAConversion`).
     - `JSC::Config::permanentlyFreeze()` переводит `g_jscConfig` в read-only (`mprotect(PROT_READ)`), поэтому вызов `JSC::Options::setOptions()` *после* старта VM вызывает `EXC_BAD_ACCESS`.
     - В `HookJSC.mm` выставляется `setenv("JSC_useFTLJIT", "false", 1)` и перехватывается экспортируемый символ `_ZN3JSC7Options10initializeEv` (`JSC::Options::initialize()`). Внутри обёртки вызывается оригинал `initialize()`, а сразу за ним (однократно под `atomic_bool`) — `_ZN3JSC7Options10setOptionsEPKc("--useFTLJIT=false")` строго **до** `permanentlyFreeze()`.
     - Итог: уязвимый FTL-компилятор отключён, но **LLInt, Baseline JIT, DFG JIT и WebAssembly JIT остаются активными**, а в маске взводится `SHIELD_PATCH_CVE_2025_43529_FTL_GUARD`.
  2. **Опциональный DSC-патч (при желании сохранить и FTL JIT):** если заполнить проверенные сигнатуры в `tweak/include/offsets_ios18_5_a13.h` (`verified = 1`), `HookJSC.mm` ищет адрес в `__TEXT,__text` через `shield_find_arm64_pattern_with_hint` (O(1) по `expected_rva` с anchor-fallback) и ставит `SHIELD_DSC_PATCH_WRAPPER` или `SHIELD_DSC_PATCH_FORCE_RET_TRUE`, активируя `SHIELD_PATCH_CVE_2025_43529_JSC_DSC` / `SHIELD_PATCH_CVE_2025_31277_WEBKIT`.

---

## Сборка, тесты и извлечение сигнатур DSC

### Автоматические проверки (Linux / macOS)

```bash
# 1. Модульные тесты Rust no_std-ядра (17 тестов)
cargo test --manifest-path crates/shield-core/Cargo.toml

# 2. Release-сборка staticlib без libstd/unwind и проверка объектных файлов
cargo build --release --manifest-path crates/shield-core/Cargo.toml
ar t crates/shield-core/target/release/libshield_core.a

# 3. Standalone C11 + Rust FFI интеграционный тест
clang -std=c11 -O2 -Wall -Wextra -Werror -Itweak/include \
  tests/ffi_integration_test.c \
  crates/shield-core/target/release/libshield_core.a \
  -Wl,--gc-sections -o /tmp/webkit_shield_ffi_test && /tmp/webkit_shield_ffi_test

# 4. Self-test парсера 64-bit Mach-O и ARM64-масок + проверка синтаксиса скрипта сборки
python3 tools/extract_dsc_offsets.py --selftest
bash -n tools/build_roothide.sh
```

### Сборка универсального `.deb` (`arm64` + `arm64e`) под RootHide

Требуются [Theos от RootHide](https://github.com/roothide/theos) и Rust `nightly` с `rust-src`:

```bash
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
export THEOS=~/theos
chmod +x tools/build_roothide.sh
./tools/build_roothide.sh
```

Готовый пакет `com.shield.webkit.roothide` версии `0.2.0` появится в `./packages/` — устанавливается через Sileo.

### Опциональное заполнение точных DSC-сигнатур для iOS 18.5 (A13)

1. Извлеките `JavaScriptCore` из `dyld_shared_cache_arm64e` прошивки iOS 18.5 (`iPhone12,3` / iPhone 11 Pro) через `ipsw dyld extract`.
2. Найдите адрес целевой функции в IDA / Ghidra / Binary Ninja (файловый `--offset`, image-relative `--rva`, полный `--va` или секционный `--text-rva`).
3. Сгенерируйте готовый C-инициализатор `ShieldDscSignature` с вычисленным `.expected_rva` и проверкой уникальности по `__TEXT,__text`:

```bash
python3 tools/extract_dsc_offsets.py \
  --binary ./JavaScriptCore_ios18_5_arm64e \
  --offset 0x<FILE_OFFSET> \
  --words 8 \
  --cve CVE-2025-43529 \
  --patch-kind wrapper
```

4. Вставьте сгенерированную структуру в `tweak/include/offsets_ios18_5_a13.h` (уже с `.verified = 1`) и пересоберите `.deb`.

---

## Проверка на устройстве

Подключите iPhone по USB или откройте системный журнал и отфильтруйте `com.shield.webkit`:

```bash
idevicesyslog | grep -iE "WebKitShield|com\.shield\.webkit|CVE-2025-"
```

1. **Safari (WebGL + JS):** откройте любой WebGL/JS-бенчмарк (например, WebGL Aquarium / JetStream). В логах процессов `com.apple.WebKit.WebContent` и `com.apple.WebKit.GPU` должны появиться:
   - `Loaded in com.apple.WebKit.WebContent ... WebKitShield v0.2`
   - `[CVE-2025-14174] Active: ANGLE Metal guard hooked ... (2D+3D+RobustANGLE, zero glPixelStorei hook)`
   - `[CVE-2025-43529] Active: pre-permanentlyFreeze FTL guard armed (Baseline+DFG+Wasm JIT preserved)`
   - `[CVE-2025-43529] FTL guard applied inside JSC::Options::initialize (ok=1; Baseline+DFG+Wasm JIT enabled)`
   - `Init complete ... active_patch_mask=0x3 (SHIELD_PATCH_CVE_2025_14174_ANGLE=1, SHIELD_PATCH_CVE_2025_43529_FTL_GUARD=1, ...)`
2. **Telegram (остаётся в blacklist RootHide):** откройте любую ссылку во встроенном браузере `WKWebView` внутри Telegram. Сам процесс `Telegram` **не** должен появляться в логах твика, тогда как его дочерние `com.apple.WebKit.WebContent` и `com.apple.WebKit.GPU` получат полную защиту WebKitShield.
3. **Проверка `kkearsword`:** перезагрузите устройство и заново активируйте Dopamine 3 через `kkearsword` — твик не затрагивает ядро и не мешает активации.
