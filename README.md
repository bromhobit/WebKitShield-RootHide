# WebKitShield v0.3.1 (Dopamine 3 RootHide — iOS 18.5 / A13)

Компактный защитный твик с точечным бэкпортом браузерных исправлений WebKit / JavaScriptCore / ANGLE для **iPhone 11 Pro (`arm64e`)**, **iOS 18.5 (`22F76`)**, **Dopamine 3 RootHide** (с активацией джейлбрейка через **ClearSword**).

---

## Что активно работает «из коробки» (v0.3.1)

| CVE / Компонент | Источник в WebKit / ANGLE | Механизм защиты в WebKitShield v0.3.1 | Влияние на функции браузера |
|---|---|---|---|
| **CVE-2025-14174** (`libANGLE-shared.dylib`, Metal) | [ANGLE `95a32cb`](https://github.com/google/angle/commit/95a32cb) (`TextureMtl::setPerSliceSubImage`) + [ANGLE `0be1fe5a48`](https://github.com/google/angle/commit/0be1fe5a48) (`Avoid SKIP_IMAGES, IMAGE_HEIGHT with TexImage2D`) | Перехват **всех 8** 2D/3D/`*RobustANGLE` функций загрузки текстур **без перехвата `glPixelStorei`**, с проверкой готовности всех вспомогательных символов (`GL_GetString`, `GL_GetIntegerv`, `GL_PixelStorei`). Для `OpenGL ES 3.x` / WebGL 2: для 2D-команд **любые** ненулевые `GL_UNPACK_IMAGE_HEIGHT` (`0x806E`, даже `> height`) и `GL_UNPACK_SKIP_IMAGES` (`0x806D`) временно сбрасываются в `0` и восстанавливаются после вызова; для 3D-команд (явный `is_3d_cmd`, даже при `depth == 1`) небезопасная короткая высота `0 < image_height < height` отклоняется без мутации GL; при недоступном состоянии (`< 0`) срабатывает fail-closed | **WebGL 1 и WebGL 2 полностью работают** (включая `PBO` + `DEPTH_COMPONENT32F`); контексты ES 2.0 / WebGL 1 пропускаются по `GL_VERSION` без порчи `glGetError()`, а ошибки `width/height/depth <= 0` пробрасываются в ANGLE штатно |
| **CVE-2025-43529** (`JavaScriptCore` FTL SSA) | [WebKit `b21a503`](https://github.com/WebKit/WebKit/commit/b21a503b579a8ab14c839f82cc77176e507352e5) + `DFGPlan.cpp` (`performGlobalStoreBarrierInsertion` вызывается **только** в FTL) | Хук экспортируемого `_ZN3JSC7Options10initializeEv` + `_ZN3JSC7Options10setOptionsEPKc("--useFTLJIT=false")` строго **до** `JSC::Config::permanentlyFreeze()` | **LLInt + Baseline JIT + DFG JIT + WebAssembly JIT сохраняются**; отключается только FTL |
| **CVE-2025-31277** (`JavaScriptCore` RegExp / `haveABadTime`) | [WebKit `716536ce`](https://github.com/WebKit/WebKit/commit/716536ce98d6f8d40c44abed667b6a1970023e17) (Bug 291745, [бюллетень Apple iOS 18.6](https://support.apple.com/en-ke/124147)) | Поскольку LTO встраивает обёртку конструктора `YarrPattern`, из экспортируемого `YarrPatternC1` за **O(1)** декодируется единственный `BL`-вызов `JSC::Yarr::YarrPattern::compile(WTF::StringView)` с проверками `dladdr` (внутри `JavaScriptCore`), `PACIBSP` и инвариантов флагов/длин (`shield_should_clear_yarr_global_atom`). Для глобальных regex (`Flags::Global`) очищает `m_atom` (`+0x88`) с безопасным `WTF::StringImpl::destroy` (пропуская статические строки с битом `0x1`) и сбрасывает `SpecificPattern::Atom` в `None`, закрывая `tryCreateContiguousArrayWithPattern()` во всех путях (`matchGlobal`, `SubstringGlobalAtomCache`, DFG, `RegExp.prototype.compile`, `<iframe>`, Web Worker) | **Yarr JIT полностью сохранён**, не-глобальные regex не затрагиваются, `String.prototype.match(/.../g)` после `haveABadTime` создаёт безопасный массив `ArrayWithSlowPutArrayStorage` (`0x0d`) |

---

## Архитектура и изоляция RootHide

1. **Rust `#![cfg_attr(not(test), no_std)]` ядро (`crates/shield-core`)** — собирается в `libshield_core.a` (`opt-level = "z"`, `lto = true`, `panic = "abort"`, архитектурный `#[panic_handler]` `brk #0x1` / `ud2`) и связывается через C FFI (`tweak/include/shield_core.h`):
   - `jsc_guard.rs` — точная классификация процессов, строгий допуск системы `iOS 18.5.0` (сборка `22F76`), инварианты `should_clear_yarr_global_atom` и экспортируемая структура `SHIELD_TELEMETRY` (`magic`, `active_patches`, `process_role`, `angle_hits`, `regexp_atom_clears`).
   - `angle_guard.rs` — stateless-политика CVE-2025-14174 (`95a32cb` + `0be1fe5a48`), проверка префикса `OpenGL ES 3.`, сохранение стандартных ошибок OpenGL при `width/height/depth <= 0` и fail-closed при недоступном состоянии.
   - `pattern.rs` — масочный сканер ARM64 `__TEXT,__text` (для опциональных DSC-сигнатур в `tweak/include/offsets_ios18_5_a13.h`; подсказка `expected_rva` не обходит проверку уникальности при `require_unique = true`).
2. **Целевая инъекция без нарушения RootHide blacklist (`WebKitShield.plist` + `Tweak.mm`):**
   - Твик загружается **только** в `com.apple.WebKit.WebContent`, `com.apple.WebKit.WebContent.CaptivePortal` и `com.apple.WebKit.GPU` (без `com.apple.WebKit.Networking`).
   - Обычные приложения (`Telegram`, `MobileSafari`, банковские/государственные клиенты, `Sileo`) не входят в фильтр; если dylib окажется в постороннем процессе, `shield_init_for_process()` сразу завершит работу без хуков.
   - Встроенный браузер `WKWebView` / Mini Apps внутри Telegram исполняют JS и WebGL в отдельных XPC-сервисах `WebContent`/`GPU`, поэтому **Telegram остаётся в blacklist RootHide**, а его веб-контент защищён.
   - Совместимо с повторной активацией Dopamine 3 через **ClearSword**: ноль ядерных хуков, ноль жёстких путей `/var/jb`, динамическое разрешение ElleKit/Substrate через `dlsym`.

---

## Проверка на реальном iPhone 11 Pro (iOS 18.5 `22F76`, v0.3.1)

Результаты прогона `tests/ios_device_verify.mm` и расширенного живого стенда в `MobileSafari`:

- **Опции JSC и JIT:** `JSC_dumpOptions=1` вывел `useFTLJIT=false (default: true)`; цикл 5M итераций выполнен за `59.26 ms` (Baseline + DFG JIT работают), 15k итераций store-barrier/GC проверки для CVE-2025-43529 — за `12.37 ms`.
- **CVE-2025-31277 (`haveABadTime` + `indexingType` в `JSCell` до sparse-записи `[41530]`):**
  - `'size'.match(/e/g)` → `0x0d` (`ArrayWithSlowPutArrayStorage`) вместо уязвимого `0x09`
  - `/k/g` после `.test('kk')` + `.match(r)` → `0x0d`
  - rope-подстрока `('0123456789' + 'size').slice(10).match(/e/g)` → `0x0d`
  - `new RegExp('m', 'g')` + `.exec('mm')` + `.match(r)` → `0x0d`
  - Не-глобальный `'size'.match(/e/)` не увеличил счётчик `regexp_atom_clears` (`0 -> 6`, после `/e/` осталось `6`).
- **Расширенный живой тест в `MobileSafari` (`95a32cb` + `0be1fe5a48` + `iframe` + Web Worker):**
  - WebGL 1 `texImage2D`: `gl1Err === 0`
  - WebGL 2 `D32FSaturateDepth` (`PIXEL_UNPACK_BUFFER` + `DEPTH_COMPONENT32F`, `UNPACK_IMAGE_HEIGHT=128`): `gl2ErrD32F === 0`, `unpackAfterD32F === 128`
  - WebGL 2 2D `UNPACK_IMAGE_HEIGHT=4096 > height` + `UNPACK_SKIP_IMAGES=10`: `gl2ErrLarge === 0`, `unpackAfterLarge === 4096`, `skipAfterLarge === 10`
  - WebGL 2 3D (`depth=1` и `depth=2`) при `UNPACK_IMAGE_HEIGHT=1`: `gl2Err3dD1 === 0`, `gl2Err3dD2 === 0`
  - Главное окно (`RegExp.prototype.compile` включительно), `<iframe>` и Web `Worker` после `haveABadTime()`: `mainReOk === true`, `iframeOk === true`, `workerOk === true`, `workerJitSum === 700000`
  - Телеметрия живых процессов (`--inspect-pid` через `vm_read_overwrite`):
    - `com.apple.WebKit.WebContent`: `WebKitShield_loaded=YES`, `magic=0x574b534800030000`, `mask=0xb`, `regexp_atom_clears=8`
    - `com.apple.WebKit.GPU`: `WebKitShield_loaded=YES`, `magic=0x574b534800030000`, `mask=0x1`, `angle_hits=4`
    - `MobileSafari`: `WebKitShield_loaded=NO`
    - `--inproc` как `Telegram`: `ISOLATION_PASS (mask=0x0)`
  - Новых отчётов в `CrashReporter` нет.

---

## Сравнение с `EolnMsuk/AntiDarkSword`

| Критерий | `EolnMsuk/AntiDarkSword` | `WebKitShield v0.3.1` |
|---|---|---|
| **Стратегия** | Глобальное отключение JIT, WebGL и смежных подсистем | Точечная защита по **CVE-2025-14174**, **CVE-2025-43529** и **CVE-2025-31277** |
| **JS / Wasm производительность** | Сильная деградация (JIT отключён) | Сохраняются LLInt, Baseline JIT, DFG JIT, Wasm JIT и Yarr JIT (отключается только FTL) |
| **WebGL 1 / WebGL 2** | Отключение WebGL | WebGL 1 и WebGL 2 активны; защищены все 8 точек входа 2D/3D/`*RobustANGLE` (включая PBO + D32F и `UNPACK_SKIP_IMAGES`) |
| **Изоляция пользовательских приложений** | Общий фильтр шире | Строго WebKit `WebContent` / `CaptivePortal` / `GPU` на iOS `18.5.0` (`22F76`) |
| **Телеметрия и самопроверка** | Нет | Экспортируемая таблица `SHIELD_TELEMETRY` + встроенный верификатор `ios_device_verify` |

---

## Сборка и локальные проверки (Linux / macOS)

```bash
# 1. Self-test парсера 64-bit Mach-O и ARM64-масок
python3 tools/extract_dsc_offsets.py --selftest

# 2. Модульные тесты Rust no_std-ядра (16 тестов)
cargo test --manifest-path crates/shield-core/Cargo.toml

# 3. Release-сборка staticlib + standalone C11 FFI-тест
cargo build --release --manifest-path crates/shield-core/Cargo.toml
clang -std=c11 -O2 -Wall -Wextra -Werror -Itweak/include \
  tests/ffi_integration_test.c \
  crates/shield-core/target/release/libshield_core.a \
  -Wl,--gc-sections -o /tmp/webkit_shield_ffi_test && /tmp/webkit_shield_ffi_test

# 4. Сборка универсального RootHide .deb (arm64 + arm64e PAC00)
export THEOS=~/theos
./tools/build_roothide.sh
```

Ожидаемая маска патчей в логах `com.apple.WebKit.WebContent`:
`active_patch_mask=0xb (SHIELD_PATCH_CVE_2025_14174_ANGLE=1, SHIELD_PATCH_CVE_2025_43529_FTL_GUARD=1, SHIELD_PATCH_CVE_2025_43529_JSC_DSC=0, SHIELD_PATCH_CVE_2025_31277_WEBKIT=1)`.

---

## Ограничения и модель угроз

- **Точный охват браузерного этапа:** WebKitShield закрывает три конкретные уязвимости на iOS `18.5` (`22F76`) — `CVE-2025-14174` (ANGLE Metal), `CVE-2025-43529` (FTL JIT) и `CVE-2025-31277` (RegExp global-atom fast path). Твик не закрывает другие ошибки WebKit/WebCore, исправленные в iOS 18.6+, и для неизвестных уязвимостей браузера не заменяет Lockdown Mode или обновление ОС при высокой модели угроз.
- **Консервативная политика для 3D-текстур:** для 3D-загрузок (включая `*RobustANGLE` и `depth == 1`) при `0 < GL_UNPACK_IMAGE_HEIGHT < height` вызов отклоняется без мутации состояния GL; для 2D ненулевые `GL_UNPACK_IMAGE_HEIGHT` и `GL_UNPACK_SKIP_IMAGES` временно сбрасываются в `0` и восстанавливаются.
- **Границы системы (RootHide / ClearSword):** твик намеренно не модифицирует `dyld` (`CVE-2026-20700`) и ядро XNU (`CVE-2025-43510`, `CVE-2025-43520`), чтобы не нарушить повторную активацию Dopamine 3 RootHide через ClearSword.
