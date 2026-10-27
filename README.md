# il2cpp-ida-importer-plugin

Native C++ IDA Pro plugin that applies Il2CppInspector(Redux)-style `il2cpp.json` and
`il2cpp.h` metadata to a database. It is a port of the generated `IDA.py` script
(`.refs/IDA.py` + `shared_base.py`), built to run in minutes instead of hours on large games.

## What it does

The same steps as the Python script, in the same order:

1. Disables auto-analysis, unloads conflicting type libraries, sets GCC3 demangling.
2. Imports `il2cpp.h` with IDAClang (or IDA's built-in C parser).
3. Creates function boundaries (skipped when `.pdata` exists, as in the script).
4. Names, types and comments every method definition and constructed generic method, and
   puts each function into a folder named after its group.
5. Custom attribute generators, Method.Invoke thunks, IL2CPP API functions.
6. String literals via a `.fake_strings` segment.
7. TypeInfo / TypeRef / MethodInfo / FieldInfo / FieldRva pointers, type/function/array metadata.

## Why it's fast

Measured on Genshin 7.1.50 (1.29M methods, 1.18M function addresses, 754MB JSON, 584MB header):
the Python script takes hours; this plugin takes **21 minutes end to end** (5.6 min IDAClang
header import, the same parser the script uses, plus 15.3 min applying metadata), 6.7GB peak RSS.

- **JSON**: simdjson, ~1.5s for the whole file.
- **Function types**: the script calls IDA's C parser once per method. Here the regular
  `ret name(type arg, ...)` declarations are parsed by a small hand-written parser and the
  `tinfo_t` is assembled directly, with named types resolved once and cached. Anything
  unusual falls back to IDA's parser. `--validate N` cross-checks the fast path
  byte-for-byte against IDA's parser (0 mismatches on the full data set).
- **Prototypes are stored, not re-applied**: for existing functions the type is stored
  with `set_tinfo` and marked definite, skipping `apply_tinfo`'s per-function frame
  rebuild. Addresses without a function still go through `apply_tinfo`, which creates it.
- **Duplicate writes**: shared generic code hits one address thousands of times; only the
  write that survives in the script is performed.
- **String literals**: string bytes go in with one `put_bytes`, and pointer slots are
  patched in a few large writes instead of one `put_qword` each.
- **Folders**: functions are moved before naming/typing (so later operations work on small
  folders) using rank cursors from highest to lowest, which avoids IDA's linear lookups.

Remaining time is mostly IDA itself: creating the ~240K functions that have no `.pdata`
entry (leaf functions), and the header import.

## Differences from the Python script

- **Folder limit**: IDA's function tree holds at most 65,535 folders. Large games need more
  (7.1.50 needs ~127K). Folders are created breadth-first, so only the deepest (class-level)
  folders are dropped, and their functions go into the nearest existing parent folder. The
  script silently fails for every folder past the limit.
- **Array metadata is non-destructive**: the script defines `g_MetadataUsageTable_*` arrays
  last, over the TypeInfo/MethodInfo/field slots it just named, and that deletes ~300K names.
  Here an array whose range already holds named or defined items keeps only its head
  name/type (logged as `array_skipped`).
- **Function folders for shared code**: when several methods share an address, the function
  goes into the folder of the last method (the one whose name it keeps).

## Requirements

- IDA Pro 9.3+ and the matching [IDA SDK](https://github.com/HexRaysSA/ida-sdk)
- CMake 3.20+, Ninja, a C++20 compiler

## Build

```sh
export IDASDK=/path/to/ida-sdk/src     # directory containing include/ and lib/
export IDADIR=/path/to/ida             # optional, runtime path for the headless CLI
cmake --preset release
cmake --build --preset release
cmake --build --preset release --target deploy   # copies to ~/.idapro/plugins
```

Or create a `CMakeUserPresets.json` (git-ignored) that sets `IDASDK`/`IDADIR`, and use `--preset local`.

Override the install location with `-DIDA_PLUGIN_DIR=...`.

## Usage

Open a database and run **Edit → Plugins → IL2CPP Importer** (`Ctrl-Shift-I`). Pick
`il2cpp.json` and `il2cpp.h` (defaults to files next to the database), choose options and
an optional error log, then import.

### Error log

Every failed operation is written as a tab-separated line:

```
category    address       item                                     detail
header      -             il2cpp.h:798802:21 error 'short type-name' is invalid
apply_type  0x159A66100   bool Runtime_SetGC...(void * __this, ...) apply_tinfo failed
set_name    0x145859008   _ZN8TypeInfo...                           set_name failed (current name: ...)
```

Categories: `header` (IDAClang errors/warnings with file:line:col), `parse_signature`,
`parse_type`, `apply_type`, `set_name`, `comment`, `strlit`, `add_func`, `folder`,
`folder_limit`, `array_skipped`.

### Headless CLI

`il2cpp_import_cli` (built when idalib is available) runs the same importer without the UI:

```sh
il2cpp_import_cli YuanShen.exe.i64 --json il2cpp.json --header il2cpp.h \
    --error-log errors.tsv --save
```

Run it without arguments for all options (`--parser`, `--folders`, `--validate`, `--limit`, ...).
