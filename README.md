# mofstore-bof

**Store and retrieve arbitrary binary files inside the WMI CIM repository (`OBJECTS.DATA`) — as a self-contained x64 BOF.**

Instead of dropping a payload/config/tool to disk as `C:\Users\Public\evil.dll` (or keeping a named pipe / registry key that everyone already hunts), `mofstore` compiles a tiny custom CIM class instance whose `Data` field holds your base64 payload inside the Windows Management Instrumentation repository — the same Esent-backed `OBJECTS.DATA` database Windows itself uses every second.

- **Store** uses Microsoft's own signed `mofcomp.exe` to compile a temporary `.mof`, then **deletes the `.mof` immediately**. The bytes persist inside `OBJECTS.DATA`, not in the file.
- **No `#PRAGMA AUTORECOVER` on purpose**: a deleted `.mof` path is *not* registered in WMI's autorecover list (no pointing finger at a non-existent file on disk).
- **Read / List / Clean** are **pure C COM (`IWbemLocator` / `IWbemServices`)**: **no PowerShell, no `mofcomp`, no child process spawned at all** during retrieval or cleanup.
- **Integrity-verified**: every record carries its raw byte size and SHA-256. The Maelstrom wrapper verifies both on read and refuses to write corrupted data.
- **CoffeeLdr friendly**: uses only `BeaconData*` + `BeaconPrintf` and `DLL$Func` imports — no CRT, no `_chkstk_ms`, clean `bof_audit.py` audit (28 imports, ~10 KB object).

---

## Why this is neat

Operator tradecraft usually treats WMI as a remote-exec transport (`Win32_Process.Create`) or an event subscription trigger. `mofstore` treats the CIM repository itself as a **key/value database already present and writable on every Windows host**:

```
Operator machine                         Target Windows host
────────────────                         ───────────────────
mofstore store k1 --file payload.dll
  raw = read(payload.dll)
  sha = SHA256(raw)
  b64 = base64(raw)        ── BOF args ──>  1. C COM: delete stale instance with Id="k1"
                                            2. Write %TEMP%\ms_rec_<rand>.mof
                                               (base64 string -> zero MOF escaping issues)
                                            3. CreateProcess(mofcomp.exe -N:root\cimv2
                                               -class:forceupdate "<mof>") hidden
                                            4. DeleteFile(<mof>)  <-- .mof gone in <1s
                                            Data now lives in OBJECTS.DATA

mofstore read k1 --out back.dll
                           <── MOFCHUNK ──  Pure C COM WQL query on IWbemServices
                                             (zero PowerShell, zero child processes)
  b64decode -> verify size & SHA-256 -> write back.dll
```

Because payloads are stored **base64-encoded inside a MOF string literal**, raw bytes (including NULs, quotes, backslashes, `.sys` PE headers, certificates) never collide with MOF syntax.

Chunked retrieval (`MOFCHUNK <idx>\t<900 bytes>`) plus an explicit `MOFEND <count>` trailer prevents `BeaconPrintf` per-call buffer caps from silently truncating large strings, and lets the Python wrapper reassemble chunks even when C2 delivers them as separate callback outputs.

---

## Repository layout

```
src/mofstore.c        Pure C BOF source (x64, CoffeeLdr / Beacon API)
dist/mofstore.x64.o   Prebuilt BOF object (built with MinGW-w64, audited)
mofstore.py           Maelstrom script wrapper (RegisterCommand / RegisterModule, CTX-aware)
tools/pack_args.py    Standalone argument packer for raw inline-execute / coff_runner testing
Makefile              `make` builds dist/mofstore.x64.o
```

## Build

```bash
# Requires x86_64-w64-mingw32-gcc (mingw-w64)
make
```

Verification of imports after build:

```bash
nm -u dist/mofstore.x64.o
# -> only __imp_Beacon* and __imp_DLL$Func (KERNEL32, OLE32, OLEAUT32). Zero CRT symbols.
```

## Usage — Maelstrom

Load the script into Maelstrom's script engine:

```bash
python3 tools/mop.py script load /path/to/mofstore-bof/mofstore.py
# or use `mofstore.py` via the GUI / API script loader
```

Commands on a target session (x64, requires rights to create classes in the target namespace — typically admin/SYSTEM for `root\cimv2`):

```
mofstore help

# Store from a local file on the operator machine:
mofstore store payload1 --file ./beacon_x64.dll

# Store short text or raw base64:
mofstore store note1 --text "second-stage config goes here"

# List keys stored in the class:
mofstore list

# Read back and verify SHA-256 + size, saving binary to local disk:
mofstore read payload1 --out ./recovered.dll

# Delete a single instance (class and other keys remain):
mofstore clean payload1

# Delete ALL instances AND the CIM class itself (full cleanup):
mofstore clean --all
```

Default namespace and class (both overridable with `--ns` / `--cls`):
- Namespace: `root\cimv2`
- Class: `CIM_VaultRecord` (or any `[A-Za-z_][A-Za-z0-9_]*` name — avoid built-in `Win32_*` names)
- Keys (`<key>`): 1–128 printable ASCII characters, excluding `'` `"` and `\`.

## Usage — standalone BOF (any inline-execute loader)

Pack arguments with `tools/pack_args.py`:

```bash
# Store a local file under key k1:
python3 tools/pack_args.py --cmd store --key k1 --file ./payload.bin -o args_store.bin

# Read key k1 back (prints MOFMETA / MOFCHUNK / MOFEND lines to BeaconPrintf):
python3 tools/pack_args.py --cmd read --key k1 -o args_read.bin

# List / clean:
python3 tools/pack_args.py --cmd list -o args_list.bin
python3 tools/pack_args.py --cmd clean --clean-all -o args_cleanall.bin
```

Run `dist/mofstore.x64.o` entry point `go` with the contents of the `.bin` file (`inline-execute` or an equivalent CoffeeLdr runner).

### Wire format

`pack_mof_args` produces the exact `Packer.getbuffer()` layout expected by `go()`:
`<L inner_len>` followed by:
`int cmd`, `int flags` (`1` = `F_CLEAN_ALL`), `str ns`, `str cls`, `str key`, `str data_b64`, `str sha256_hex`, `int size_bytes`
(strings are `<L len+1>` + UTF-8 + NUL).

## Live verified (tested on real Windows Server, not just compiled)

Tested on **Windows Server 2025 (build 26100.32230, x64)** with Windows Defender running:

| Test | Channel | Result |
|---|---|---|
| Store 6,144 B `os.urandom` binary (NUL bytes) + read back | `coff_runner` (COFF mapped in memory, SYSTEM) | `mofcomp exit code = 0`, **byte-exact match: True**, **SHA-256 match: True** (10 chunks) |
| Store 96 KB `os.urandom` binary (131,072-char single-line base64 MOF literal) + read back | `coff_runner` | **byte-exact match: True**, **SHA-256 match: True** (146 chunks) |
| Two different keys in same class with `-class:forceupdate` | `coff_runner` | Both keys present after second store; `list` reports `MOFLISTEND ... 2` |
| Store 49,152 B (48 KB) random binary via Maelstrom `mofstore.py` | **Live Maelstrom C2 session (`InlineExecute` CoffeeLdr, SYSTEM)** | Task state `done`, `mofcomp exit code = 0`, `list` found key |
| Read 48 KB via `mofstore read ... --out` on live C2 | **Live Maelstrom C2 session** | 73 `MOFCHUNK` records delivered across 76 `Output` callbacks, reassembled safely by index → **byte-exact match: True**, **SHA-256 match: True** |
| `mofstore clean <key>` then `mofstore clean --all` | C2 + `coff_runner` | Single clean removes only that key; `--all` removes remaining instances and class |
| Independent post-cleanup check via PowerShell CIM on target | External verification | `CLASS_PRESENT=False`, `LEFTOVER_MOF_FILES=0` in Temp |

Interesting detail observed during testing: `mofcomp.exe` prints `WARNING: File ... does not contain #PRAGMA AUTORECOVER` — that warning is *expected and desirable*. Without `#PRAGMA AUTORECOVER`, deleting the `.mof` does not leave a stale path in WMI's auto-recovery configuration.

## Blue Team detection & honest limitations

This is a tradecraft experiment / research tool, **not magic invisibility**. Know the trade-offs before using it on an engagement:

1. **Data is visible to anyone querying WMI.** Custom classes and their instances live in the CIM repository and can be listed with built-in tools:
   ```powershell
   Get-CimInstance -Namespace root\cimv2 -ClassName CIM_VaultRecord | Select Id, Size, Sha256
   ```
   Base64 is **encoding, not encryption** — if confidentiality at rest matters, encrypt your file locally *before* running `mofstore store`.
2. **`store` spawns `mofcomp.exe`.** `mofcomp.exe` is signed by Microsoft and runs hidden (`CREATE_NO_WINDOW`), but it *is* a child process of your implant process for the ~1 second it takes to compile. EDRs watching process lineage (`implant -> mofcomp.exe`) or command lines (`-N:... -class:forceupdate`) can flag it.
3. **Schema change telemetry.** Creating a new CIM class raises WMI schema-creation events (e.g. `__ClassCreationEvent`). Naming your class something plausible for your environment matters (and avoid overwriting existing `Win32_*` classes — stick to a dedicated custom class name).
4. **Required privileges.** Creating classes/instances in `root\cimv2` generally requires local administrator / SYSTEM token privileges (or delegated WMI repository permissions on a custom namespace).
5. **Repository rebuilds.** Because we intentionally omit `#PRAGMA AUTORECOVER` and delete the `.mof` immediately, running a full WMI repository rebuild (`winmgmt /resetrepository`) would discard your stored instances. For reboots and normal service restarts, `OBJECTS.DATA` persists normally.
6. **Large stores over C2.** The BOF itself handled 131 KB base64 arguments cleanly; over real C2 channels, large argument payloads increase task size and time. For multi-megabyte payloads, prefer splitting across multiple keys (e.g. `blob.part1`, `blob.part2`).

### Quick hunt queries for defenders

- Look for non-standard CIM classes with string properties named `Data` and `Sha256` plus `uint32 Size` in `root\cimv2` (or unusual namespaces).
- Monitor process creation for `mofcomp.exe` where the parent process is not a known installer/servicing binary, especially with `-class:forceupdate` and paths in `Temp` matching `ms_rec_*.mof`.
- Watch for short-lived `.mof` files created and deleted within a second in `%TEMP%` / `C:\Windows\Temp`.

## Credits & references

- Concept inspired by the post-exploitation potential of WMI providers and MOF-driven repository primitives — notably **Steven Flores (SpecterOps), *"A Provider for the MOFia: Distributed Post-Ex Capabilities"*, DEF CON 34 (2026)**:
  - [DEF CON 34 program](https://media.defcon.org/DEF%20CON%2034/DEF%20CON%2034%20program.pdf)
  - [DEF CON 34 presentations & media server](https://media.defcon.org/DEF%20CON%2034/DEF%20CON%2034%20presentations/)
  - [SpecterOps — A Provider for the MOFia](https://specterops.io/black-hat/)
- `mofstore-bof` is an independent, minimal implementation focused on compact key/value storage in the CIM repository. It does not bundle or rely on any third-party MOFia toolkit code.
- Classic background on MOF-based WMI persistence: Matt Graeber's research on WMI persistence via MOF compilation.

## License

MIT — see [LICENSE](LICENSE).
