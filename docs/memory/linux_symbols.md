# Linux memory symbols

Volatility 3 reads Linux memory through a symbol file (ISF) built for the exact kernel that was running: structure layouts move between kernel builds, so there is no generic one. Until one is in place, a Linux memory image's analysis is blocked (`BLOCKED_SYMBOLS`) and Kairon asks for it in two places, both showing **Linux memory symbols** with the expected kernel:

- the upload wizard's **Memory Preparation** step;
- the evidence's memory page, where **Evidence readiness** opens itself and is flagged **Needs attention**. The analysis catalogue shows its profiles as **Blocked — Symbols missing** meanwhile.

The upload is off by default; with `MEMORY_LINUX_SYMBOL_MANUAL_IMPORT_ENABLED=true` in the deployment's `.env` it is accepted, and until then the panel says so instead of offering a file picker.

Upload one of these there:

- **A Volatility 3 ISF** (`.json` or `.json.xz`, or either one zipped), for example produced by `dwarf2json` from the kernel's debug package.
- **A Volatility 2 Linux profile** (`.zip` with `module.dwarf` and `System.map`), the format CTFs and older guides ship (for example `Debian5_26.zip`). Many old kernels only ever had one.

The upload is validated on the memory worker and, when it matches, stored in the offline Linux symbol cache, where other evidence with the same kernel reuses it.

## How a Volatility 2 profile is converted

`app.services.memory.linux_vol2_profile` runs in an isolated subprocess (10-minute limit) and turns the profile into an ISF:

- structures, unions, enums, typedefs and bitfields come from `module.dwarf`; symbol addresses from `System.map`;
- the kernel banner, which Volatility 3 uses to pick the ISF, is read from the memory image. It is only accepted where System.map's `linux_banner` address points (directly, or moved by a 2 MiB-aligned relocation; raw, LiME and ELF images), so a profile for another build of the same release is refused (**Symbols do not match this memory dump**). A profile for another release is refused by name;
- the types of the kernel globals Volatility 3 reads (`init_task`, `wall_to_monotonic`, `socket_file_ops`...) are added, since a module's dwarfdump does not record them, together with `socket_alloc` and empty placeholders for structures that older kernels lack (`struct cred` appeared in 2.6.29);
- 32-bit PAE kernels are told apart by the size of `pte_t`.

## What a Linux image shows

The analyses, tabs and Overview families offered for a memory image follow its detected platform: only those a registered plugin can produce for it (`app.services.memory.capability_registry`). On Linux:

| Analysis | Volatility plugins | Shown in |
|---|---|---|
| Processes | `linux.pslist`, `linux.pstree`, `linux.psaux` (full command lines) | Processes, Graph, Timeline |
| Extended processes | `linux.psscan` (exited processes, and ones unlinked from the task list) | Processes |
| Network | `linux.sockstat` | Network |
| Open files | `linux.lsof` | Handles |
| Kernel modules | `linux.lsmod` | Kernel Modules |
| Suspicious memory | `linux.malware.malfind` | Suspicious Memory |
| Shell history | `linux.bash` | Shell History |
| Files | `linux.pagecache.Files` (the kernel's page cache, every mounted filesystem including tmpfs) | Files |
| Find Evil | `kairon.linux_findevil` | Find Evil |

Windows-only views (Modules & DLLs, Drivers, VADs, System, MemProcFS) are not listed.

**Retrieve file** works on Linux too: `linux.pagecache.Files --find <path>` (or the whole list, matched by file name) locates the inode, and `linux.pagecache.InodePages --inode <address> --dump` writes the pages the kernel still held; pages that were not cached come out as zeros. Files that only ever lived in memory (tmpfs: `/tmp`, `/dev/shm`, `/run`) and deleted files a process still had open are typical finds. An image whose platform is not identified yet keeps every view.

### Linux Find Evil

`app.services.memory.kairon_linux_findevil` runs the plugins above plus Volatility's rootkit checks (`check_modules`, `hidden_modules`, `check_syscall`, `check_idt`, `tty_check`, `check_afinfo`) and reports leads to review: hidden processes and kernel modules, shells whose standard input/output is a socket (reverse or bind shells), shells started by network services, user processes posing as kernel threads, root processes started by unprivileged ones that are not meant to change user, programs run from `/tmp`, `/dev/shm` or hidden folders, suspicious command lines (reverse shells, download cradles, history wiping, miners), hooked system calls, interrupts, terminal and `/proc/net` handlers, and ELF programs or executable code in anonymous memory. A plugin that fails on an image only removes its own checks.

Kernel hook checks compare handler addresses with the kernel's symbols. When most system call handlers have no symbol, the symbols' addresses are not those of this exact kernel build (a Volatility 2 profile made from a near build, for example): the hook checks are skipped and the run says why, instead of reporting every handler as hooked.

## ISF limitations

- An ISF made by **dwarf2json before 0.8.0** names every anonymous member of a structure `unnamed_field_0`, so all but one of a union's anonymous structs are lost (`struct page`'s `mapping` and `index` among them). Processes, network, files lists and most checks work, but retrieving file contents and the hidden-module check cannot. Kairon says so when the ISF is accepted and when a retrieval fails; regenerate the ISF with dwarf2json 0.8 or later to fix it.
- A **Volatility 2 profile** describes only the structures its `module.dwarf` defines. If it only declares `struct mnt_namespace` (as old profiles do), the mounted filesystems cannot be walked and the Files list and Retrieve file are unavailable on that image.

## Troubleshooting

### The staging folder needs the shared group

The backend stages an upload in the host's `data/linux-symbol-staging` (mounted in both containers); the memory worker, which runs as UID 10001 with the supplementary group `MEMORY_EVIDENCE_SHARED_GID` from `.env`, reads it and deletes it once validated. Like `data/memory-output`, the folder must belong to that group with mode 2770; `./scripts/setup.sh` prepares it when memory analysis is on (new installation, `--upgrade` and `--set-memory on`).

On Linux with Docker Engine (WSL2 included), Docker creates a missing bind-mount folder as `root:root` 755. If that happened before setup prepared it, setup stops and prints the fix. Either command works; then run setup again:

```bash
gid=$(grep '^MEMORY_EVIDENCE_SHARED_GID=' .env | cut -d= -f2)
sudo chgrp "$gid" data/linux-symbol-staging && sudo chmod 2770 data/linux-symbol-staging
# or give the folder to your own user:
sudo chown -R "$(id -u):$(id -g)" data/linux-symbol-staging
```

Never give these folders to UID 10001 on the host: that breaks Docker Desktop's bind mounts on macOS.

Without the group the conversion still works (the worker writes the ISF to its own temporary storage), but the worker cannot delete the staged upload: its log reports `failed to clean up Linux ISF staging file ... Permission denied`, and uploads pile up in the folder.

### Server-side failures

When the conversion or validation fails because of the server rather than the file (permission denied, a missing file, a full disk, a converter that crashed or was killed), the panel says *This is a problem on the server, not with the profile* and the memory worker's log (`docker compose logs memory-worker`) has the error. Uploading another profile will not help; fix the server and upload the same one again.

## Kernels before 2.6.29

Kairon starts Linux plugins through `app.services.memory.volatility_legacy_linux`, which bridges two places where Volatility 3 assumes a newer kernel: process user and group ids are read from `task_struct` when there is no `task->cred`, and a listening IPv4 socket's destination is read from `inet_sock.daddr` when `sock_common` has no `skc_daddr`. On newer kernels nothing changes.

Checked with the Ulysses CTF (Debian 5, kernel `2.6.26-2-686`, its `Debian5_26.zip`): processes with start times, the process tree, bash history and sockets, including the attacker's reverse shell.
