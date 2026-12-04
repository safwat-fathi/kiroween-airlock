# Requirements Document

## Introduction

This spec covers step 6 of the build order in `.kiro/steering/structure.md`: the host-side guest image pipeline under
`image/`, its pinned inputs under `image/pins/`, and the offline benchmark fixture under `testdata/bench/`. The
pipeline turns pinned, signature-checked and hash-checked Alpine Linux arm64 inputs into the files that a later
component boots in a VM: a raw arm64 kernel `Image`, a kernel module tree, an `initramfs.gz` and an ext4 `rootfs.img`.
It also stages the pinned `pnpm` release and the two pinned AI agents. Everything is Python 3 (standard library only)
and POSIX `sh`. There is no Docker, no helper VM and no `chroot`, and the host runs no code from any downloaded
package.

- `image/alpine.py` is the trust gate for everything that comes from an Alpine mirror. It downloads with
  `/usr/bin/curl`, verifies the signature of an `APKINDEX.tar.gz` with `/usr/bin/openssl` against the keys in
  `image/pins/alpine-keys/`, parses the verified index, and verifies each `.apk` against its index record.
- `image/fetch-kernel.py` fetches the verified `linux-virt` package, extracts the kernel files and modules into
  `image/cache/kroot/`, and unwraps the EFI zboot kernel into a raw arm64 `image/cache/Image`.
- `image/build-initramfs.sh` packs `/init` and twelve kernel modules into `image/cache/initramfs.gz`.
- `image/build-rootfs.py` builds `image/cache/rootfs.img` from the pinned Alpine minirootfs and verified apks, with
  `mke2fs -d` and no root privileges.
- `image/fetch-pnpm.sh`, `image/stage-agent.sh` and `image/stage-opencode.sh` stage the pinned `pnpm` release and the
  two agents. `image/bench.sh` and `testdata/bench/` hold the install benchmark.
- `image/test_alpine.py` and `image/test_build_rootfs.py` (and further `image/test_*.py` files) hold the offline unit
  tests. Verification is `python3 -W ignore::ResourceWarning -m unittest discover -s image -p 'test_*.py'` plus, where
  the network and e2fsprogs are available, a real fetch, build and `fsck.ext4` run.

The step 6 check in `structure.md` becomes the statement that the `image/test_*.py` suites pass and `fsck.ext4` is
clean on the built image. Requirements 21 and 22 make the first half testable offline. Requirement 23 makes the second
half testable where the network and e2fsprogs exist.

Facts observed against the live Alpine v3.24 repository, the `pnpm` v12.8.1 release and the Python on the author's
host while drafting. Several requirements rest on them, so the implementation and its tests should re-confirm them:

- The `main` and `community` `APKINDEX.tar.gz` files for `aarch64` each hold exactly two gzip streams. The first holds
  one member named `.SIGN.RSA.alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub`. The signature is RSA over the
  SHA-1 digest of the exact compressed bytes of the second stream. `openssl dgst -sha1 -verify` accepts it and
  `-sha256` rejects it.
- The `alpine-keys` package (2.6-r0) lists two aarch64 keys under `usr/share/apk/keys/aarch64/`:
  `alpine-devel@lists.alpinelinux.org-58199dcc.rsa.pub` and `alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub`.
- A `.apk` has three gzip streams: signature, control (only `.PKGINFO`) and data. The index `C:` field is `Q1` plus
  the base64 of the SHA-1 of the compressed control stream. The `.PKGINFO` line `datahash` is the SHA-256, in hex, of
  the compressed data stream.
- In `linux-virt` 6.18.66-r0, `boot/vmlinuz-virt` is an EFI zboot file: `MZ` at offset 0, `zimg` at offset 4,
  little-endian payload offset and size at offsets 8 and 12, and `gzip` at offset 24. The payload ends before the end
  of the file and gunzips to a raw `Image` whose bytes 56 to 59 are `ARM\x64`. The package holds one symlink member,
  `lib/modules/6.18.66-0-virt/vmlinuz -> /boot/vmlinuz-virt`, and all twelve modules exist exactly once as `.ko.gz`
  below the single directory `lib/modules/6.18.66-0-virt`.
- The minirootfs tar names every entry with a `./` prefix, holds hundreds of symlinks with absolute targets such as
  `/bin/busybox`, and holds no hard link. The `alpine-baselayout` apk holds the read-only directory `var/empty` (0555).
- The `community` index holds several records with the same `P:` name (for example `dotnet-host`). The `main` index
  holds none.
- The `pnpm-linux-arm64-musl.tar.gz` asset of `pnpm` v12.8.1 holds regular files, directories and 19 hard links, and no
  symlink.
- The Python 3.13 from python.org on the author's host has no CA bundle, so `urllib` fails TLS verification. This is
  one reason the brief requires `/usr/bin/curl`.
- `pnpm` on the author's host comes from an nvm install, and `/opt/homebrew/bin/pnpm` does not exist.
- A simulated extraction of the minirootfs 3.24.1 followed by the verified Data_Streams of the 56-package closure of
  `alpine-baselayout`, `busybox`, `musl`, `ca-certificates-bundle`, `nodejs`, `npm`, `python3`, `py3-pip`, `composer`
  and `git` (which pulls in `php85`) touches 4,004 entries and meets requirement 10 criteria 3 and 12 without a single
  violation: no member lies below a symlink, no two names collide, no member is a hard link or a special file, and no
  Data_Stream holds a dot-prefixed member.

Flags for review. Each item is a point where this spec touches a steering file or where the brief was silent. The text
of the affected requirements follows the choice stated here, so that a reviewer can accept or change each choice:

- F1 (steering, `structure.md` step 6): the step 6 check reads "`fsck.ext4` is clean" without a condition. The brief
  makes the real fetch, build and `fsck.ext4` run conditional on the network and e2fsprogs. This spec keeps the brief:
  the offline suite is mandatory (requirements 21 and 22) and the real run is conditional (requirement 23). The step 6
  check is therefore met only when requirement 23 has run, and requirement 23 criterion 9 forbids reporting it as met
  otherwise.
- F2 (steering, `structure.md` planned layout): the layout names two test files. The brief needs tests for kernel
  unwrapping, initramfs packing, pins and fixtures too. This spec allows further `image/test_*.py` files and helper
  files below `image/`. The `test_*.py` glob in `tech.md` already picks them up.
- F3 (steering, `security-invariants.md`: host programs run by absolute path, never through `PATH`): that rule is
  written for Go code. The image scripts follow it for every program except `pnpm` and `python3`. Neither has a stable
  absolute path (Homebrew `/opt/homebrew/bin/pnpm`, nvm and corepack for `pnpm`; `/usr/bin`, python.org and Homebrew
  for `python3`), so the scripts resolve each once from `PATH` at start and then run it by that absolute path
  (requirement 2 criteria 5 and 6).
- F4 (steering, `tech.md` "Do not add a Go module or tool without asking"): `/usr/bin/tar` is used by
  `fetch-pnpm.sh` and is not in the tech.md host tooling list (`python3`, `curl`, `cpio`, `gzip`, `codesign`,
  `openssl`). It ships with macOS. Hashing uses `/usr/bin/openssl dgst -sha256` so that `shasum` is not needed. Confirm
  the use of `tar`, or replace it by a Python helper.
- F5 (steering, `product.md` and `tech.md` "pnpm only"): `npm` is an apk package name in the guest, never a host
  command. Requirement 2 criterion 7 separates the two.
- F6 (steering, `security-invariants.md` testing discipline): `scripts/kiro-mutation-check.py` handles Go packages
  only, and this feature may not edit `scripts/`. The Python equivalent of the Security_Rule_Register and the
  mutation check lives inside the Test_Suite (requirement 22).
- G1 (brief gap): the brief names `--pkg`, `--store` and `--extra` and defines none. This spec reads `--pkg NAME` as an
  extra apk package, `--store DIR` as a host pnpm store that is copied into the image at `/opt/pnpm-store` (it exists
  so that `bench.sh` can install offline from a baked store), and `--extra SRC DEST` as a host path copied to an
  absolute guest path (it carries the staged `pnpm` and agent trees). This is the most uncertain reading in the
  document.
- G2 (brief gap): the brief does not list the default apk packages. The Default_Package_List is a design decision.
  Requirement 16 criterion 9 states only what it must be able to run (node, npm, python3 with pip, php with composer,
  and a CA bundle).
- G3 (brief gap): the in-initramfs path of the modules is a contract with the `cmd/airlock-init` spec. This spec
  fixes the flat directory `/modules/` with the file names `<module>.ko.gz`.
- G4 (brief gap): `kroot/VERSION` holds the `V:` field of the verified `linux-virt` index record, for example
  `6.18.66-r0`, and one newline. It does not hold the kernel release string.
- G5 (brief gap): every script accepts `--cache DIR` and the scripts that read `PINS` accept `--pins FILE`. They
  exist so that tests run against temporary directories and synthetic pins.
- G6 (brief gap): `bench.sh` drives `airlock run`, and `cmd/airlock` does not exist yet. Requirement 20 fixes only the
  host-side steps and the failure behaviour. The binary location and the image selection for `airlock run` are to be
  confirmed when the CLI spec exists.
- G7 (brief gap): the brief does not say which `pnpm` release asset `PNPM_SHA256` pins. This spec pins
  `pnpm-linux-arm64-musl.tar.gz` of release `v${PNPM_VERSION}` (the guest is musl) and stages it in
  `image/cache/pnpm/`. The output directories `image/cache/kroot/`, `pnpm/`, `agent/`, `opencode/`, `rootfs/` and the
  files `Image`, `initramfs.gz`, `rootfs.img` extend the cache list in `structure.md`, which names `init`, `Image`,
  `initramfs.gz`, `rootfs.img` and `dl/` and is not exhaustive.
- G8 (brief gap): numeric bounds are decisions of this spec: Download_Cap and Decompress_Cap of 512 MiB, curl
  connect and total timeouts of 30 s and 900 s, an `--size-gb` range of 1 to 64, a Test_Suite run time of 300 s, a
  Mutation_Run child limit of 120 s, and a benchmark lockfile of 490 packages plus or minus 10 percent.
- G9 (brief gap): the brief asks for "`main` over `community`" in dependency resolution. This spec adds a total order
  for the ties that the live index shows (requirement 15 criterion 4) and does not copy apk-tools exactly.
- G10 (brief gap): `--size-gb` means GiB, 1,073,741,824 bytes per unit.
- G11 (derived from "safe archive extraction"): the extractor refuses to extract through any symlink directory,
  including one that stays inside the tree, and refuses two names that differ only by case or Unicode normalization
  (requirement 10 criteria 3 and 12). The simulation described under the observed facts shows that a plausible default
  package set trips neither rule. If a package that the design adds later does, the build fails loudly and the design
  must change the package list or the rule.
- G12 (known limit): the apk format fixes SHA-1 as the digest in the index signature and in the `C:` field. This spec
  cannot do better without leaving the Alpine format. It records the limit and accepts `.SIGN.RSA256.` signatures
  (SHA-256) when an index uses them.

Out of scope for this spec:

- The root `Makefile` and its targets `make rootfs`, `make initramfs`, `make init`, `make install` and `make test`.
  Another spec wires them. This spec only fixes the scripts' command lines, exit statuses and output paths, which those
  targets consume.
- `go.mod`, `go.sum`, `vz.entitlements`, every Go package, and `cmd/airlock-init`. The guest PID 1 binary
  `image/cache/init` is an input of `build-initramfs.sh` that another spec produces. Module load order, mounting,
  `chown` of `/tmp`, `/var/tmp` and `/root`, and the guest `PATH` belong to that spec.
- Booting the kernel, running the VM, `airlock setup`, and copying assets to `~/.local/share/airlock`.
- Ownership and special bits inside the image. Files carry the uid and gid of the user who builds, except the root
  directory (`-E root_owner=0:0`), and mode bits are kept as the archives record them (`tech.md` already has the guest
  chown the three directories it needs). Changing that is out of scope.
- Running package install scripts, triggers or `apk` on the host or in a helper VM. The image holds the files of the
  packages but not an updated `lib/apk/db/installed`, and a default package must not depend on a trigger.
- Reproducible bytes. `mke2fs`, `cpio` and `gzip` write random UUIDs, hash seeds and timestamps, so only the
  Rootfs_Tree and the file lists compare equal across runs.
- Other architectures, other Alpine branches, other kernels, and kernel zboot compression other than `gzip`.
- Updating the pins. How a maintainer obtains a new hash or regenerates a lockfile is not part of the pipeline,
  although requirement 23 lists the audit commands.
- Hook scripts under `scripts/` and `.kiro/hooks/`. They run unchanged.

## Glossary

- **Repo_Root**: The root directory of the repository. Every relative path below is relative to it.
- **Image_Pipeline**: The files that this feature adds under `image/`, `image/pins/` and `testdata/bench/`.
- **Feature**: The work that this spec describes. It consists of the Image_Pipeline and the spec documents under
  `.kiro/specs/guest-image/`.
- **Pins_Dir**: The directory `image/pins/`.
- **PINS_File**: The file `image/pins/PINS`.
- **Pin_Keys**: The five keys `ALPINE_BRANCH`, `MINIROOTFS`, `MINIROOTFS_SHA256`, `PNPM_VERSION` and `PNPM_SHA256`.
- **Key_Dir**: The directory `image/pins/alpine-keys/`.
- **Bench_Dir**: The directory `testdata/bench/`.
- **Cache_Dir**: The directory that holds all generated files. It is `image/cache/` or the directory that `--cache DIR`
  names. `.gitignore` ignores `image/cache/`.
- **Alpine_Module**: The Python file `image/alpine.py`.
- **Kernel_Fetcher**: The Python script `image/fetch-kernel.py`.
- **Rootfs_Builder**: The Python script `image/build-rootfs.py`.
- **Initramfs_Builder**: The shell script `image/build-initramfs.sh`.
- **Pnpm_Fetcher**: The shell script `image/fetch-pnpm.sh`.
- **Agent_Stager**: Either shell script `image/stage-agent.sh` or `image/stage-opencode.sh`.
- **Bench_Script**: The shell script `image/bench.sh`.
- **Python_Scripts**: The Alpine_Module, the Kernel_Fetcher, the Rootfs_Builder and every other non-test `.py` file
  below `image/`.
- **Shell_Scripts**: The Initramfs_Builder, the Pnpm_Fetcher, both Agent_Stagers, the Bench_Script and every other
  `.sh` file below `image/`.
- **Pipeline_Scripts**: The Python_Scripts and the Shell_Scripts.
- **Test_Suite**: The files `image/test_*.py`, including `image/test_alpine.py` and `image/test_build_rootfs.py`.
- **Offline_Suite_Command**: `python3 -W ignore::ResourceWarning -m unittest discover -s image -p 'test_*.py'`, run
  from Repo_Root.
- **Temp_Dir**: A directory that a test creates with `tempfile.TemporaryDirectory()` in its set-up and removes in its
  clean-up. It is the Python counterpart of `t.TempDir()`.
- **Host_Env**: Apple Silicon macOS with `python3` (3.x), the system programs named in the Absolute_Programs list, and,
  only where a requirement says so, Homebrew `e2fsprogs`, `pnpm` and the network.
- **Absolute_Programs**: `/usr/bin/curl`, `/usr/bin/openssl`, `/usr/bin/tar`, `/usr/bin/cpio`, `/usr/bin/gzip`,
  `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs`, `/opt/homebrew/opt/e2fsprogs/sbin/fsck.ext4` and `/bin/sh`.
- **System_Path**: The string `/usr/bin:/bin:/usr/sbin:/sbin`.
- **Forbidden_Programs**: `docker`, `podman`, `nerdctl`, `limactl`, `colima`, `qemu-system-aarch64`, `chroot`, `sudo`,
  `su`, `apk`, `npm` and `npx`.
- **Exit_Status**: 0 for success, 1 for a verification, validation or runtime failure, and 2 for a usage error.
- **Mirror_Base**: The constant `https://dl-cdn.alpinelinux.org/alpine`.
- **Repository**: `main` or `community`.
- **Download_Cap**: 536,870,912 bytes, the largest file the Alpine_Module accepts from a download.
- **Decompress_Cap**: 536,870,912 bytes, the largest output of one gzip stream that any pipeline code accepts.
- **Gzip_Stream**: One complete gzip member (RFC 1952), from its header to its trailer. A file can hold several
  Gzip_Streams one after another.
- **Index_Archive**: The file `APKINDEX.tar.gz` of one Repository for `aarch64`.
- **Index_Signature_Stream**: The first Gzip_Stream of an Index_Archive. Its tar holds one member, the
  Signature_Member.
- **Index_Content_Stream**: The second Gzip_Stream of an Index_Archive. Its tar holds the members `DESCRIPTION` and
  `APKINDEX`.
- **Signature_Member**: The member `.SIGN.RSA.<Key_Name>` (RSA over SHA-1) or `.SIGN.RSA256.<Key_Name>` (RSA over
  SHA-256) of the Index_Signature_Stream. Its content is the signature.
- **Key_Name**: The text of the Signature_Member's name after the prefix `.SIGN.RSA.` or `.SIGN.RSA256.`. It is untrusted
  until requirement 7 criterion 4 accepts it.
- **Signed_Bytes**: The exact compressed bytes of the Index_Content_Stream, as they sit in the Index_Archive.
- **Index_Text**: The content of the member `APKINDEX` of the Index_Content_Stream.
- **Index_Record**: One block of `X:value` lines in the Index_Text, separated from the next block by an empty line. `X`
  is one ASCII letter. The fields the pipeline uses are `P` (name), `V` (version), `A` (architecture), `C` (checksum),
  `D` (dependencies), `p` (provides) and `k` (provider priority).
- **Verified_Index**: The ordered list of Index_Records that the Alpine_Module returns after the signature check, and
  nothing else.
- **Apk_File**: A package file with exactly three Gzip_Streams: the Apk_Signature_Stream, the Control_Stream and the
  Data_Stream, in that order.
- **Apk_Signature_Stream**: The first Gzip_Stream of an Apk_File. The pipeline requires it to be a complete gzip stream
  and does not use its content.
- **Control_Stream**: The second Gzip_Stream of an Apk_File. Its tar holds the Pkginfo.
- **Data_Stream**: The third Gzip_Stream of an Apk_File. Its tar holds the files that the package installs.
- **Control_Checksum**: The `C:` field of an Index_Record: `Q1` followed by the base64 of the SHA-1 digest of the
  compressed bytes of the Control_Stream.
- **Pkginfo**: The member `.PKGINFO` of the Control_Stream's tar.
- **Datahash**: The value of the line `datahash = <hex>` of the Pkginfo. It is the SHA-256 digest, in 64 lowercase hex
  digits, of the compressed bytes of the Data_Stream.
- **Verified_Apk**: The value that the Alpine_Module returns for an Apk_File that passed requirement 9. It carries the
  Data_Stream's tar, built from the same bytes that the checks hashed.
- **Provides_Map**: The mapping from a name or a provided token (`so:libc.musl-aarch64.so.1`, `cmd:sh`) to the
  Index_Records that supply it, built from the `P:` and `p:` fields.
- **Provider_Priority**: The integer in the `k:` field of an Index_Record. A record without `k:` has Provider_Priority 0.
- **Default_Package_List**: The tuple of apk package names, defined once in the Rootfs_Builder, that every image
  contains.
- **Closure**: The Index_Records reached from the requested package names through the `D:` fields.
- **Install_Order**: The Closure sorted by package name in ascending byte order.
- **Minirootfs_Archive**: The file that the `MINIROOTFS` pin names, a gzip tar.
- **Rootfs_Tree**: The directory `Cache_Dir/rootfs/`, in which the Rootfs_Builder assembles the image content.
- **Rootfs_Image**: The ext4 file that `mke2fs -d` builds from the Rootfs_Tree. Its default path is
  `Cache_Dir/rootfs.img`.
- **Image_Size**: The size of the Rootfs_Image in bytes: the `--size-gb` value times 1,073,741,824.
- **Mke2fs_Argv**: The argument list `-q -t ext4 -F -d <Rootfs_Tree> -E root_owner=0:0 -L airlock-root <image path>`
  that follows the program path `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs`.
- **Store_Guest_Path**: The guest path `/opt/pnpm-store`.
- **Overlay_Source**: A host file or directory that `--store` or `--extra` names.
- **Destination_Root**: The directory below which the Member_Extractor writes. It is the Rootfs_Tree, the Kernel_Staging
  directory, or a Temp_Dir in a test.
- **Member_Extractor**: The function `extract_member` in the Rootfs_Builder, and the code that the Kernel_Fetcher and
  the overlay copy share with it.
- **Collision**: Two different path components in one directory whose NFC-normalized, case-folded forms are equal.
- **Kernel_Root**: The directory `Cache_Dir/kroot/`.
- **Kernel_Staging**: The directory `Cache_Dir/kroot.new/`.
- **Kernel_Version_File**: The file `kroot/VERSION`.
- **Zboot_Image**: A kernel file with `MZ` at offset 0 and `zimg` at offset 4. It is an EFI zboot wrapper.
- **Module_Set**: The twelve modules `netfs`, `9pnet`, `9pnet_fd`, `9p`, `vsock`, `vmw_vsock_virtio_transport_common`,
  `vmw_vsock_virtio_transport`, `crc16`, `mbcache`, `jbd2`, `ext4` and `virtio_blk`.
- **Module_File**: The regular file `<module>.ko.gz` for a module of the Module_Set, found below
  `Kernel_Root/lib/modules/<release>-virt/`.
- **Init_Binary**: The file `Cache_Dir/init`.
- **Initramfs_File**: The file `Cache_Dir/initramfs.gz`.
- **Initramfs_Staging**: The temporary directory below Cache_Dir in which the Initramfs_Builder lays out the archive.
- **Pnpm_Tarball**: The file `pnpm-linux-arm64-musl.tar.gz` of the `pnpm` release `v${PNPM_VERSION}`.
- **Pnpm_Dir**: The directory `Cache_Dir/pnpm/`.
- **Supported_Architectures**: The block `supportedArchitectures` with `os: [linux]`, `cpu: [arm64]` and
  `libc: [musl]` in a `pnpm-workspace.yaml`.
- **Bench_Store**: The directory `Cache_Dir/bench-store/`, a pnpm store that the Bench_Script fills from the fixture
  lockfile.
- **Security_Rule_Register**: In each Test_Suite module, the module-level list `SECURITY_RULES`. Each entry names one
  security rule, the criteria that state it, the tests that catch its removal, and one source mutation (file, exact old
  text, new text).
- **Mutation_Run**: The Test_Suite test that applies each mutation of the Security_Rule_Register to a copy of
  `image/` in a Temp_Dir and runs the named tests against the copy.
- **Positive_Control**: A test that runs the same code path as a rejection test with a valid input and asserts
  acceptance, so that the rejection test cannot pass because the path always fails.
- **Secret_Scan**: The script `scripts/kiro-secret-scan.py`.
- **Go_Env**: The environment `DEVELOPER_DIR=/Library/Developer/CommandLineTools` on an Apple Silicon macOS host.
- **Conditional_Verification**: The set of real runs and checks that requirement 23 lists. They need the network,
  `pnpm`, `go` or Homebrew e2fsprogs, and the developer runs them by hand. They are not part of the Test_Suite.

## Requirements

### Requirement 1: Deliverables, write boundary and script conventions

**User Story:** As the airlock developer, I want the image pipeline to live exactly where `structure.md` plans it and
to write only below the git-ignored cache, so that the rest of the repository stays untouched and another spec can wire
the `Makefile`.

#### Acceptance Criteria

1. WHEN this feature is complete, THE Image_Pipeline SHALL contain the files `image/alpine.py`,
   `image/fetch-kernel.py`, `image/build-initramfs.sh`, `image/build-rootfs.py`, `image/fetch-pnpm.sh`,
   `image/stage-agent.sh`, `image/stage-opencode.sh`, `image/bench.sh`, `image/test_alpine.py`,
   `image/test_build_rootfs.py`, `image/pins/PINS`, at least one file `image/pins/alpine-keys/*.pub`, the files
   `package.json`, `pnpm-workspace.yaml` and `pnpm-lock.yaml` in each of `image/pins/agent/` and
   `image/pins/opencode/`, and the same three files in `testdata/bench/`.
2. THE Feature SHALL add or change no path outside `image/`, `testdata/bench/` and `.kiro/specs/guest-image/`.
3. THE Feature SHALL leave `Makefile`, `go.mod`, `go.sum`, `vz.entitlements`, `permit.toml`, `.gitignore`,
   `README.md`, and every file below `cmd/`, `internal/`, `scripts/`, `.kiro/steering/` and `.kiro/hooks/`
   byte-identical to their state before the feature. A file that is absent stays absent.
4. THE repository `.gitignore` SHALL already contain the lines `image/cache/` and `*.img`, so that every generated
   file of the pipeline is ignored without a change to `.gitignore`.
5. THE Pipeline_Scripts SHALL write generated files only below Cache_Dir and, for the Rootfs_Builder, at the path of
   `--out`. THE Test_Suite SHALL write only below Temp_Dirs and the Python bytecode cache `image/__pycache__/`.
6. WHERE `--cache DIR` is given, THE Pipeline_Scripts that use the cache SHALL use `DIR` as Cache_Dir.
7. WHEN `--cache` is not given, THE Pipeline_Scripts that use the cache SHALL use the directory `cache` beside the
   script's own directory, taken from the script's file path and never from the current directory or from `PATH`.
8. WHEN a Pipeline_Script that uses the cache starts and passes its option checks, THE script SHALL create Cache_Dir
   and `Cache_Dir/dl/` if they are absent.
9. THE Pipeline_Scripts SHALL end with Exit_Status 0 on success, 1 on a failure, and 2 when an option is unknown, a
   required option value is missing or an option value is invalid.
10. WHEN a Pipeline_Script ends with an Exit_Status other than 0, THE script SHALL write one line that begins with the
    script's file name and a colon to standard error, and SHALL NOT print a Python traceback for a failure that this
    document names.
11. WHEN an option error is detected, THE Pipeline_Scripts SHALL create or change nothing in Cache_Dir and SHALL make no
    network access.
12. WHEN a Pipeline_Script runs with `--help`, THE script SHALL print its usage to standard output, change nothing and
    end with Exit_Status 0.
13. WHEN a Pipeline_Script ends, including after a failure, THE script SHALL leave in Cache_Dir no `.part`, `.new` or
    `.old` file or directory and no temporary directory of its own.

### Requirement 2: Language, tool and program constraints

**User Story:** As the airlock developer, I want the pipeline to use only Python's standard library, POSIX `sh` and a
closed set of host programs, so that building the image needs no Docker, no helper VM and no code downloaded from a
package.

#### Acceptance Criteria

1. THE Python_Scripts and the Test_Suite SHALL import only modules that appear in `sys.stdlib_module_names` and the
   sibling module `alpine`.
2. THE Shell_Scripts SHALL begin with the line `#!/bin/sh`, SHALL pass `/bin/sh -n`, and SHALL contain none of the
   constructs `[[`, `<(`, `>(`, `pipefail`, `declare `, `source `, `function `, `echo -e`, `$'` and `==` inside a
   `[` test.
3. THE Pipeline_Scripts SHALL run no Forbidden_Program as a command, and SHALL use no container runtime, no virtual
   machine, no `chroot`, no `sudo` and no `apk` on the host.
4. THE Python_Scripts SHALL name every program they spawn by a string literal that begins with `/`.
5. WHEN a Shell_Script starts and needs `pnpm` or `python3`, THE Shell_Script SHALL resolve each of them through `PATH`
   once, before it does anything else, and SHALL run it only by the absolute path that this resolution returned.
6. WHEN a Shell_Script starts, THE Shell_Script SHALL set `PATH` to the System_Path after the resolution of
   criterion 5, and SHALL name every Absolute_Program by its absolute path.
7. THE Pipeline_Scripts SHALL run neither `npm` nor `npx` as a command. The package name `npm` in the
   Default_Package_List is a string for the apk resolver and is not a command.
8. THE Pipeline_Scripts SHALL contain no `eval`, no `exec` of a computed string, no `shell=True`, no `os.system`, no
   `pickle`, no `.`-sourcing or `source` of a file that a download or an archive supplied, and no `sh -c` string into
   which an archive-derived or network-derived value is interpolated.
9. THE Alpine_Module, the Pnpm_Fetcher, both Agent_Stagers and the Bench_Script SHALL be the only Pipeline_Scripts that
   cause network access. THE Test_Suite SHALL cause none.
10. WHEN a directory that holds executable files named `curl`, `openssl`, `tar`, `cpio`, `gzip`, `find`, `sort`,
    `mktemp`, `mkdir`, `cp`, `chmod`, `rm` and `mv` is first on `PATH`, THE Initramfs_Builder SHALL run none of those
    files and SHALL produce the same archive listing as without that directory.

### Requirement 3: The PINS file

**User Story:** As the airlock developer, I want one strict, reviewable file that fixes the Alpine release, the
minirootfs hash and the `pnpm` release, so that a change of any pinned input shows up as one diff and a malformed pin
fails before any download.

#### Acceptance Criteria

1. THE PINS_File SHALL be a regular file of at most 4,096 bytes, valid UTF-8, with `\n` line ends, in which every line
   is empty, a comment that begins with `#`, or `KEY=VALUE`.
2. THE PINS_File SHALL define each of the five Pin_Keys exactly once and SHALL define no other key.
3. THE VALUE of every key SHALL match `[A-Za-z0-9._-]+`, so that a shell can read the file without any quoting, and no
   VALUE SHALL contain white space, a quote, `$`, a backtick, `;`, `&`, `|`, `<`, `>`, `(`, `)`, `*`, `?`, `#` or `\`.
4. THE PINS_File SHALL set `ALPINE_BRANCH` to `v3.24`, `MINIROOTFS` to `alpine-minirootfs-3.24.1-aarch64.tar.gz`, and
   `PNPM_VERSION` to `12.8.1`.
5. THE `ALPINE_BRANCH` value SHALL match `v[0-9]+.[0-9]+`, THE `MINIROOTFS` value SHALL match
   `alpine-minirootfs-<major>.<minor>.<patch>-aarch64.tar.gz` with `<major>.<minor>` equal to the branch number
   without the leading `v`, and THE `PNPM_VERSION` value SHALL match `[0-9]+.[0-9]+.[0-9]+`.
6. THE `MINIROOTFS_SHA256` and `PNPM_SHA256` values SHALL each be 64 lowercase hexadecimal digits.
7. WHEN the Alpine_Module reads the PINS_File, THE Alpine_Module SHALL return the five values as a mapping.
8. IF the PINS_File breaks any of criteria 1 to 3, 5 or 6, THEN THE Alpine_Module SHALL raise an error that names the
   line number and the key, and SHALL start no download.
9. WHEN the Pnpm_Fetcher reads the PINS_File, THE Pnpm_Fetcher SHALL accept exactly the grammar of criteria 1 to 3, 5
   and 6, and IF the file breaks it, THEN THE Pnpm_Fetcher SHALL end with Exit_Status 1 and start no download.
10. THE Test_Suite SHALL include a printer that turns the five values into PINS text. FOR ALL valid value sets that a
    seeded generator produces, parsing the printed text SHALL return the same values, and printing the parsed values
    SHALL return the same text (the round-trip property).
11. THE literal values of `MINIROOTFS`, `MINIROOTFS_SHA256`, `PNPM_VERSION` and `PNPM_SHA256` SHALL appear in no file
    below `image/` except the PINS_File and the Test_Suite.

### Requirement 4: Alpine signing keys

**User Story:** As the airlock developer, I want the Alpine public keys checked into the repository, so that the only
trust root for an index signature is a file that I can review and that a download cannot replace.

#### Acceptance Criteria

1. THE Key_Dir SHALL hold the regular files that the `alpine-keys` package of the pinned branch lists under
   `usr/share/apk/keys/aarch64/`. For `v3.24` (`alpine-keys` 2.6-r0) these are
   `alpine-devel@lists.alpinelinux.org-58199dcc.rsa.pub` and `alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub`.
2. THE Key_Dir SHALL hold no other entry: no symlink, no directory and no file whose name does not end in `.pub`.
3. THE name of every key file SHALL match `[A-Za-z0-9@_+-][A-Za-z0-9@._+-]*[.]pub` and SHALL be at most 255 bytes long.
4. THE content of every key file SHALL be one PEM block `-----BEGIN PUBLIC KEY-----` that `/usr/bin/openssl rsa -pubin
   -noout -text` parses with exit status 0 and reports as an RSA key of at least 2,048 bits.
5. THE Key_Dir SHALL hold no private key material, and no key file SHALL contain the text `PRIVATE KEY`.
6. WHERE the network is available, THE Conditional_Verification SHALL show that each key file is
   byte-identical to the file of the same name in the `alpine-keys` apk of the pinned branch.

### Requirement 5: Agent and opencode pins

**User Story:** As the airlock developer, I want each AI agent pinned to exact versions with a lockfile that only
covers the guest's platform, so that staging an agent installs exactly what I reviewed and nothing for macOS.

#### Acceptance Criteria

1. THE directories `image/pins/agent/` and `image/pins/opencode/` SHALL each hold exactly the regular files
   `package.json`, `pnpm-workspace.yaml` and `pnpm-lock.yaml`.
2. THE `package.json` of each directory SHALL be a JSON object with `"private": true` and at least one entry in
   `dependencies`, SHALL give every dependency an exact version that matches `[0-9]+.[0-9]+.[0-9]+` with an optional
   `-` suffix of `[0-9A-Za-z.-]+`, and SHALL contain no `packageManager` key, no `devEngines` key and no `scripts` key.
3. THE `pnpm-workspace.yaml` of each directory SHALL contain Supported_Architectures with exactly the single values
   `linux` for `os`, `arm64` for `cpu` and `musl` for `libc`.
4. THE `pnpm-lock.yaml` of each directory SHALL be the output of `pnpm install --lockfile-only --ignore-scripts` run on
   the other two files of the directory, and SHALL list every dependency of the `package.json` at its exact version.
5. THE `pnpm-lock.yaml` of each directory SHALL give every package resolution an `integrity` value that begins with
   `sha512-`, and SHALL contain no resolution of type `tarball`, `git` or `directory`.
6. THE Test_Suite SHALL check criteria 1, 2, 3 and 5 offline with the standard library only.
7. WHERE `pnpm` is available, THE Conditional_Verification SHALL run
   `pnpm install --lockfile-only --ignore-scripts` on a copy of each directory and SHALL show that the copy's
   `pnpm-lock.yaml` is byte-identical to the committed one.

### Requirement 6: Downloading and the download cache

**User Story:** As the airlock developer, I want downloads to use the system `curl` over HTTPS with hard bounds, and the
cache to hold only files that passed verification, so that a bad mirror response can neither hang the build nor sit in
the cache looking valid.

#### Acceptance Criteria

1. WHEN the Alpine_Module downloads a file, THE Alpine_Module SHALL run `/usr/bin/curl` with an argument list (never a
   shell string) that includes `--fail`, `--silent`, `--show-error`, `--proto =https`, `--proto-redir =https`,
   `--connect-timeout 30`, `--max-time 900` and `--max-filesize 536870912`.
2. THE Alpine_Module SHALL build every URL from Mirror_Base, the `ALPINE_BRANCH` value, a Repository name or `releases`,
   the architecture `aarch64` and a file name, and SHALL contain no other URL base.
3. THE Alpine_Module SHALL accept a file name only if it matches `[A-Za-z0-9][A-Za-z0-9._+-]*` and is at most 255 bytes
   long, and SHALL accept a package name or version taken from an Index_Record only under the same rule.
4. WHEN a download starts, THE Alpine_Module SHALL write the response to `Cache_Dir/dl/<file name>.part`, and WHEN the
   download has finished and the file passed its verification, THE Alpine_Module SHALL rename the `.part` file to
   `Cache_Dir/dl/<file name>`, so that every file at a final name in `dl/` has passed verification.
5. IF `curl` ends with a non-zero status, THEN THE Alpine_Module SHALL remove the `.part` file, raise an error that
   states the status and the file name, and return no data.
6. IF a file is larger than the Download_Cap, THEN THE Alpine_Module SHALL raise an error and SHALL NOT read more than
   Download_Cap plus 1 byte of it into memory.
7. WHEN the Alpine_Module uses a file that is already in `Cache_Dir/dl/`, THE Alpine_Module SHALL run the same
   verification as for a fresh download, on bytes it reads from that file exactly once.
8. IF verification of a downloaded or cached file fails, THEN THE Alpine_Module SHALL remove the file from `dl/`, raise
   an error that names the file and the failed check, and make no second download attempt in the same run.
9. WHEN the Alpine_Module is imported, THE Alpine_Module SHALL start no process, open no network connection and write
   no file.
10. THE Alpine_Module SHALL separate downloading from verification, so that every verification function takes bytes as
    its input and the Test_Suite can call it without a network or a process.

### Requirement 7: Index archive and signature verification

**User Story:** As the airlock developer, I want an `APKINDEX.tar.gz` accepted only when its signature verifies against
a key from `image/pins/alpine-keys/`, so that a mirror cannot choose which packages and hashes the build trusts.

#### Acceptance Criteria

1. WHEN the Alpine_Module reads an Index_Archive, THE Alpine_Module SHALL accept it only if it holds exactly two
   complete Gzip_Streams with no byte after the second, the first decompresses to a tar with exactly one member that is
   a regular file named like a Signature_Member, and the second decompresses to a tar with a regular member `APKINDEX`.
2. IF an Index_Archive has fewer or more than two Gzip_Streams, has bytes after its last stream, is truncated, holds a
   stream that does not decompress, or decompresses to more than the Decompress_Cap, THEN THE Alpine_Module SHALL raise
   a verification error and return no records.
3. THE Alpine_Module SHALL choose the digest from the prefix of the Signature_Member: SHA-1 for `.SIGN.RSA.` and
   SHA-256 for `.SIGN.RSA256.`. IF the name has any other prefix, including `.SIGN.DSA.` and `.SIGN.RSA512.`, THEN THE
   Alpine_Module SHALL raise a verification error.
4. THE Alpine_Module SHALL accept a Key_Name only if it is at most 255 bytes long, matches
   `[A-Za-z0-9@_+-][A-Za-z0-9@._+-]*[.]pub`, and names a regular file (not a symlink) directly inside the Key_Dir. THE
   Alpine_Module SHALL refuse a Key_Name that holds `/`, `\`, NUL, a `..` component, a leading `.` or an absolute path.
5. IF a Key_Name breaks criterion 4, THEN THE Alpine_Module SHALL raise a verification error and SHALL open no file
   outside the Key_Dir, even when a file at the path that the Key_Name spells holds a public key that matches the
   signature.
6. IF the Key_Name is acceptable but no file of that name exists in the Key_Dir, THEN THE Alpine_Module SHALL raise a
   verification error that names the unknown key.
7. THE Alpine_Module SHALL verify the signature with `/usr/bin/openssl dgst -<digest> -verify <key file> -signature
   <signature file>`, with the Signed_Bytes on standard input, and SHALL accept the result only when openssl ends with
   status 0 and writes exactly `Verified OK` and a newline to standard output.
8. THE Alpine_Module SHALL keep the signature in a file with mode 0600 inside a freshly created directory with mode
   0700, and SHALL remove both before it returns, on success and on every error path.
9. THE Alpine_Module SHALL parse the Index_Text only after the signature check succeeded, and SHALL return a
   Verified_Index only from that path.
10. IF the signature check fails, THEN THE Alpine_Module SHALL raise a verification error that names the Repository and
    does not contain any byte of the archive, and SHALL return no records.
11. FOR ALL byte positions inside the Index_Content_Stream of a synthetic Index_Archive, replacing the byte by its
    bitwise complement SHALL make the Alpine_Module raise a verification error (the tamper property).
12. FOR ALL byte positions inside the Index_Signature_Stream of a synthetic Index_Archive, replacing the byte by its
    bitwise complement SHALL make the Alpine_Module either raise a verification error or return the same records as the
    unmodified archive.
13. FOR ALL prefix lengths of a synthetic Index_Archive from 0 to its length minus 1, THE Alpine_Module SHALL raise a
    verification error (the truncation property).

### Requirement 8: Index parsing

**User Story:** As the airlock developer, I want the verified index parsed strictly into records, so that a malformed
or hostile record cannot reach the resolver, the URL builder or the file system.

#### Acceptance Criteria

1. WHEN the Index_Text is valid UTF-8, THE Alpine_Module SHALL return one Index_Record for each block of lines that an
   empty line separates, in file order, and SHALL tolerate empty lines at the end of the text.
2. IF a line of a record has no `:` after one ASCII letter, or a record holds the same field letter twice, or the text
   is not valid UTF-8, THEN THE Alpine_Module SHALL raise an error and return no records.
3. IF a record lacks the field `P`, `V`, `A` or `C`, THEN THE Alpine_Module SHALL raise an error that names the record
   number.
4. THE Alpine_Module SHALL accept `P` and `V` only if they match `[A-Za-z0-9][A-Za-z0-9._+-]*`, `A` only if it is
   `aarch64` or `noarch`, and `C` only if it matches `Q1[A-Za-z0-9+/]{27}=`.
5. THE Alpine_Module SHALL accept `k` only if it is a decimal integer from 0 to 65,535 and `S` only if it is a decimal
   integer, and SHALL return `D` and `p` as lists of the space-separated tokens.
6. WHEN the Kernel_Fetcher or the Rootfs_Builder asks for a Repository index, THE Alpine_Module SHALL download
   `<Mirror_Base>/<ALPINE_BRANCH>/<Repository>/aarch64/APKINDEX.tar.gz`, verify it as requirement 7 says, and return
   its Index_Records.
7. THE Test_Suite SHALL include a serializer that turns a list of Index_Records into Index_Text. FOR ALL lists of
   records that a seeded generator produces, parsing the serialized text SHALL return the same records, and serializing
   the parsed records SHALL return the same text (the round-trip property).

### Requirement 9: Apk verification

**User Story:** As the airlock developer, I want every `.apk` tied to its signed index record by its control hash and its
data hash, so that a swapped, truncated or altered package is refused before one byte of it is extracted.

#### Acceptance Criteria

1. WHEN the Alpine_Module verifies an Apk_File against an Index_Record, THE Alpine_Module SHALL accept the file only if
   it holds exactly three complete Gzip_Streams with no byte after the third, and SHALL treat them in order as the
   Apk_Signature_Stream, the Control_Stream and the Data_Stream.
2. IF an Apk_File has fewer or more than three Gzip_Streams, has bytes after its last stream, is truncated, holds a
   stream that does not decompress, or decompresses to more than the Decompress_Cap, THEN THE Alpine_Module SHALL raise
   a verification error and return no member.
3. THE Alpine_Module SHALL compute the SHA-1 digest of the compressed bytes of the Control_Stream and SHALL accept the
   file only if `Q1` followed by the base64 of that digest equals the Control_Checksum of the Index_Record.
4. THE Alpine_Module SHALL require exactly one Pkginfo in the tar of the Control_Stream, and exactly one line of the
   form `datahash = <hex>` in it with 64 lowercase hexadecimal digits. IF the Pkginfo is absent, appears twice, has no
   `datahash` line, or has a `datahash` value that is empty or not 64 lowercase hexadecimal digits, THEN THE
   Alpine_Module SHALL raise a verification error.
5. THE Alpine_Module SHALL compute the SHA-256 digest of the compressed bytes of the Data_Stream and SHALL accept the
   file only if it equals the Datahash.
6. THE Alpine_Module SHALL perform the check of criterion 3 before the check of criterion 5, and SHALL NOT decompress
   the Data_Stream or parse its tar before both checks have succeeded.
7. THE Alpine_Module SHALL NOT use the content of the Apk_Signature_Stream as a source of trust. The trust chain is the
   verified index, then `C:`, then the Datahash.
8. IF a check fails, THEN THE Alpine_Module SHALL raise a verification error that names the package and the failed
   check and does not contain any byte of the file.
9. THE Alpine_Module SHALL return a Verified_Apk that holds the Data_Stream's tar built from the same in-memory bytes
   that the checks hashed, so that replacing or editing the file on disk after the call does not change what an
   extraction from the Verified_Apk produces.
10. WHEN a Data_Stream is replaced by a different valid gzip stream, or the Control_Stream and the Data_Stream of a
    valid Apk_File are exchanged, THE Alpine_Module SHALL raise a verification error.
11. FOR ALL byte positions inside the Control_Stream or the Data_Stream of a synthetic Apk_File, replacing the byte by
    its bitwise complement SHALL make the Alpine_Module raise a verification error (the tamper property).
12. FOR ALL prefix lengths of a synthetic Apk_File from 0 to its length minus 1, THE Alpine_Module SHALL raise a
    verification error (the truncation property).

### Requirement 10: Safe member extraction

**User Story:** As the airlock developer, I want one hardened function that writes archive members below a root and
nowhere else, so that a crafted name, a planted symlink or a link member cannot make the build write or read outside the
tree it is assembling.

#### Acceptance Criteria

1. WHEN the Member_Extractor receives a member name, THE Member_Extractor SHALL remove every leading `./` and any
   trailing `/`, and SHALL skip a member whose name is then empty or `.`. IF the normalized name is absolute, holds a
   `..` component, holds an empty component, holds a NUL byte or has a component longer than 255 bytes, THEN THE
   Member_Extractor SHALL raise an extraction error and write nothing.
2. THE Member_Extractor SHALL accept regular files, directories, symlinks and hard links, and IF a member has any other
   type (device, FIFO, socket, or another type), THEN THE Member_Extractor SHALL raise an extraction error.
3. IF any existing ancestor of a member's destination below the Destination_Root is a symlink, THEN THE Member_Extractor
   SHALL raise an extraction error and SHALL create, change or read nothing through that symlink, whether the symlink
   points outside the Destination_Root, points inside it, or dangles, and whether an earlier member or an earlier run
   created it.
4. IF the Destination_Root is missing, is a symlink or is not a directory, or an existing ancestor of a member's
   destination is not a directory, THEN THE Member_Extractor SHALL raise an extraction error and write nothing. WHEN an
   ancestor is missing, THE Member_Extractor SHALL create it with mode 0755.
5. WHEN a regular-file member arrives, THE Member_Extractor SHALL remove an existing file or symlink at the destination
   without following it, SHALL create the new file with exclusive creation and without following a symlink, and SHALL
   write exactly the bytes of the member. IF the destination is an existing directory, THEN THE Member_Extractor SHALL
   raise an extraction error and remove nothing.
6. IF a regular-file member yields fewer bytes than its declared size, THEN THE Member_Extractor SHALL raise an
   extraction error and remove the partial file.
7. WHEN a directory member arrives, THE Member_Extractor SHALL create the directory or accept an existing real
   directory. IF the destination is an existing symlink or an existing non-directory, THEN THE Member_Extractor SHALL
   raise an extraction error.
8. WHEN a symlink member arrives, THE Member_Extractor SHALL create a symlink with the member's target text unchanged,
   including an absolute target such as `/bin/busybox` and a dangling target, replacing an existing file or symlink at
   the destination without following it, and SHALL never follow the symlink during the build. IF the target is empty or
   holds a NUL byte, or the destination is an existing directory, THEN THE Member_Extractor SHALL raise an extraction
   error.
9. WHEN a hard-link member arrives, THE Member_Extractor SHALL normalize the link name by criterion 1 and SHALL create
   an independent copy of the regular file that the link name designates below the Destination_Root, with the member's
   mode. IF that file is absent, is not a regular file, or lies below a symlink, THEN THE Member_Extractor SHALL raise
   an extraction error. The result SHALL have a link count of 1.
10. THE Member_Extractor SHALL apply the low 12 permission bits (mode & 0o7777) of each file and directory member. WHEN
    a directory member with mode 0555 is followed by a member below it, or a later archive adds a member to a directory
    that an earlier archive left read-only, THE Member_Extractor SHALL extract that member, and each directory SHALL end
    with the mode of the last member that named it once the caller has finished (requirement 16 criterion 6).
11. THE Member_Extractor SHALL NOT change the owner or group of anything it writes and SHALL NOT write extended
    attributes.
12. IF two members of one extraction, or a member and an existing entry, produce a Collision in one directory without
    being the same name, THEN THE Member_Extractor SHALL raise an extraction error that names both names.
13. WHEN the Member_Extractor raises an error that includes a name taken from an archive, THE Member_Extractor SHALL
    write the name in its `ascii()` form, so that control characters and non-ASCII bytes appear escaped.
14. FOR ALL sequences of up to 12 members that a seeded generator produces from the names `a`, `b`, `..`, `.`, the empty
    name and `link`, the types file, directory, symlink (targets `/outside`, `../outside`, `a`, `link`) and hard link,
    and an initial tree that may hold a symlink, THE Member_Extractor SHALL leave a sentinel file outside the
    Destination_Root unchanged, SHALL create no path outside the Destination_Root, and SHALL raise an error for every
    member that would have written through a symlink (the confinement property, checked over at least 500 sequences).
15. THE Kernel_Fetcher SHALL extract through the Member_Extractor, and THE Rootfs_Builder SHALL apply criteria 3, 4, 5,
    7 and 12 to its overlay copy of requirement 16 (whose symlink rule is requirement 16 criterion 8), so that the
    Test_Suite's escape tests hold for each entry point.

### Requirement 11: Kernel fetch and extraction

**User Story:** As the airlock developer, I want the kernel and its modules taken from one verified `linux-virt` package
and swapped in whole, so that a failed or interrupted run never leaves a kernel whose modules do not match it.

#### Acceptance Criteria

1. WHEN the Kernel_Fetcher runs, THE Kernel_Fetcher SHALL read `ALPINE_BRANCH` from the PINS_File, load the verified
   `main` index through the Alpine_Module, and select the one Index_Record with `P:linux-virt` and `A:aarch64`. IF no
   such record or more than one exists, THEN THE Kernel_Fetcher SHALL end with Exit_Status 1.
2. THE Kernel_Fetcher SHALL download `linux-virt-<V>.apk` and verify it as requirement 9 says, and SHALL extract
   nothing from an unverified file.
3. THE Kernel_Fetcher SHALL extract only the members whose normalized path is `boot/<name>` with `<name>` beginning
   with `vmlinuz`, `boot/<name>` with `<name>` beginning with `config`, or a path whose first two components are `lib`
   and `modules`, and SHALL skip every other member, including `boot/System.map-*`, `boot/dtbs-virt/` and `usr/`.
4. THE Kernel_Fetcher SHALL extract into Kernel_Staging through the Member_Extractor, so that the symlink member
   `lib/modules/<release>/vmlinuz` with the absolute target `/boot/vmlinuz-virt` is created as a symlink and is never
   followed.
5. WHEN the extraction has finished, THE Kernel_Fetcher SHALL check that exactly one directory
   `Kernel_Staging/lib/modules/*-virt` exists and that each module of the Module_Set exists exactly once below it as a
   regular file named `<module>.ko.gz`. IF the check fails, THEN THE Kernel_Fetcher SHALL end with Exit_Status 1 and
   name the module or the directory count.
6. THE Kernel_Fetcher SHALL write the `V:` field of the Index_Record and one `\n` to the Kernel_Version_File in
   Kernel_Staging as the last file it writes there.
7. THE Kernel_Fetcher SHALL unwrap the Zboot_Image `Kernel_Staging/boot/vmlinuz*` (exactly one such file) by
   requirement 12 into `Cache_Dir/Image.new`.
8. WHEN a run starts, THE Kernel_Fetcher SHALL remove a `kroot.new`, `kroot.old` and `Image.new` that an earlier run left,
   without following symlinks.
9. WHEN every step before the swap has succeeded, THE Kernel_Fetcher SHALL rename an existing `kroot` to `kroot.old`,
   rename Kernel_Staging to `kroot`, rename `Image.new` to `Image`, and remove `kroot.old`, in that order.
10. IF any step before the swap fails, THEN THE Kernel_Fetcher SHALL remove Kernel_Staging and `Image.new`, and SHALL
    leave an existing `kroot/` and `Image` byte-identical.
11. WHEN a run was interrupted between the two renames of criterion 9, THE Kernel_Fetcher SHALL on its next run complete
    and leave a complete `kroot/` and a matching `Image`.
12. WHEN the Kernel_Fetcher runs twice with the same pins and the same mirror content, THE outputs SHALL be identical:
    the same relative paths, types, modes, symlink targets and file bytes in `kroot/`, and the same bytes in `Image`.
13. WHEN the Kernel_Fetcher succeeds, THE file `Image` SHALL equal the unwrapped content of the file
    `kroot/boot/vmlinuz*` of the same run, so that the kernel and the modules come from one Apk_File and the vermagic
    of the modules matches the kernel.

### Requirement 12: EFI zboot unwrap

**User Story:** As the airlock developer, I want the EFI zboot kernel unwrapped into the raw arm64 `Image` that
Virtualization.framework boots, and anything else refused, so that the VM never receives a wrapped or damaged kernel.

#### Acceptance Criteria

1. WHEN the Kernel_Fetcher unwraps a file whose bytes 0 to 1 are `MZ` and bytes 4 to 7 are `zimg`, THE Kernel_Fetcher SHALL
   read the payload offset from the little-endian unsigned 32-bit value at offset 8, the payload size from the one at
   offset 12, and the compression type from the NUL-terminated text that starts at offset 24 and spans at most 32 bytes.
2. IF the file does not have the `MZ` and `zimg` marks, or is shorter than 64 bytes, THEN THE Kernel_Fetcher SHALL end
   with Exit_Status 1, write nothing to `Image.new`, and state that the file is not an EFI zboot image.
3. IF the compression type is not exactly `gzip`, THEN THE Kernel_Fetcher SHALL end with Exit_Status 1, write nothing,
   and state the type that it found.
4. IF the payload size is 0, the payload offset is less than 64, or the offset plus the size is greater than the file
   length, THEN THE Kernel_Fetcher SHALL end with Exit_Status 1 and write nothing.
5. THE Kernel_Fetcher SHALL decompress the payload as one complete gzip stream with no unused byte, up to the
   Decompress_Cap. IF the stream is incomplete, damaged or too large, THEN THE Kernel_Fetcher SHALL end with
   Exit_Status 1 and write nothing.
6. THE Kernel_Fetcher SHALL accept the decompressed bytes only if they are at least 64 bytes long and the bytes at
   offsets 56 to 59 are `ARM\x64`. IF they are not, THEN THE Kernel_Fetcher SHALL end with Exit_Status 1 and write
   nothing.
7. WHEN the checks succeed, THE Kernel_Fetcher SHALL write exactly the decompressed bytes to `Image.new`, with mode 0644.
   Bytes after the payload in the file SHALL NOT affect the output.
8. THE Test_Suite SHALL include a wrapper that builds a Zboot_Image from a payload. FOR ALL payloads that a seeded
   generator produces with the `ARM\x64` mark at offset 56, unwrapping the wrapped payload SHALL return the payload (the
   round-trip property), including when arbitrary bytes follow the wrapped payload.
9. FOR ALL prefix lengths of a wrapped payload from 0 to its length minus 1 that cut into the header or the payload,
   THE Kernel_Fetcher SHALL end with Exit_Status 1 and write nothing (the truncation property).

### Requirement 13: Initramfs build

**User Story:** As the airlock developer, I want an initramfs that holds exactly the guest `/init`, the twelve modules
the guest needs to reach its disk and the host, and four empty mount points, so that the early guest has what it needs
and nothing the host did not choose.

#### Acceptance Criteria

1. WHEN the Initramfs_Builder runs, THE Initramfs_Builder SHALL read the Init_Binary and the Kernel_Root from Cache_Dir
   and SHALL write the Initramfs_File to Cache_Dir.
2. IF the Init_Binary is absent, is a symlink, is not a regular file or is empty, THEN THE Initramfs_Builder SHALL end
   with Exit_Status 1 and write nothing, so that a symlink cannot copy a host file into the archive.
3. IF the Kernel_Root is absent, is a symlink, or holds no Kernel_Version_File, THEN THE Initramfs_Builder SHALL end
   with Exit_Status 1 and write nothing.
4. IF the number of directories `Kernel_Root/lib/modules/*-virt` that are real directories is not exactly one, THEN THE
   Initramfs_Builder SHALL end with Exit_Status 1, write nothing, and state the number it found.
5. IF a module of the Module_Set has no Module_File or more than one Module_File below that directory, or its
   candidate is a symlink, THEN THE Initramfs_Builder SHALL end with Exit_Status 1, write nothing, and name the module.
6. THE Initramfs_Builder SHALL lay out the Initramfs_Staging in a directory that it creates with `mktemp -d` below
   Cache_Dir with mode 0700, and SHALL remove it on success, on failure and on `INT` and `TERM`.
7. THE Initramfs_Staging SHALL hold exactly: `init`, a byte-identical copy of the Init_Binary with mode 0755; the
   directory `modules/` with mode 0755 that holds the twelve Module_Files, each byte-identical to its source, named
   `<module>.ko.gz`, with mode 0644; and the empty directories `proc`, `sys`, `dev` and `workspace` with mode 0755.
8. THE Initramfs_Builder SHALL pack the Initramfs_Staging with `cpio -o -H newc` followed by `gzip -9`, with the member
   names in ascending byte order, into `initramfs.gz.new`, and then rename that file to the Initramfs_File.
9. IF `cpio`, `gzip` or the write of `initramfs.gz.new` fails, THEN THE Initramfs_Builder SHALL end with Exit_Status 1,
   remove `initramfs.gz.new`, and leave an existing Initramfs_File byte-identical. THE Initramfs_Builder SHALL detect a
   failure of `cpio` even though `cpio` is the first command of a pipeline.
10. WHEN the Initramfs_File is decompressed with `gzip -dc` and listed with `cpio -it`, THE listing SHALL consist of
    exactly the 18 names `init`, `modules`, `modules/<module>.ko.gz` for the twelve modules, `proc`, `sys`, `dev` and
    `workspace`, each with or without a leading `./`, and optionally the root entry `.`.
11. WHEN the Initramfs_File is listed with `cpio -itv`, THE mode of `init` SHALL read `-rwxr-xr-x` and THE mode of each
    directory SHALL read `drwxr-xr-x`.
12. WHEN the Initramfs_File is unpacked, THE file `init` and each module file SHALL be byte-identical to their sources.
13. THE Initramfs_Builder SHALL read no file outside Cache_Dir, SHALL make no network access, and SHALL name no module
    that is not in the Module_Set.
14. WHEN the Initramfs_Builder runs twice on the same inputs, THE listings of criteria 10 and 11 SHALL be equal between
    the two runs. THE archive bytes may differ, because `cpio` and `gzip` record times.

### Requirement 14: Rootfs builder inputs and options

**User Story:** As the airlock developer, I want the rootfs builder to validate its options and its pinned input before
it builds anything, so that a typo or a wrong minirootfs fails in seconds and leaves the cache as it was.

#### Acceptance Criteria

1. THE Rootfs_Builder SHALL accept the options `--pkg NAME` (repeatable), `--store DIR`, `--extra SRC DEST`
   (repeatable), `--size-gb N`, `--out PATH`, `--cache DIR`, `--pins FILE` and `--help`, and SHALL end with Exit_Status 2
   on any other argument.
2. THE Rootfs_Builder SHALL accept `--size-gb` only as a decimal integer from 1 to 64, with default 3, and SHALL accept
   a `--pkg` name only if it matches `[A-Za-z0-9][A-Za-z0-9._+:-]*` (a package name or a provided token).
3. IF `--store DIR` does not name an existing real directory, or an `--extra SRC` does not name an existing real file or
   directory, or any of them is a symlink, THEN THE Rootfs_Builder SHALL end with Exit_Status 2.
4. THE Rootfs_Builder SHALL accept an `--extra DEST` only if it is an absolute path with no `.` or `..` component and no
   empty component, is not `/`, and is not `/proc`, `/sys`, `/dev` or `/workspace` nor below one of them.
5. WHERE `--out PATH` is not given, THE Rootfs_Builder SHALL use `Cache_Dir/rootfs.img`. IF `PATH` is an existing
   directory or its parent directory does not exist, THEN THE Rootfs_Builder SHALL end with Exit_Status 2.
6. WHEN option checking has passed, THE Rootfs_Builder SHALL check that `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs` is an
   executable regular file before it downloads anything, and IF it is not, THEN THE Rootfs_Builder SHALL end with
   Exit_Status 1 and tell the user to run `brew install e2fsprogs`.
7. THE Kernel_Fetcher, the Rootfs_Builder, the Pnpm_Fetcher and both Agent_Stagers SHALL, before they extract or
   install anything below Cache_Dir, ensure that `Cache_Dir/go.mod` exists with exactly the content `module cache`
   followed by one newline, so that `go ./...` skips the extracted trees (`structure.md`, "Image pipeline").
8. WHEN the Rootfs_Builder runs, THE Rootfs_Builder SHALL obtain the Minirootfs_Archive from
   `Cache_Dir/dl/<MINIROOTFS>`, downloading it from
   `<Mirror_Base>/<ALPINE_BRANCH>/releases/aarch64/<MINIROOTFS>` when it is absent.
9. THE Rootfs_Builder SHALL read the Minirootfs_Archive from disk once on every run, including a run that finds the file
   in the cache, SHALL compute its SHA-256 digest from those bytes, and SHALL extract only from those same bytes.
10. IF the digest differs from `MINIROOTFS_SHA256`, THEN THE Rootfs_Builder SHALL remove the file from `dl/`, end with
    Exit_Status 1, name the file, extract nothing and create no image.
11. FOR ALL byte positions of a synthetic Minirootfs_Archive, replacing the byte by its bitwise complement SHALL make
    the Rootfs_Builder's minirootfs check fail (the tamper property), and the unmodified archive SHALL pass.

### Requirement 15: Dependency resolution

**User Story:** As the airlock developer, I want the package set computed from the signed indexes by a deterministic,
documented rule, so that the same pins and the same request always install the same packages.

#### Acceptance Criteria

1. WHEN the Rootfs_Builder resolves packages, THE Rootfs_Builder SHALL load the verified indexes of `main` and
   `community` for `ALPINE_BRANCH` through the Alpine_Module, and SHALL use no other source of package data.
2. THE Rootfs_Builder SHALL start from the Default_Package_List followed by the `--pkg` names in the order given, with
   duplicates removed, and SHALL resolve each name as a token of the Provides_Map.
3. THE Provides_Map SHALL map each record's `P` name and each token of its `p:` field to that record, after the token
   loses its version part (the first of `=`, `<`, `>` and `~` and everything after it).
4. WHEN several records supply a token, THE Rootfs_Builder SHALL choose by this total order: records of `main` before
   records of `community`; then a record whose `P` equals the token before a record that only provides it; then the
   larger Provider_Priority; then the `P` that is smaller in byte order. IF the first two records in that order have the
   same `P` and the same Repository, THEN THE Rootfs_Builder SHALL end with Exit_Status 1 and name the ambiguous token.
5. THE Rootfs_Builder SHALL add to the Closure, for each chosen record, the records chosen for every token of its `D:`
   field after the same version stripping, and SHALL skip a token that begins with `!`. THE Rootfs_Builder SHALL NOT
   evaluate version comparisons, because each Repository index holds one version of a package.
6. IF a requested name or a dependency token has no record, THEN THE Rootfs_Builder SHALL end with Exit_Status 1 and
   name the token and the package that needs it.
7. THE Rootfs_Builder SHALL end the resolution even when the dependencies form a cycle, and SHALL include each record
   once.
8. THE Install_Order SHALL be the Closure sorted by `P` in ascending byte order.
9. FOR ALL synthetic indexes that a seeded generator produces, including cyclic ones, THE resolved Closure SHALL contain
   every requested name, SHALL be closed under the `D:` tokens that resolve, SHALL hold no record twice, and SHALL be the
   same for every ordering of the records in the index files (the permutation-invariance property, checked over at
   least 200 indexes).

### Requirement 16: Rootfs tree assembly

**User Story:** As the airlock developer, I want the rootfs tree assembled from the verified minirootfs, the verified
packages and explicitly named host trees, with no script run, so that the image holds exactly what I pinned and nothing
a package could execute at build time.

#### Acceptance Criteria

1. WHEN the Rootfs_Builder starts to assemble, THE Rootfs_Builder SHALL remove an existing Rootfs_Tree without following
   symlinks and create it empty, and IF `Cache_Dir/rootfs` is a symlink, THEN THE Rootfs_Builder SHALL end with
   Exit_Status 1 and remove nothing.
2. THE Rootfs_Builder SHALL extract the Minirootfs_Archive first and then the Data_Stream of each Verified_Apk in the
   Install_Order, each through the Member_Extractor with the Rootfs_Tree as Destination_Root.
3. THE Rootfs_Builder SHALL extract only Data_Streams, SHALL skip every member whose first path component begins with
   `.` (for example `.PKGINFO`, `.SIGN.*`, `.pre-install` and `.post-install`), and SHALL execute no extracted file and
   no install script, trigger or hook.
4. WHEN two packages ship the same path as non-directories, THE later package in the Install_Order SHALL replace the
   earlier one. IF the same path is a directory in one package and a non-directory in the other, THEN THE
   Rootfs_Builder SHALL end with Exit_Status 1.
5. WHEN extraction has finished, THE Rootfs_Builder SHALL ensure that the directories `workspace`, `proc`, `sys`, `dev`,
   `tmp` and `root` exist in the Rootfs_Tree, creating a missing one with mode 0755 (`root` with mode 0700), and SHALL
   set the mode of `tmp` to exactly 1777 regardless of the process umask. IF one of these names exists and is not a real
   directory, THEN THE Rootfs_Builder SHALL end with Exit_Status 1.
6. THE Rootfs_Builder SHALL apply the directory modes of all archives only after the last member of the last archive and
   the overlay copies have been written, so that a read-only directory (for example `var/empty` with mode 0555) does
   not block a later extraction, and each directory ends with the mode of the last member that named it.
7. WHEN `--extra SRC DEST` is given, THE Rootfs_Builder SHALL copy the file or directory tree `SRC` to the guest path
   `DEST` inside the Rootfs_Tree after all packages, and WHEN `--store DIR` is given, THE Rootfs_Builder SHALL copy the
   directory tree `DIR` to the Store_Guest_Path in the same way.
8. THE overlay copy SHALL copy regular files and directories with their low 12 permission bits, SHALL copy a symlink as a
   symlink only if its target is relative and, resolved lexically from the link's directory, stays inside the
   Overlay_Source, SHALL copy a file with more than one link as an independent file, and SHALL end the build with
   Exit_Status 1 for any other entry (an absolute or escaping symlink, a device, a FIFO or a socket). THE overlay copy
   SHALL never follow a symlink and SHALL read no file outside the Overlay_Source.
9. THE Default_Package_List SHALL select packages that supply the programs `node`, `npm`, `python3` with `pip`, `php`
   with `composer`, and a CA certificate bundle that needs no post-install trigger, so that the guest can run the
   `pkg:install` and `agent:code` phases of `product.md`. THE list SHALL be defined once, in the Rootfs_Builder.
10. THE Rootfs_Tree produced by two runs with the same pins, the same mirror content and the same options SHALL be
    identical: the same relative paths, types, mode bits, symlink targets and file bytes.
11. WHEN assembly ends with an error, THE Rootfs_Builder SHALL create no Rootfs_Image and SHALL leave an existing
    Rootfs_Image at `--out` byte-identical.

### Requirement 17: Ext4 image creation

**User Story:** As the airlock developer, I want the tree turned into an ext4 image by Homebrew `mke2fs -d` as the
current user, so that no Docker, no helper VM and no root privilege is needed and a failed build never replaces a good
image.

#### Acceptance Criteria

1. THE Rootfs_Builder SHALL compute Image_Size from `--size-gb` as that value times 1,073,741,824 bytes, and SHALL create
   a sparse file `<out>.new` of exactly that size with mode 0644.
2. THE Rootfs_Builder SHALL run `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs` with the Mke2fs_Argv, with the Rootfs_Tree as
   the argument of `-d` and `<out>.new` as the last argument.
3. WHEN `mke2fs` ends with status 0, THE Rootfs_Builder SHALL rename `<out>.new` to the `--out` path and end with
   Exit_Status 0.
4. IF `mke2fs` ends with a non-zero status, including the case in which the Rootfs_Tree does not fit in the Image_Size,
   THEN THE Rootfs_Builder SHALL remove `<out>.new`, leave an existing file at `--out` byte-identical, and end with
   Exit_Status 1 with a message that states the status.
5. THE Rootfs_Builder SHALL build the argument list in one function that takes the tree, the image path and nothing
   else, so that the Test_Suite can compare the list with the Mke2fs_Argv without running `mke2fs`.
6. THE Rootfs_Builder SHALL build the image without root privilege and without mounting it, and SHALL NOT run `mount`,
   `hdiutil`, `diskutil` or `sudo`.
7. WHERE `--out PATH` names a symlink, THE Rootfs_Builder SHALL replace the symlink by the renamed file and SHALL NOT write
   through it.

### Requirement 18: Fetching pnpm

**User Story:** As the airlock developer, I want the guest's `pnpm` fetched at the pinned version and checked against
the pinned hash before it is unpacked, so that the guest runs the release that I reviewed.

#### Acceptance Criteria

1. WHEN the Pnpm_Fetcher runs, THE Pnpm_Fetcher SHALL read `PNPM_VERSION` and `PNPM_SHA256` from the PINS_File under
   requirement 3 criterion 9.
2. THE Pnpm_Fetcher SHALL download the Pnpm_Tarball from
   `https://github.com/pnpm/pnpm/releases/download/v<PNPM_VERSION>/pnpm-linux-arm64-musl.tar.gz` with `/usr/bin/curl`,
   with `--fail`, `--silent`, `--show-error`, `--location`, `--proto =https`, `--proto-redir =https`,
   `--connect-timeout 30` and `--max-time 900`, into `Cache_Dir/dl/pnpm-v<PNPM_VERSION>-linux-arm64-musl.tar.gz.part`,
   and SHALL download only when the file without `.part` is absent from `dl/`.
3. THE Pnpm_Fetcher SHALL compute the SHA-256 digest of the file with `/usr/bin/openssl dgst -sha256` on every run,
   including a run that finds the file in `dl/`, and SHALL compare it with `PNPM_SHA256` before it unpacks anything.
4. IF the digest differs, THEN THE Pnpm_Fetcher SHALL remove the file, end with Exit_Status 1, name the file, and unpack
   nothing.
5. WHEN the digest of a freshly downloaded `.part` file matches, THE Pnpm_Fetcher SHALL rename it to its final name in
   `dl/`. WHEN the digest of the file at its final name matches, THE Pnpm_Fetcher SHALL unpack it with
   `/usr/bin/tar -xzf`, without the `-P` option, into `Cache_Dir/pnpm.new/`.
6. THE Pnpm_Fetcher SHALL accept the unpacked tree only if `pnpm.new/pnpm` is a regular file with the owner execute bit,
   and the tree holds no symlink, no device, no FIFO and no socket. IF it does not, THEN THE Pnpm_Fetcher SHALL remove
   `pnpm.new`, end with Exit_Status 1 and leave an existing Pnpm_Dir unchanged.
7. WHEN the tree is accepted, THE Pnpm_Fetcher SHALL rename an existing Pnpm_Dir to `pnpm.old`, rename `pnpm.new` to
   Pnpm_Dir, and remove `pnpm.old`, in that order, and SHALL remove a stale `pnpm.new` and `pnpm.old` when it starts.
8. THE Pnpm_Fetcher SHALL NOT run any file from the Pnpm_Tarball.
9. THE Pnpm_Fetcher SHALL accept `--cache DIR` and `--pins FILE`, and SHALL end with Exit_Status 2 on any other argument.

### Requirement 19: Staging the agents

**User Story:** As the airlock developer, I want each agent installed on the host from its committed lockfile with
scripts disabled, for the guest's platform only, so that staging runs no package code on my Mac and puts exactly the
reviewed packages in the image.

#### Acceptance Criteria

1. WHEN `stage-agent.sh` runs, THE Agent_Stager SHALL copy the three files of `image/pins/agent/` into a fresh
   directory `Cache_Dir/agent.new/` and run `pnpm install --frozen-lockfile --ignore-scripts` there. WHEN
   `stage-opencode.sh` runs, THE Agent_Stager SHALL do the same with `image/pins/opencode/` and `Cache_Dir/opencode.new/`.
2. THE Agent_Stager SHALL run `pnpm` with the arguments `install`, `--frozen-lockfile` and `--ignore-scripts` and with no
   other install-changing option, and SHALL NOT run `npm` or `npx`.
3. THE Agent_Stager SHALL leave every file below `image/pins/` byte-identical and SHALL create no `node_modules`
   directory there.
4. IF `pnpm` is not found at start, THEN THE Agent_Stager SHALL end with Exit_Status 1, tell the user to run
   `brew install pnpm`, and create or change nothing in Cache_Dir.
5. IF `pnpm install` ends with a non-zero status, including a lockfile that does not match its `package.json`, THEN THE
   Agent_Stager SHALL remove `agent.new` (or `opencode.new`), end with Exit_Status 1, and leave an existing staged
   directory unchanged.
6. WHEN the install succeeds, THE Agent_Stager SHALL rename an existing `agent` (or `opencode`) directory to `.old`,
   rename the `.new` directory to `agent` (or `opencode`), and remove the `.old` directory, in that order, and SHALL
   remove a stale `.new` and `.old` when it starts.
7. THE Agent_Stager SHALL accept `--cache DIR` and SHALL end with Exit_Status 2 on any other argument.
8. THE staged directories `Cache_Dir/agent/` and `Cache_Dir/opencode/` SHALL be the Overlay_Sources that a later
   `--extra` option names. Their guest destinations and the guest `PATH` belong to the `cmd/airlock-init` and `Makefile`
   specs.

### Requirement 20: Benchmark fixture and script

**User Story:** As the airlock developer, I want a pinned, roughly 490-package install fixture and a script that times
it offline in the guest, so that I can measure the effect of the 9P cache mode and of fsync policy on a real install.

#### Acceptance Criteria

1. THE Bench_Dir SHALL hold exactly the regular files `package.json`, `pnpm-workspace.yaml` and `pnpm-lock.yaml`.
2. THE `package.json` of the Bench_Dir SHALL be a JSON object with `"private": true`, at least one dependency at an
   exact version as requirement 5 criterion 2 defines, and no `scripts`, `packageManager` or `devEngines` key.
3. THE `pnpm-workspace.yaml` of the Bench_Dir SHALL contain Supported_Architectures, so that a store filled on macOS holds
   the packages that the guest installs.
4. THE `pnpm-lock.yaml` of the Bench_Dir SHALL satisfy requirement 5 criterion 5 and SHALL list at least 441 and at most
   539 package entries (490 plus or minus 10 percent).
5. WHEN the Bench_Script runs, THE Bench_Script SHALL copy the three fixture files into a work directory below Cache_Dir,
   run `pnpm fetch` there into the Bench_Store, build a benchmark image with the Rootfs_Builder using `--store
   <Bench_Store>` and `--out <Cache_Dir>/bench-rootfs.img`, and then time the guest command
   `pnpm install --frozen-lockfile --ignore-scripts --offline --store-dir /opt/pnpm-store` through the `airlock`
   binary.
6. THE Bench_Script SHALL leave every file of the Bench_Dir byte-identical, SHALL write only below Cache_Dir, and SHALL
   make network access only in the `pnpm fetch` step.
7. WHEN the timed install ends, THE Bench_Script SHALL print one line `bench: install <seconds>s` that holds the elapsed
   wall-clock time, and SHALL end with Exit_Status 0 if the install exited with status 0 and with Exit_Status 1
   otherwise.
8. IF the `airlock` binary that the Bench_Script is told to use is missing or not executable, THEN THE Bench_Script SHALL
   end with Exit_Status 1 before it fetches or builds anything, and state the reason.
9. THE Bench_Script SHALL run `pnpm` only with `--frozen-lockfile` and `--ignore-scripts` for installs, and SHALL NOT run
   `npm` or `npx`.
10. WHILE the `cmd/airlock` spec has not fixed how `airlock run` finds its binary and selects an image, THE Bench_Script
    SHALL take the absolute path of the binary from its first argument and SHALL NOT select an image on its own.

### Requirement 21: Required offline test cases

**User Story:** As the airlock developer, I want the offline suite to attack every verification step with synthetic keys
and archives and to pair each attack with a passing control, so that a green run shows the checks work and not merely
that nothing was tried.

#### Acceptance Criteria

1. THE Test_Suite SHALL create every key, Index_Archive, Apk_File, Minirootfs_Archive, Zboot_Image and tar it uses in a
   Temp_Dir from generated bytes. THE Test_Suite SHALL create each RSA key pair with `/usr/bin/openssl genrsa` and
   `/usr/bin/openssl rsa -pubout` at run time, and SHALL store no key, signature or downloaded archive in the repository.
2. THE Test_Suite SHALL include a Positive_Control for each rejection test: a valid signed synthetic index and a valid
   synthetic Apk_File that the Alpine_Module accepts, and a valid member sequence that the Member_Extractor writes.
3. THE Test_Suite SHALL include a test for a tampered index: one byte of the Index_Content_Stream changed, with the
   expectation of a verification error and no records.
4. THE Test_Suite SHALL include a test for an unknown key: a valid signature whose Key_Name has no file in the Key_Dir.
5. THE Test_Suite SHALL include a test for a Key_Name with a slash, in the forms `a/b.pub`, `../k.pub`, `/abs/k.pub`,
   `a\b.pub` and `.hidden.pub`, in which a key that matches the signature exists at the path the Key_Name spells outside
   the Key_Dir. THE test SHALL show that the Alpine_Module raises a verification error, and that the same key under a
   valid name inside the Key_Dir verifies (the vacuity check).
6. THE Test_Suite SHALL include a test for a swapped data stream: the Data_Stream replaced by another valid gzip stream,
   and the Control_Stream and the Data_Stream exchanged.
7. THE Test_Suite SHALL include a test for a missing `datahash`: no Pkginfo, a Pkginfo without a `datahash` line, a
   `datahash` of 63 digits, and a `datahash` in uppercase hexadecimal.
8. THE Test_Suite SHALL include the truncation property of requirement 7 criterion 13 and of requirement 9 criterion 12,
   and tests of an Index_Archive with one and with three Gzip_Streams, of an Apk_File with one, two and four
   Gzip_Streams, and of each of them with bytes after its last stream.
9. THE Test_Suite SHALL include tests of the digest choice: an index signed with SHA-256 under the prefix
   `.SIGN.RSA256.` is accepted, an index signed with SHA-1 under `.SIGN.RSA256.` is rejected, and an index under
   `.SIGN.DSA.` is rejected.
10. THE Test_Suite SHALL include `extract_member` tests for a directory-symlink escape: a symlink member with the target
    `/outside` or `../outside` followed by a member below it, the same with a symlink that exists before the extraction, a
    symlink to a directory inside the root, and a dangling symlink. Each test SHALL assert the error, that the sentinel
    outside the Destination_Root is unchanged, and that no path was created outside it.
11. THE Test_Suite SHALL include `extract_member` tests for an absolute name, a `..` name, a leaf symlink to an outside
    file that a later regular-file member replaces without writing through, a hard link to an absent file, to a
    directory and to a file below a symlink, a Collision by case and by Unicode normalization, a device member, a
    directory member with mode 0555 followed by a child, and a second archive into a read-only directory.
12. THE Test_Suite SHALL include tests of the Rootfs_Builder for the Mke2fs_Argv, the resolution rules of requirement 15
    (order, ambiguity, a missing token, a cycle), the `go.mod` content, the mode 1777 of `tmp` under the process umask
    077, the `--size-gb` range, the Minirootfs_Archive digest mismatch, the skipping of dot-prefixed members, the overlay
    copy rules and every option error with Exit_Status 2 and nothing created in Cache_Dir.
13. THE Test_Suite SHALL include tests of the Kernel_Fetcher for the member selection of requirement 11 criterion 3, the
    symlink member `lib/modules/<release>/vmlinuz`, the module check, the Kernel_Version_File, the swap, the failure
    that leaves the previous outputs unchanged, and the zboot cases of requirement 12.
14. THE Test_Suite SHALL include tests that run the Initramfs_Builder on a synthetic Cache_Dir: the exact 18-name listing,
    the modes, byte-identical contents, a symlinked `init`, a missing module, a duplicated module, two `*-virt`
    directories, a failed output write that leaves the previous file unchanged, and the `PATH` test of requirement 2
    criterion 10.
15. THE Test_Suite SHALL include tests that run the Pnpm_Fetcher offline on a pre-seeded `dl/` file with a synthetic
    PINS file: a file whose digest matches is unpacked into `pnpm/`, a file whose digest differs makes the script end
    with Exit_Status 1 and unpack nothing, and a tarball with a symlink is refused.
16. THE Test_Suite SHALL include tests that run each Agent_Stager with a fake `pnpm` first on `PATH` that records its
    arguments: the arguments are exactly `install`, `--frozen-lockfile` and `--ignore-scripts`, `image/pins/` is
    unchanged, a failing `pnpm` leaves an existing staged directory unchanged, and a missing `pnpm` ends with
    Exit_Status 1. THE Test_Suite SHALL also show that the Bench_Script ends with Exit_Status 1, before any fetch or
    build, when the path of the `airlock` binary is missing.
17. THE Test_Suite SHALL include static tests of the Pins_Dir, the Key_Dir, the Bench_Dir, the Shell_Scripts and the
    Python_Scripts for requirement 2, requirement 3 criteria 1 to 6 and 11, requirement 4 criteria 2 to 5, requirement 5
    criteria 1 to 3 and 5, and requirement 20 criteria 1 to 4.

### Requirement 22: Test discipline, rule register and mutation run

**User Story:** As the airlock developer, I want the offline suite to be hermetic, free of skips, and able to prove that
each security rule has a test that fails when the rule is removed, so that a green run proves something.

#### Acceptance Criteria

1. WHEN the Offline_Suite_Command runs from Repo_Root in Host_Env, THE Test_Suite SHALL exit with status 0 with no
   failure, no error and zero skipped tests, and SHALL finish within 300 seconds.
2. THE Test_Suite SHALL contain no `unittest.skip`, `skipIf`, `skipUnless`, `skipTest` or `expectedFailure`, so that the
   run cannot report a skip. A test whose tool is missing SHALL fail with a message that names the tool.
3. THE Test_Suite SHALL make no network access: each test case SHALL run with socket connection attempts replaced by an
   error, and SHALL replace the download function of the Alpine_Module by a function that fails the test.
4. THE Test_Suite SHALL set `HOME`, `AIRLOCK_STATE`, `AIRLOCK_HOME` and `AIRLOCK_CACHE` to paths below a Temp_Dir for every
   test that touches files, and SHALL NOT read or write the real home directory, the real Keychain or the real state
   directory.
5. WHEN the Offline_Suite_Command has ended, THE tree below `image/` and `testdata/` SHALL hold no file that it did not
   hold before, except Python bytecode below `image/__pycache__/`.
6. THE Test_Suite SHALL include, for each criterion of this document that begins with `IF`, a test that triggers the
   condition and asserts the result that the criterion states and that Cache_Dir and the destination tree are unchanged
   except as the criterion states.
7. THE Test_Suite SHALL include, for each criterion of this document that begins with `FOR ALL`, a property test that
   draws its cases from `random.Random` with fixed seeds, runs at least the number of cases that the criterion names (and
   at least 200 where it names none), and prints the seed and the failing case when it fails.
8. Each module of the Test_Suite that tests a security rule SHALL define `SECURITY_RULES`, the Security_Rule_Register
   of that module.
9. THE `SECURITY_RULES` of the Test_Suite SHALL together contain an entry for each of: requirement 3 criterion 8;
   requirement 6 criterion 7; requirement 7 criteria 1, 3, 4, 5, 7 and 9; requirement 8 criterion 2; requirement 9
   criteria 1, 3, 4, 5 and 6; requirement 10 criteria 1, 3, 5, 8, 9 and 12; requirement 11 criteria 3 and 10;
   requirement 12 criteria 3 and 6; requirement 13 criteria 2, 5 and 9; requirement 14 criterion 10; requirement 15
   criterion 4; requirement 16 criteria 3 and 5; requirement 17 criterion 4; requirement 18 criteria 3, 4 and 6;
   requirement 19 criteria 2 and 3.
10. Each entry of the Security_Rule_Register SHALL name the criteria it states, one or more tests of the Test_Suite that
    catch the rule's removal, the file below `image/` to mutate, an old text that occurs exactly once in that file, and
    the replacement text that removes or inverts the rule.
11. THE Mutation_Run SHALL, for each entry, copy `image/` (without `cache/`) to a Temp_Dir, apply the entry's mutation to
    the copy, run the named tests against the copy in a child process with a limit of 120 seconds and with its process
    group killed on expiry, and assert that at least one named test fails. THE Mutation_Run SHALL first run the named
    tests against the unmutated copy and assert that they pass.
12. IF the old text of an entry does not occur exactly once, the named tests do not exist, or the child process times
    out, THEN THE Mutation_Run SHALL fail with a message that names the entry.
13. THE Mutation_Run SHALL leave the real files below `image/` byte-identical.
14. WHEN the Secret_Scan runs from Repo_Root after this feature is complete, THE Secret_Scan SHALL exit with status 0
    and write nothing to standard output or standard error. THE Feature SHALL contain no credential and no private key,
    and SHALL carry `airlock:allow-secret` with a reason on any line that holds a deliberate fake.
15. WHEN `python3 scripts/kiro-layering-check.py`, `python3 scripts/kiro-confinement-check.py` and
    `sh scripts/kiro-go-check.sh` run from Repo_Root in Go_Env after this feature is complete, THE three scripts SHALL
    each exit with status 0 and write nothing to standard output or standard error.

### Requirement 23: Conditional verification with the network and e2fsprogs

**User Story:** As the airlock developer, I want a documented set of real runs that I can do when the network and
e2fsprogs are present, so that the pinned inputs, the kernel, the image and `fsck.ext4` are confirmed against the real
Alpine repository and not only against synthetic data.

#### Acceptance Criteria

1. WHERE the network is available, THE Conditional_Verification SHALL run `python3 image/fetch-kernel.py` from Repo_Root
   and SHALL show Exit_Status 0, a regular file `image/cache/Image` whose bytes 56 to 59 are `ARM\x64`, a regular file
   `image/cache/kroot/VERSION` that holds the `V:` value of the current `linux-virt` record and a newline, exactly one
   directory `image/cache/kroot/lib/modules/*-virt`, and the twelve Module_Files below it.
2. WHERE the network is available, THE Conditional_Verification SHALL run the Kernel_Fetcher a second time and SHALL show
   that `Image` has the same SHA-256 digest and that `kroot/` holds the same relative paths, types, modes, symlink targets
   and file digests (the idempotence of requirement 11 criterion 12).
3. WHERE the Init_Binary or any regular file serving as a placeholder exists at `image/cache/init`, THE
   Conditional_Verification SHALL run `sh image/build-initramfs.sh` and SHALL show Exit_Status 0 and the 18-name listing of
   requirement 13 criterion 10.
4. WHERE the network is available and `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs` exists, THE Conditional_Verification
   SHALL run `python3 image/build-rootfs.py` and SHALL show Exit_Status 0, a file `image/cache/rootfs.img` of exactly
   3,221,225,472 bytes, and Exit_Status 0 from `/opt/homebrew/opt/e2fsprogs/sbin/fsck.ext4 -fn image/cache/rootfs.img`.
5. WHERE the commands of criterion 4 have succeeded, THE Conditional_Verification SHALL show with
   `/opt/homebrew/opt/e2fsprogs/sbin/dumpe2fs -h` that the volume label is `airlock-root`, and with
   `/opt/homebrew/opt/e2fsprogs/sbin/debugfs -R 'stat /tmp'` that the mode of `/tmp` is 1777 and that `/workspace`,
   `/proc`, `/sys`, `/dev` and `/root` exist.
6. WHERE `go` is available, THE Conditional_Verification SHALL run `go list ./...` from Repo_Root in Go_Env after the
   steps above and SHALL show that no listed package has an import path below `image/cache`.
7. WHERE the network is available, THE Conditional_Verification SHALL audit the pins: `MINIROOTFS_SHA256` equals the
   digest in the `.sha256` file that Alpine publishes next to the minirootfs, `PNPM_SHA256` equals the digest that the
   `pnpm` project publishes for `pnpm-linux-arm64-musl.tar.gz` of the pinned release, and each file of the Key_Dir is
   byte-identical to the same-named file in the `alpine-keys` package of the pinned branch.
8. WHERE the network and `pnpm` are available, THE Conditional_Verification SHALL run `sh image/fetch-pnpm.sh`,
   `sh image/stage-agent.sh` and `sh image/stage-opencode.sh`, SHALL show Exit_Status 0 for each, SHALL show that
   `git diff --exit-code image/pins` reports no change, and SHALL show the lockfile regeneration check of requirement 5
   criterion 7.
9. IF the network, `pnpm` or `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs` is unavailable, THEN THE verification record
   SHALL list each omitted check as not run, and SHALL NOT report the step 6 check of `structure.md` as met.
