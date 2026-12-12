# Packaging (Debian/Ubuntu `.deb`)

A `.deb` is built with [`cargo-deb`](https://github.com/kornelski/cargo-deb)
from the `[package.metadata.deb]` block in `Cargo.toml` plus the files in this
directory. CI builds native amd64 and arm64 packages and attaches both to each
`v*` release; to build locally:

```sh
sudo apt-get install -y pkg-config libfuse3-dev      # build deps
cargo install cargo-deb
cargo deb                                            # -> target/debian/file-guard_*.deb
```

## What it installs

| Path | Purpose |
|---|---|
| `/usr/bin/file-guard` | the binary |
| `/lib/systemd/system/file-guard.service` | root daemon (system service) |
| `/lib/systemd/system/file-guard-agent@.socket` | root-anchored agent socket (per user) |
| `/lib/systemd/system/file-guard-agent@.service` | prompt agent, runs as the guarded user |
| `/usr/lib/tmpfiles.d/file-guard.conf` | creates root-owned `/run/file-guard` |
| `/etc/file-guard/config.toml` | config (conffile; guards nothing by default) |
| `/etc/default/file-guard` | daemon environment (set `FILE_GUARD_USER`) |
| `/etc/logrotate.d/file-guard` | monthly audit-log rotation (conffile) |

Runtime deps: `fuse3` for manual unmount and recovery utilities, and `logrotate`
for monthly audit-log rotation. The root daemon mounts FUSE directly through
`mount(2)`.
Recommends: `zenity` 3.16.2+ and `libnotify-bin` for GUI prompts / notifications.

The file-guard units are not enabled or started on install - guarding real
credentials is an explicit opt-in.

The rotation rule covers `/var/lib/file-guard/*.log`, including `access.log`
and `audit.log`. It keeps 12 archives, leaves the newest as `.1`, and gzips
older archives as `.2.gz` through `.12.gz`. Empty and missing logs are skipped;
the new log is root-owned with mode `0644`. No daemon restart is needed.
If you change `log_destination` to another directory or extension, update
`/etc/logrotate.d/file-guard` to match.

## Linux archives

The `x86_64-linux` and `aarch64-linux` release tarballs contain the native
Ubuntu 24.04 build also used by the Debian package. They require glibc 2.39 or
newer and do not require Nix. They contain the executable, `LICENSE`, and
`THIRD_PARTY_NOTICES`; use the Debian package or NixOS module for the systemd
services and configuration.

Release CI extracts each archive and checks the CLI in a clean Ubuntu 24.04
container without Nix before publishing it.

## Release package integration test

Run the published `.deb` in a clean Ubuntu container:

```sh
scripts/test-deb-release.sh
```

The runner resolves the latest GitHub release, verifies its published SHA-256
digest, installs the package matching the host architecture (amd64 or arm64)
with `apt`, and checks its metadata, runtime dependencies, files, modes, systemd
units, tmpfiles rule, CLI behavior, and a
real SQLite/FUSE write, crash-restart, and restore lifecycle. Set
`FILE_GUARD_RELEASE_TAG=v0.1.22` to test a specific release. The FUSE test passes
`/dev/fuse` and `CAP_SYS_ADMIN` into the disposable container; set
`FILE_GUARD_REQUIRE_FUSE=0` to run only the package checks on a host without
FUSE. Before publishing, set `FILE_GUARD_DEB_PATH` and
`FILE_GUARD_RELEASE_TAG` to run the same checks against a local package.
Starting the units under systemd still requires a systemd PID 1 and is reported
as an explicit skip.

## Verify release provenance

Releases include SHA256SUMS and signed SLSA build provenance for every archive
and Debian package, generated with [GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).
Both architectures must pass local package tests and provenance verification
before the workflow publishes the release. The workflow then downloads and tests
the published packages on both architectures.

After downloading an asset, verify it with the GitHub CLI before installing.
Set `tag` to the release you intend to install and `asset` to its downloaded path:

```sh
tag=v0.2.0
asset=file-guard_0.2.0-1_arm64.deb
gh attestation verify "$asset" \
  --repo gantrydev/file-guard \
  --signer-workflow gantrydev/file-guard/.github/workflows/release.yml \
  --source-ref "refs/tags/$tag" \
  --deny-self-hosted-runners
```

Use the exact asset filename from the release. The same command verifies an
amd64 package or either architecture's `.tar.gz`. Add `--source-digest COMMIT_SHA`
to require a specific source commit. To use the attached bundle instead of
fetching the attestation from GitHub, add
`--bundle file-guard-aarch64-linux.sigstore.json` for ARM64 or
`--bundle file-guard-x86_64-linux.sigstore.json` for x86_64.

`sha256sum --ignore-missing --check SHA256SUMS` checks downloaded asset integrity;
it does not replace provenance verification. Releases published before this
workflow change do not have these attestations.

## Setup

For a fresh desktop install, open a terminal in the guarded user's session.
Choose existing credential files and close any tools using them. Preview the
watch list, then apply the same list with sudo.

```sh
file-guard setup ~/.aws/credentials ~/.claude/.credentials.json
sudo --preserve-env=DISPLAY,WAYLAND_DISPLAY,XAUTHORITY file-guard setup --apply ~/.aws/credentials ~/.claude/.credentials.json
```

The preview reads only file metadata. Both the files and their immediate
parent directories must belong to the guarded user. Setup rejects links,
missing files, duplicate watches and oversized files. It creates no allow
rules. Check that every selected path shows as mounted.

`--apply` requires systemd, FUSE and Zenity or KDialog. It sets the guarded
user in `/etc/default/file-guard`, writes the watch list to
`/etc/file-guard/config.toml` and records the display settings in root-only
`/etc/file-guard/agent.env`. It refuses customized files. The agent socket
and daemon start before setup enables them at boot. If a step fails, check
the reported unit and the saved files before proceeding. A failed start can
leave configuration on disk. Changes to display settings after login may
require updating `agent.env` and restarting the agent service.

## Manual setup

Replace `alice` with the user whose credentials are guarded.

1. Tell the daemon which user it guards:
   ```sh
   echo 'FILE_GUARD_USER=alice' | sudo tee -a /etc/default/file-guard
   ```
2. Add the files to guard in `/etc/file-guard/config.toml` (`[[watch]]` blocks).
3. Enable the root-anchored agent socket for that user, and (for GUI prompts)
   give the agent the user's display:
   ```sh
   sudo systemctl enable --now file-guard-agent@alice.socket
   sudo systemctl edit file-guard-agent@alice.service   # add the [Service] env below
   ```
   ```ini
   [Service]
   Environment=DISPLAY=:0
   Environment=XAUTHORITY=/home/alice/.Xauthority
   Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
   ```
4. Start the daemon:
   ```sh
   sudo systemctl enable --now file-guard.service
   ```

## Security topology

This package ships the **hardened** topology by default - the same one the NixOS
module uses. The agent's listening socket (`/run/file-guard/agent.sock`) is
created and held by **root** (PID 1) via systemd socket activation, inside the
root-owned `/run/file-guard` (mode `0755`); the socket is mode `0600`. A same-uid attacker can therefore
neither hijack the socket name nor connect to it to self-approve prompts; the
agent process runs as the guarded user only so GUI dialogs reach their session,
and receives the listening fd rather than creating it.

The daemon's own protection (root-owned `0700` store + audit log under
`/var/lib/file-guard`, unreadable by the guarded user) requires it to run as
**root**, which the system service does.

> Without the socket-activated agent enabled, the daemon has no one to prompt:
> unknown accesses fall back to each file's `default_action` (deny by default).
> The dev-only `file-guard agent` self-bind path (in `$XDG_RUNTIME_DIR`) is *not*
> hardened against same-uid impersonation - use it for testing, not protection.
