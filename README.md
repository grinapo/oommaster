# oommaster

A tiny host-side daemon that watches [PSI](https://docs.kernel.org/accounting/psi.html)
pressure per cgroup and kills the right process *inside* a thrashing
Proxmox VE (LXC, cgroup v2) container, before the kernel's own OOM killer
gets around to it and before the host grinds to a halt.

Runs on the **host**, one daemon for all containers — not inside the
container, where `memory.max` always reads `max` and `/proc/meminfo` is
virtualised by lxcfs.

## Why

A container nearing its `memory.max` gets reclaimed aggressively (page
cache, swap, refaults) long before the cgroup OOM killer fires. Symptoms:
stalled tasks, rising load (sometimes host-wide), and the actual culprit
process survives for a long time. In-container OOM daemons (earlyoom,
nohang, ...) can't see the real limit or judge real pressure from inside
the container. oommaster watches from the host side instead.

## How

Per-container PSI triggers (`memory.pressure`, event-driven; polled once a
second only where the kernel refuses a trigger) catch sustained pressure
early. A set of configurable gates (usage %,
unreclaimable memory, swap, refault rate, PSI average) confirm it's worth
acting on before picking a victim process by score and signalling it via
`pidfd`.

**[HOW_IT_WORKS.md](HOW_IT_WORKS.md)** explains all of this in plain words:
what PSI is, what the averages mean, two worked examples with log lines,
and which setting to change when it is too eager or too slow.

## Status

Design v1. Implemented through milestone M4 (CLI, config, cgroup
discovery, `--observe`, PSI triggers + gates, victim selection + rules,
pidfd kill with cooldown/rate-limiting, mlock/capability-drop hardening),
plus the M5 notification hook (`action.hook`).
See [development/dev_state.md](development/dev_state.md) for exact state
and [development/TODO.md](development/TODO.md) for open items; what's
left overall is M5 (optional). Not yet run against a production fleet — use
`--dry-run` / `--observe` to tune before enabling kills.

## Build

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Produces a single static binary (no shared libs, no systemd/dbus
dependency) at `target/x86_64-unknown-linux-musl/release/oommaster`.
`contrib/make_release.sh` assembles a deployable tree (both binaries, see
below, + example config, init scripts, README, ...) under `release/` and
packs it as `release/oommaster-<tag>-<target>.tar.gz`.

### Build options

Four optional features are compiled in by default. Leaving them out
(`cargo build --release --target x86_64-unknown-linux-musl
--no-default-features`, or pick some with `--features hook,observe`)
gives a smaller binary. Since oommaster locks all its memory, a smaller
binary also means less locked RAM on the host. Detection and victim
selection are identical in every build: a minimal build protects
containers just as well. Releases ship both builds, `oommaster` and
`oommaster-minimal`.

| Feature | What you lose without it | Saves |
|---------|--------------------------|------:|
| `hook` | `action.hook` (notification program) | 55 KiB |
| `observe` | `--observe` | 10 KiB |
| `config-dump` | `--list` and the effective-config dump of `--check-config` (it still validates and says `config OK`) | 10 KiB |
| `localtime` | `log_timestamp = local` (the default becomes `utc`) | 5 KiB |

All four together: 616 KB → 536 KB binary, 796 → 708 kB resident memory
(measured against 3 test containers). Using a left-out feature in the
config or on the command line is an error naming the feature, never
silently ignored. `oommaster --version` lists the features of a binary.
Details: [development/feature_gates.md](development/feature_gates.md).

## Install

Each GitHub release has the standalone binaries (`oommaster-<tag>-*.zst`,
`oommaster-minimal-<tag>-*.zst`, `zstd -d` to unpack) and a tarball,
`oommaster-<tag>-x86_64-unknown-linux-musl.tar.gz`, with both binaries, the
annotated example config, the systemd/sysvinit/runit/OpenRC service files,
an example `action.hook` program, this README, the Changelog and the
license. Every file has a `.sha256` next to it. From the unpacked tarball:

```bash
install -Dm755 sbin/oommaster /usr/local/sbin/oommaster
install -Dm640 etc/oommaster.conf.example /etc/oommaster/oommaster.conf   # optional, edit first!
install -Dm644 systemd/oommaster.service /etc/systemd/system/oommaster.service
systemctl daemon-reload && systemctl enable --now oommaster
```

From a source checkout:

```bash
install -Dm755 target/x86_64-unknown-linux-musl/release/oommaster /usr/local/sbin/oommaster
install -Dm640 oommaster.conf.example /etc/oommaster/oommaster.conf   # optional, edit first!
install -Dm644 contrib/oommaster.service /etc/systemd/system/oommaster.service
systemctl daemon-reload && systemctl enable --now oommaster
```

Init scripts for sysvinit, runit and OpenRC are in `contrib/` (`sysvinit/`,
`runit/`, `openrc/` in the tarball) as well.

## Usage

```text
oommaster [-c FILE] [--check-config] [--list] [--observe [VMID]] [--dry-run] [--version] [-v|-q]
```

| Option | What it does |
|--------|--------------|
| `-c FILE` | Config file (default `/etc/oommaster/oommaster.conf`; a missing file means "all defaults"). |
| `--check-config` | Parse and validate the config, print the effective values, exit. Non-zero exit on error. |
| `--list` | Show the containers that would be watched, their memory limits and effective settings. |
| `--observe [VMID]` | Read-only live view (about once a second) of memory use, unreclaimable memory, swap, refaults and pressure, for all containers or one. Use it to pick thresholds. Never kills anything. |
| `--dry-run` | Run the daemon normally, but only log `ev=kill ... dry=true` instead of sending signals. |
| `-v` / `-q` | More / less logging than `log_level` in the config. |

Signals: `SIGHUP` reloads the config (the old one stays active if the new
one is invalid), `SIGUSR1` dumps the per-container state to the log,
`SIGTERM`/`SIGINT` exit cleanly.

Suggested first deployment:

1. `oommaster --list` to check that your containers and limits are found.
2. `oommaster --observe` while your containers do their usual work, and
   once while one of them is under memory pressure.
3. Run the daemon with `--dry-run` for a while and read the
   `ev=kill ... dry=true` lines: is that the process you'd have killed?
4. Drop `--dry-run`.

## Configuration

The config is a simple INI file, by default `/etc/oommaster/oommaster.conf`. It must
not be group- or world-writable. Every setting is optional; the built-in
defaults are chosen to avoid false kills.

The fully commented example is
**[`oommaster.conf.example`](oommaster.conf.example)** in the repository
root. It lists every key with its default value and explains in plain
words what it does and what changing it will feel like. Copy it and
delete what you don't want to change, or start from an empty file.

Sections, from weakest to strongest:

- `[global]` — the daemon itself: log target/level/timestamp format,
  `dry_run`, where the container cgroups live.
- `[defaults]` — detection thresholds, gates, victim selection and action
  settings (signal, `action.cooldown`, kill rate limit) for all containers.
- `[ct.<vmid>]` — overrides for one container, e.g. `enabled = false`.
- `[rule.<name>]` — protect, avoid or prefer processes by `comm`,
  `cmdline`, `uid` or cgroup path, e.g. never kill `postgres`.

After a TERM or KILL has been sent to a process in a container and the
process has exited, that container gets no further signals for
`action.cooldown` (default 30s), so the freed memory can take effect
before oommaster decides whether more needs to be done.

To get notified (mail, chat, ...) when something is killed, set
`action.hook = /absolute/path/to/program` in `[defaults]` (or per
container). oommaster runs it in the background with the details in
`OOMMASTER_*` environment variables and never waits for it; see the
`action.hook` comment in `oommaster.conf.example` for the full list and
[`contrib/oommaster-hook.example.sh`](contrib/oommaster-hook.example.sh)
for a starting point.

Unknown keys are an error, so a typo can't silently disable protection.
Always run `oommaster -c FILE --check-config` after editing, then reload
with `SIGHUP` (`systemctl reload` is not defined; use
`kill -HUP $(pidof oommaster)` or restart the service).

## License

GPL-3.0-or-later, see [LICENSE](LICENSE).
