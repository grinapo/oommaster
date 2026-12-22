# How oommaster works

This page explains what oommaster does from the first sign of trouble to
the kill, and what the numbers in its log and config mean. You don't need
to know cgroups or kernel internals. Every setting mentioned here is
described in detail in [`oommaster.conf.example`](oommaster.conf.example).

## The problem: running out of memory is slow

You might expect that a container which reaches its memory limit simply
gets a process killed. Usually something worse happens first:

1. The container reaches its limit and the kernel starts to **reclaim**:
   it drops cached files and moves memory to swap.
2. The programs still need much of what was just dropped, so it is read
   back from disk, which pushes something else out.
3. This circle is called **thrashing**. The programs spend their time
   waiting for memory instead of working. Load and disk traffic go up,
   often for the whole host.

As long as the kernel manages to free *something*, it doesn't consider
the container out of memory, so its own OOM killer may take minutes to
act. oommaster detects the thrashing itself and ends it earlier, by
killing one well-chosen process.

## PSI: measuring the waiting

The kernel measures how much time programs lose while waiting for memory.
This is PSI, *Pressure Stall Information*. Each container has its own
numbers, in `/sys/fs/cgroup/lxc/<vmid>/memory.pressure`:

```text
some avg10=42.30 avg60=18.75 avg300=5.00 total=9000000
full avg10=23.10 avg60=9.40 avg300=2.00 total=4000000
```

- **`some`**: at least one task was waiting for memory. The rest of the
  container may have been working normally.
- **`full`**: *every* task that had something to do was waiting. The
  container made no progress at all in that time.
- **`total`**: all the waiting time so far, in microseconds. It only grows.
- **`avg10`, `avg60`, `avg300`**: the percentage of time lost, averaged
  over about the last 10, 60 and 300 seconds. `full avg10=23.10` means
  that the container stood still for about 23% of the last 10 seconds.

High memory *usage* is not pressure. A container can sit at 99% for weeks,
mostly with cached files, and lose no time at all. That is normal and
healthy, and it is why oommaster doesn't look at usage alone.

### What the averages can and can't tell you

The averages are smoothed. They rise gradually when trouble starts and
fall gradually when it ends. For a container that suddenly stands still
half of the time, `full avg10` looks about like this:

| Seconds since the start | 2 | 5 | 10 | 20 | 30 |
|---|--:|--:|--:|--:|--:|
| `full avg10` | 9% | 20% | 32% | 43% | 48% |

A short spike therefore hardly moves the average, which makes it good
evidence that a problem is *lasting*. But it is slow as an alarm bell. So
oommaster uses both: the raw waiting time as the alarm, and the average as
one of the checks before it acts.

## From alarm to kill, step by step

```text
kernel PSI event --> sustain filter --> gates --> choose a victim --> kill --> cooldown
  "it stalled"       "again and         "would a    "which one?"                "let it
                      again?"            kill help?"                             recover"
```

**1. The alarm.** For each container oommaster asks the kernel: "wake me
when all tasks were stalled for 150 ms within 1 second" (`hard.psi_kind`,
`hard.psi_stall`, `hard.psi_window`). Until that happens the alarm costs
nothing. The kernel sends at most one such event per window.

**2. The sustain filter.** One event means little: a backup or a big
allocation can cause it. Only 7 events within 30 seconds count as lasting
pressure (`sustain_events`, `sustain_window`). In a container that stalls
all the time this takes about 7 seconds.

**3. The gates.** Now oommaster reads the container's memory numbers and
asks whether a kill would help. By default *all* of these must be true:

| Gate | Question | Default |
|---|---|--:|
| `gate.usage_pct` | Is the container really near its limit? | 90% |
| `gate.unreclaimable_pct` | Is much of that memory something the kernel can't just drop? | 50% |
| `gate.avg10_pct` | Did the container stand still for a good part of the last 10 seconds? (`full avg10`) | 20% |

If one of them fails, nothing is killed and the sustain filter starts
counting from zero. `gate.avg60_pct`, `gate.swap_pct` and
`gate.refault_rate` are also available, but off by default.

**4. The victim.** Every process in the container gets a score, mainly its
share of the memory limit (RAM plus swap). The highest score loses. The
container's init process and small processes are never chosen, and your
`[rule.*]` sections can protect, spare or prefer others.

**5. The kill.** The chosen process gets `SIGKILL`; the rest of the
container keeps running.

**6. The cooldown.** For the next 30 seconds (`action.cooldown`) nothing
else in that container is killed, so that the freed memory can take
effect. If the pressure continues after that, everything starts again from
the alarm.

### Example: a leaking program

Container 101 has a 4 GB limit, and a Java program in it keeps growing.
(Timestamps are shortened, and some fields are left out.)

```text
14:02:10  ev=pressure ct=101 level=hard events=7/30s source=trigger
14:02:10  ev=gates ct=101 usage_pct=99 unreclaimable_pct=93 avg10_pct=31.2 result=pass
14:02:10  ev=kill ct=101 pid=48211 comm=java rss=3724541952 score=867 signal=Kill dry=false
14:02:10  ev=victim_exit ct=101 pid=48211 after_ms=120 mem_before=4290772992 mem_after=566231040
```

There were seven alarms within 30 seconds, the memory was full of data
that can't be dropped, and the container stood still for about a third of
the time. The Java process held most of the memory, so it was killed. The
database and the web server in the same container kept running.

### Example: a harmless spike

Container 102 runs a backup that reads many files. Its memory fills up
with cached files, and for some seconds the programs have to wait:

```text
03:15:42  ev=pressure ct=102 level=hard events=7/30s source=trigger
03:15:42  ev=gates ct=102 usage_pct=99 unreclaimable_pct=19 avg10_pct=8.7 result=fail
```

Usage is just as high as in the first example. But only 19% of the limit
is memory that can't be dropped, and the average shows that the container
was mostly working. The gates fail and nothing is killed. The `result=fail`
line is only logged with `log_level = debug` (or `-v`).

## When the kernel can't raise the alarm: polling

Sometimes the kernel refuses to set up the alarm of step 1 for a
container, for example because it is out of resources at that moment. If
the pressure file can still be read, oommaster **polls** it instead: once a
second it checks how much `total` has grown. If that reaches
`hard.psi_stall` per `hard.psi_window`, it counts as one event, just as if
the kernel had sent it. All further steps are the same, and there is
nothing to configure.

You can recognise it in the log:

```text
ev=trigger_register ct=101 level=hard fallback=poll error="..."
ev=pressure ct=101 level=hard events=7/30s source=poll
```

Polling protects the container about as well as the kernel's alarm does.
The differences are small: it may notice a stall up to a second later, a
stall that falls across two windows may be missed, and a `psi_window`
shorter than one second is judged by the average over a full second.

The container is polled until it is restarted, its detection settings
change, or oommaster is restarted. `SIGUSR1` logs which method each
container uses at the moment (`hard_source=trigger` or `poll`).

If the kernel provides no PSI at all, there is nothing to poll either.
oommaster then refuses to start, rather than running without protecting
anything. PSI is missing if the kernel was built without `CONFIG_PSI` or
booted with `psi=0` or `cgroup_disable=pressure`; some kernels need `psi=1`
on the kernel command line.

## Which setting do I change?

First watch, then change: `oommaster --observe` shows the live numbers of
your containers, and `--dry-run` logs what would have been killed.

| What you see | What to try |
|---|---|
| It wants to kill during short spikes | Raise `sustain_events`, or raise `gate.avg10_pct` (e.g. to 30). For even more patience set `gate.avg60_pct` (e.g. to 10). |
| It reacts too late, the container hangs for long | Lower `sustain_events` (e.g. to 3, with `sustain_window = 10s`), then `gate.avg10_pct` (e.g. to 10). |
| `ev=pressure` appears, but never a kill | Look at the `ev=gates` lines with `log_level = debug`: they show which number stays below its gate. |
| It chooses the wrong process | Add a `[rule.*]` section with `effect = protect`, `avoid` or `prefer`. |
| Only one container behaves differently | Put the changed settings in its own `[ct.<vmid>]` section. |

Change one thing at a time, and check the file with
`oommaster -c FILE --check-config` before you reload it.
