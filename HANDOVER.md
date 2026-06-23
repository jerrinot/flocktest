# Handover: confirming the root cause of docker/for-mac#7004 (flock over VirtioFS)

**Audience:** an agent (or engineer) running on **macOS with Docker Desktop**.
**Why you:** the investigation below was done from a **Linux** host and validated everything
that can be validated from source. Exactly **one** premise remains unconfirmed, and it can
only be settled on a Mac. Your job is to run a small, deterministic experiment matrix and
report back which hypothesis it confirms.

---

## 1. The bug (context)

Upstream issue: **docker/for-mac#7004** — "Multiple threads can acquire exclusive flock() with VirtioFS".
Reproducer repo: this repo (`github.com/jerrinot/flocktest`). The original `main.c` does, in two threads:

```c
int fd  = open("/var/shared/file", O_CREAT | O_RDWR, 0644);
int res = flock(fd, LOCK_EX | LOCK_NB);
```

Observed:

| Filesystem under `/var/shared`        | Result                                   | Correct? |
|---------------------------------------|------------------------------------------|----------|
| container overlay2 (no bind mount)    | one `res=0`, one `res=-1` (EWOULDBLOCK)  | ✅ yes   |
| **VirtioFS** bind mount               | **both `res=0`** (two exclusive locks!)  | ❌ BUG   |
| gRPC-FUSE bind mount                  | one `res=0`, one `res=-1`                | ✅ yes   |

Two extra facts that are the crux of the diagnosis:
- The bug appears **only when the file does not already exist** (created this run via `O_CREAT`).
  Subsequent runs (file already present) lock correctly.
- The bug appears **only with VirtioFS**. gRPC-FUSE is always correct.

Environment in the report: Docker Desktop 4.24.0, macOS arm64, guest kernel `6.4.16-linuxkit`.
The issue is still **open/unfixed** through at least Docker Desktop 4.78 (2026).

---

## 2. The correct behaviour being violated

`flock()` locks are owned by the **open file description (OFD)** — the kernel `struct file` —
not by the fd number or the process. Two *separate* `open()` calls produce two *separate* OFDs.
Per `man flock(2)`: fds obtained from independent `open()`s "are treated independently by
flock()… an attempt to lock using one may be denied by a lock placed via another."

So the **only** correct outcome for the reproducer is **one `res=0` and one `res=-1`/`EWOULDBLOCK`**.
overlay2 shows exactly that. VirtioFS granting two `LOCK_EX` is a true violation — not a print
race (each thread captures its `fd`/`res` before printing) and not an unchecked-`open()` artifact
(a failed open gives `res=-1`/`EBADF`, never `res=0`).

---

## 3. What we already established (research summary)

The full analysis lives in the multi-agent investigation; here is the distilled, **source-validated** core.

### 3a. The decisive deduction — the fault is necessarily host-side

The Linux **guest** has exactly two flock behaviours, and the branch point is a single flag,
`fc->no_flock`. Verified verbatim against `fs/fuse/file.c` (v6.4):

```c
static int fuse_file_flock(struct file *file, int cmd, struct file_lock *fl)
{
    struct fuse_conn *fc = get_fuse_conn(file_inode(file));
    int err;
    if (fc->no_flock) {
        err = locks_lock_file_wait(file, fl);     // (A) enforce LOCALLY in the guest VFS
    } else {
        struct fuse_file *ff = file->private_data;
        ff->flock = true;
        err = fuse_setlk(file, fl, 1);            // (B) FORWARD to the server (FUSE_SETLK|FUSE_LK_FLOCK)
    }
    return err;
}
```

And `fc->no_flock` is set **solely** from the server's `FUSE_INIT` reply (verified against
`fs/fuse/inode.c`): it becomes `1` iff the reply lacks `FUSE_FLOCK_LOCKS` (minor ≥ 17). The guest
*always* advertises `FUSE_FLOCK_LOCKS` in `fuse_send_init`. The virtio transport
(`fs/fuse/virtio_fs.c`) contains **no** lock logic.

**Therefore:** gRPC-FUSE and VirtioFS hit the *same* guest kernel code; the only guest-side
flock decision is dictated by the server's INIT reply. A VirtioFS-only failure **cannot** be a
guest-kernel or test-harness bug — it must come from the **host-side server** (Docker Desktop's
VirtioFS server is Apple's **Virtualization.framework** virtiofs implementation, closed source,
running on Darwin/XNU) and/or its capability negotiation. Confidence: **~0.9, source-grounded.**

### 3b. The leading mechanism (confidence ~0.4 on the exact sub-mechanism)

If Apple's server advertises `FUSE_FLOCK_LOCKS`, the guest takes branch **(B)** and forwards both
threads' `flock()`s (each with a distinct per-OFD lock owner) to the server. For a **just-created**
node the server fails to mutually exclude the two owners — its lock state for the brand-new node
isn't yet established/shared across the two near-simultaneous create+open+SETLK transactions — so
both `LOCK_EX` succeed. Once the file exists, opens hit settled lock state and the second lock is
correctly refused. This explains both discriminators (create-only, VirtioFS-only).

### 3c. Hypotheses considered, and what was refuted from source

- **H1 — server advertises flock and mis-arbitrates for a fresh node** → *leading*; the only
  unproven link is "Apple advertises `FUSE_FLOCK_LOCKS`".
- **H2 — two distinct guest inodes for one path (inode aliasing)** → **refuted from source**:
  `O_CREAT` is serialized under the exclusive parent-dir `inode_lock` (`fs/namei.c`), so the guest
  issues exactly one `FUSE_CREATE`; `fuse_iget` dedups strictly by nodeid. Two coexisting in-core
  inodes for one path in one mount is structurally impossible.
- **H3 — server keys exclusion on per-OFD `lock_owner`, collides at create** → a refinement of H1,
  not independent.
- **H4 — per-host-fd `flock()` with host-inode aliasing on create** → weak: genuine host `flock()`
  on two fds of one inode would exclude correctly.
- **H5 — test artifact / generic guest bug** → **refuted**: would also break on overlay2 and
  gRPC-FUSE (same kernel), but both are correct.

### 3d. The single open question for you

> **Does Docker Desktop's VirtioFS mount put the guest on branch (A) or branch (B)?**
> Equivalently: does Apple's server advertise `FUSE_FLOCK_LOCKS`, and is the bug a host-side
> *lock arbitration* failure (same inode, both granted) or something else (e.g. inode identity)?

The experiments below answer this without needing to read Apple's closed source.

---

## 4. Your task — run the experiment matrix

A ready-to-run, instrumented harness is in `diagnostics/`:
- `diagnostics/flock_diag.c` — like the original reproducer but also prints **`st_dev`/`st_ino`**
  and **`errno`** per attempt, and supports single-thread, file-state, POSIX-lock, and blocking modes.
- `diagnostics/Dockerfile` — builds it.
- `diagnostics/run_diags.sh` — runs the whole matrix and tees results to `diagnostics/results-*.txt`.

### Steps

1. Pick a host directory to share, e.g. `mkdir -p ~/shared`.
2. In **Docker Desktop → Settings → General → "Choose file sharing implementation for your
   containers"**, select **VirtioFS**. Apply & restart.
3. Run the matrix:
   ```bash
   ./diagnostics/run_diags.sh ~/shared
   ```
4. Confirm you are actually on VirtioFS (run once and check the mount type):
   ```bash
   docker build -t flockdiag -f diagnostics/Dockerfile .
   docker run --rm -v ~/shared:/var/shared --entrypoint sh flockdiag -c 'mount | grep /var/shared'
   # expect a line of type "virtiofs"  (gRPC-FUSE shows "fuse.grpcfuse")
   ```
5. Switch the setting to **gRPC FUSE**, apply & restart, and run `./diagnostics/run_diags.sh ~/shared`
   again. Keep both result files.

> Tip: `run_diags.sh` repeats the racy cases 5× (`--iters 5`) because the create-window race may
> be intermittent. If `A1` looks correct on all 5, bump `--iters` higher to hunt for the race.

---

## 5. How to read the results (decision tree)

Each line looks like:
```
Thread 1  : fd=3  dev=64769 ino=12 flock(LOCK_EX) res=0
Thread 2  : fd=4  dev=64769 ino=12 flock(LOCK_EX) res=0      <-- BUG if this is also res=0
```

Work through these — they are designed to be individually decisive:

1. **A1 (threaded, fresh, flock)** reproduces the bug? → both `res=0` confirms the report.
   Now look at `dev`/`ino` of the two grants:
   - **same `dev`+`ino`, both `res=0`** ⇒ two OFDs on **one** file, both exclusively locked ⇒
     **host-side lock mis-arbitration** (H1/H3). Inode aliasing (H2/H4) is **killed**.
   - **different `ino`** ⇒ the guest sees two different files ⇒ resurrects inode-identity theories;
     this would contradict the source analysis and is a big finding — capture it carefully.

2. **A2 (sequential, fresh)** — single thread, two `open()`s, no scheduling race:
   - **still both `res=0`** ⇒ the defect is **steady-state per-OFD handling on a fresh node**, not
     a thread race. Strongly favors a deterministic host arbitration bug.
   - **correct here but A1 bug** ⇒ a genuine *concurrency* window in create+open+lock.

3. **A3 (threaded, precreate)** — file created & closed *before* the test, then locked:
   - **correct (one `res=0`)** ⇒ confirms the defect is bound to the **create-this-run** path.
     This is also your **user workaround** (pre-create the file).
   - **still buggy** ⇒ it is not strictly the create op; widen the investigation.

4. **A4 (threaded, existing)** — should be **correct**; it's the "subsequent run" control.

5. **B1 (POSIX `fcntl` locks, fresh)** — is the bug `flock`-specific?
   - **buggy too** ⇒ broader host lock-arbitration problem (POSIX locks travel via
     `FUSE_SETLK` with `FUSE_POSIX_LOCKS`, a different capability) — important scope info.
   - **correct** ⇒ the defect is specific to BSD `flock` handling.

6. **D1 (blocking `LOCK_EX`, fresh)** — no `LOCK_NB`:
   - prints `*** TIMEOUT ***` (process exits 42) ⇒ the 2nd lock **blocked** ⇒ mutual exclusion
     *is* enforced (contradicts A1; investigate timing).
   - both proceed without timeout ⇒ confirms two exclusive locks were really granted.

7. **C1 (overlay2 control)** must be correct in every run. If it isn't, something is wrong with
   the harness/environment — stop and fix that first.

**Most likely outcome (matches the analysis):** A1 buggy with **same dev/ino**; A2 also buggy
(deterministic); A3/A4 correct; C1 correct; gRPC-FUSE run correct throughout. That nails it down to
**host-side flock arbitration on freshly-created nodes in Apple's VirtioFS server**.

### Going further (optional, higher effort)

To directly observe branch (A) vs (B) you'd need to see the FUSE wire / capability flags inside the
linuxkit VM. Options if you want certainty beyond the behavioural matrix:
- Get a shell in the Docker Desktop VM (e.g. `docker run -it --rm --privileged --pid=host justincormack/nsenter1`)
  and inspect `/sys/fs/fuse/connections/` for the virtiofs connection.
- Capture a FUSE trace of the buggy run and check whether `FUSE_SETLK|FUSE_LK_FLOCK` is sent and
  whether both get a success reply (proves branch (B) + host mis-arbitration), or whether **no**
  SETLK is sent at all (proves branch (A) / local emulation — which, given H2 is source-refuted,
  would be surprising and worth deep follow-up).

---

## 6. Report back / update the issue

When done, summarize on **docker/for-mac#7004** (and back to the requester):
- The behavioural matrix result (paste the `diagnostics/results-*.txt` for VirtioFS and gRPC-FUSE).
- The **dev/ino** observation from A1 (same inode + double-grant ⇒ host lock bug, not aliasing).
- Whether A2 (sequential) reproduces (deterministic vs race) and whether A3 (precreate) fixes it.
- Whether B1 (POSIX locks) is also affected.
- State the source-grounded conclusion: the differentiator is host-side (only guest branch point is
  `fc->no_flock`, set from the server's INIT reply), so this is Apple's Virtualization.framework
  virtiofs server. Suggested fix path for Docker: either escalate to Apple, or have Docker Desktop's
  VirtioFS integration **not advertise `FUSE_FLOCK_LOCKS`** to the guest, forcing the race-free
  guest-local emulation path that overlay2/gRPC-FUSE already use correctly.

**Workarounds to mention for affected users:**
- Pre-create the file before concurrent locking (the bug is first-creation-only).
- Use the **gRPC-FUSE** file-sharing backend for flock-dependent workloads.
- Or perform locking on the container's own overlay2 fs rather than the bind mount.

---

## 7. References (validated)

- `man flock(2)` — OFD ownership; independent fds from separate `open()`s.
- Linux `fs/fuse/file.c` — `fuse_file_flock()` branch on `fc->no_flock` (quoted above).
- Linux `fs/fuse/inode.c` — `process_init_reply()` sets `no_flock` from `FUSE_FLOCK_LOCKS`;
  `fuse_send_init()` always advertises `FUSE_FLOCK_LOCKS`.
- Linux `fs/locks.c` — `flock_locks_conflict()` / `flock_make_lock()` (`fl_file == fl_owner == filp`).
- Linux `fs/namei.c` — `O_CREAT` serialized under exclusive parent-dir `inode_lock`.
- Apple Virtualization.framework — `VZVirtioFileSystemDeviceConfiguration` / `VZSharedDirectory`
  (the closed-source host-side virtiofs server used by Docker Desktop's VirtioFS).
- Corroborating create-path concurrency defect class on macOS virtiofs: podman#23061 → docker/for-mac#7059
  (note: that one is an inode-*visibility* bug, suggestive but not identical to this lock bug).

> Caveat carried forward: confidence that the fault is host-side is high and source-grounded;
> confidence in the exact host sub-mechanism is moderate and rests on the one premise (Apple
> advertises `FUSE_FLOCK_LOCKS`) that experiments A1+A2 (same-inode double grant, deterministic)
> strongly corroborate and a FUSE trace would settle outright.
