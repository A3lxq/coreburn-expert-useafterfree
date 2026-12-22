# Fenwick Systems -- coreburnd (expert/useafterfree build)

![banner](banner.jpeg)

**Difficulty: Expert tier.** The sixth box of **Coreburn**, an
8-tier binary-exploitation/pwn ladder -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, auditing "Fenwick Systems," a legacy C-services vendor that
never modernized, one network service per tier, mitigations toggled
on deliberately as the ladder climbs.

This box: a use-after-free, the first bug in the ladder that lives
entirely in a dangling pointer rather than a buffer. `FREE` releases
a heap-allocated `profile` struct but never clears the pointer the
service keeps to it. `GREET` still calls through that pointer
unconditionally. `NOTE` allocates a same-size scratch buffer --
glibc's tcache hands that request back the very chunk `FREE` just
released, so the attacker's own bytes become the dangling profile's
memory. Forge a function pointer in the first 8 bytes, and `GREET`
calls it. 10 real scoring flags, no decoys.

**Mitigations compiled into this build:** NX, canary, PIE, and
**partial RELRO** (new this tier). All four are either stack-frame
or ELF-loader protections -- none of them touch the heap, and none
of them clear or re-validate a pointer after `free()`. Partial RELRO
in particular only hardens specific ELF sections (like `.init_array`)
before `main()` runs; it doesn't make `.got.plt` read-only (that
needs `-z now`, i.e. full RELRO, landing next tier) and it has
nothing at all to say about a dangling heap pointer this service
itself created.

**How the leak works without touching the bug at all.** `STAT`
prints the profile's current `greet` handler pointer -- its default
value is `default_greet`'s own address, a PIE-relative code pointer.
Reading the downloaded binary's own symbol table (`nm`) gives
`default_greet`'s static offset, so `pie_base = leaked - offset` is
immediate; from there, `win_shell`'s address (also read via `nm`) is
just `pie_base + win_shell_offset`. No format string, no overflow --
the leak is simply "ask the service what handler it's using right
now," which happens to be true both before and after the handler has
been quietly replaced.

> "FREE never clears the pointer it just freed, and GREET still calls
> through it anyway." — see [`STORY.md`](STORY.md) for the full case
> file.

## The service

Connect with `nc <host> <port>`. Commands:

- `HELP` -- usage text.
- `NEW` -- allocate a profile (a 40-byte `{greet-fn-ptr, name[32]}`
  struct) and store a pointer to it.
- `STAT` -- print the live profile's `greet` function pointer and
  `name`.
- `FREE` -- release the profile. The service's own pointer to it is
  never cleared -- the actual bug.
- `GREET` -- call through the profile's `greet` pointer, whatever it
  currently points at.
- `NOTE <len>\n<data>` -- allocate a same-size (40-byte) scratch
  buffer and copy up to 40 raw bytes into it.

The compiled service binary (with your deployment's own flag 2 already
patched in) is downloadable read-only from the second exposed port,
e.g. `GET /coreburnd`.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/coreburnd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/coreburn-expert-useafterfree/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/coreburn-expert-useafterfree:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7606:7606 -p 7706:7706 \
    ctf-boxes/coreburn-expert-useafterfree:latest
```

`docker/exploit_test.py <port>` is a reference solve script: it reads
`default_greet`/`win_shell`'s static offsets from the downloaded
binary itself (never hardcoded), leaks the PIE base via `STAT`, then
drives the full intended path (free → reclaim via `NOTE` → forged
handler → `GREET` → spawned shell → OS-foothold chain) end to end
against a running instance.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
