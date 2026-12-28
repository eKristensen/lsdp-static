# lsdp-static

A static LSDP responder: it answers the BluOS apps' discovery for the Bluesound players listed in its config file, on
networks the players aren't on. Image: [`docker.io/ekxr/lsdp-static:latest`](https://hub.docker.com/r/ekxr/lsdp-static)
(arm64).

**Written by an AI.** The code and its documentation were written by Claude, Anthropic's AI model, at its owner's
request, and reviewed by the owner only lightly. It is provided as is, without warranty of any kind: use it at your own
risk (the licences below say the same in full). It is not affiliated with or endorsed by Lenbrook or Bluesound.

The BluOS apps find players with LSDP (Lenbrook Service Discovery Protocol): a query broadcast to UDP 11430, which every
player on that network answers by broadcast. A broadcast doesn't cross networks, so a phone on one network finds no
player on another by itself. lsdp-static, on the router, answers for them, as static records do for mDNS. The apps
then talk to each player at the address in the answer, so the router must let the phone reach it.

## What it answers

A broadcast query (`Q`) from one of its networks, for a class one of its players has, gets every matching player's
announce, broadcast on that network only, three times 40 ms apart (UDP is lossy); the same answer to the same network
at most once in 250 ms, as an app's queries come in bursts. Unasked, it announces every player on each of its networks
at its start (seven times in 10 s) and every 57 s, give or take 6, as a player does. Queries for unicast answers (`R`)
get none, so everything it sends is a broadcast from 11430 to 11430. A query counts as from a network when its source
address is in that network; others are ignored. It logs a line for each query it answers. Each broadcast leaves by
its network's interface, whatever the routes say: if that interface goes down, the send fails and is logged instead;
if it's deleted (perhaps re-created), lsdp-static exits, so its restart finds the interface again.

Don't run it on the players' own network: its answer, sent at once, arrives before the players' own, so a stale copy
there wins.

## The config

```
# a comment
interface lan
interface guest

node 00:00:5e:00:53:03 192.168.10.10
  service player name="Living room" port=11000 model=N130 version=4.18.26
```

- `interface NAME`: a network to answer on, by its interface name; repeatable, at least one. It must be up with an IPv4
  address when lsdp-static starts, which reads the addresses once.
- `node ID ADDRESS`: one player. The id is the player's MAC as the player announces it (`00:00:5e:00:53:03`,
  `00-00-5e-00-53-03` or `00005e005303`): the apps know a player by it, so any other id shows the player twice. The
  address is where the apps will reach it.
- `service CLASS KEY=VALUE...`: a record of the node above. `player` is class `0x0001`, and gets `port=11000` unless one
  is given. Values may be quoted; the keys keep their order.

The answers are a copy of what each player announces: a firmware update or a renamed player leaves them behind until
the config is updated.

A mistake in the config stops the start, naming its line.

## Running it

The image, `docker.io/ekxr/lsdp-static:latest` (arm64), holds nothing but the program, which reads
`/config/lsdp-static.conf`. It needs the host's network, as LSDP is broadcast on the host's own interfaces, and no
capabilities: it binds port 11430, above 1024.

```bash
podman run --rm --network host --cap-drop all --read-only --init -v ./config:/config:ro docker.io/ekxr/lsdp-static:latest
```

`--init`: as PID 1 the program would ignore SIGTERM, and a stop would wait for a SIGKILL. Several may run at once, each
with its own networks and players (for example one per user, so a firewall can tell them apart): they share the port
(`SO_REUSEADDR`, `SO_REUSEPORT`).

Run it where something restarts it, such as a systemd unit (or a Quadlet) with `Restart=always` and a `RestartSec=` of
seconds, not the default 100 ms, which would hit systemd's start limit (5 starts in 10 s) and give up. It exits when
one of its networks isn't up yet at its start, or when one's interface is deleted while it runs; it waits for nothing
itself, so it needs no ordering at boot. An address that changes while it runs needs a restart too (it reads them
once): until then its answers on that network are lost.

Once its config is read, its networks found and its port bound, lsdp-static tells systemd that
lsdp-static is ready (`READY=1` to `NOTIFY_SOCKET`, when that is set). A unit that waits for it (`Notify=true` in a Quadlet's `[Container]`, `Type=notify`
elsewhere) counts as started only then. So `podman auto-update` rolls back an image that starts but can't answer, where it
otherwise only sees that the container ran.

Outside a container: `lsdp-static CONFIG`. Linux only.

## Building

`cargo test` and `cargo build --release`; no dependencies. The image: `podman build -f Containerfile .`, which runs the
tests first. CI (`.github/workflows/image.yml`) builds every pull request and publishes every push to `main` as
`latest` on Docker Hub, and rebuilds and publishes it monthly: the program is linked statically, so fixes in musl and
Rust's standard library reach the image only with a rebuild. GitHub disables a public repo's scheduled workflows after
60 days without activity in the repo, with an email first; re-enable it in the repo's Actions tab.

## Licence

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT licence](LICENSE-MIT), at your
option. A contribution intentionally submitted for inclusion in this work is dual licensed as above, without any
additional terms or conditions, as the Apache-2.0 licence defines it.
