# Health-gated SOCKS5 mode

Use Python 3.10 or newer with Stem 1.8.2, curl 8.4 or newer, and Tor with
SAFECOOKIE support. See the launcher for additional shell dependencies.
Provide reviewed Tor templates in `templates/tor/*.cfg` with `RunAsDaemon 1`.
The launcher owns the SOCKS, control, authentication, PID and data directives.
Keep control and data paths private. Never share data across instances or hosts.

```sh
multitor --init 3 --user debian-tor --socks-port 9000 --control-port 9900 --proxy custom_lb
multitor --show-id --socks-port all
multitor --kill --user debian-tor
```

Run the launcher as root in an isolated network namespace. Ensure the chosen
Tor user can write to the Tor log directory. The listener serves unauthenticated
SOCKS5 CONNECT on port 16378 on all interfaces inside that namespace. Publish
only to localhost. Use remote DNS (socks5h). No HAProxy or public management
listener is started in this mode.

The launch and stop commands share a lock. Each SOCKS port keeps its own
private state directory across restarts. Persist `/var/lib/multitor` on the
host, owned by the Tor user with mode 0700. Keep the previous image and an
independent, quiesced state backup before upgrading. Older releases can delete
the entire state directory during startup and shutdown. Restore older software
against an isolated copy only.

## Behavior and limits

| Variable | Default | Meaning |
|---|---:|---|
| LB_Top_N_Proxies | 4 | Round-robin width. Other verified backends remain available. |
| LB_Check_Mode | 0 | 0 ranks by latency. 1 also samples up to 32 KiB every 12 hours. |
| LB_MAX_CLIENTS | 96 | Worker cap, further bounded by the soft file descriptor limit. |
| LB_BACKLOG | 64 | TCP listen backlog. Excess accepted clients are closed. |
| LB_CONNECT_TIMEOUT | 25 | Total seconds for negotiation and all attempts. Client input gets at most 8 seconds. |
| LB_IDLE_TIMEOUT | 900 | Seconds of inactivity during relay. |
| LB_HEALTH_INTERVAL | 1800 | Seconds between successful readiness checks, range 60–86400. |
| TOR_TEMPLATE_OFFSET | 0 | Starting position in the C-locale sorted, circular template list. |

The launcher staggers Tor starts. Polling begins immediately and backs off
to once a minute for instances still unavailable after 30 minutes. The
balancer never restarts or pauses a Tor process. A lost controller triggers
reauthentication. First admission requires full bootstrap and a successful
HTTPS request over the specific SOCKS backend. Up to three backends are
checked concurrently. Each check tries a 204 endpoint and, only on failure,
a separate HTTPS site. Each attempt has a 10-second deadline and a 4 KiB body
limit. Failures back off from 60 to 300 seconds. Speed sampling is independent
and has a single worker. A failed speed test cannot withdraw a working backend.
See `lib/probes.py` for the external test sites. These checks transfer protocol
and TLS overhead in addition to response bodies.

A local scheduler can read `/run/multitor-health.json` inside the container.
The private atomic snapshot includes Unix time `updated`, cumulative curl
response `body_bytes`, `bootstrapped_ports`, `healthy_ports`, `in_use_ports`
and `probes` keyed by SOCKS port. A probe reports its `template`, Unix
`checked` time, `ok`, `latency_ms` and optional `guard_sha256`. Attribution
requires a single matching probe stream, its built circuit and an explicit
configured bridge fingerprint. The fingerprint is hashed as 40 uppercase
ASCII hex characters. Missing matches remain null. A separate `speed_bps`
estimate in bytes per second describes the backend only. It cannot be
attributed to the readiness probe's bridge. Treat snapshots as sensitive,
transient observations. Never publish snapshots or raw Tor logs.

## Applying a local template

After independently validating a complete template generation, a local
operator can run the following command inside the container.

```sh
python3 lib/reload_idle.py 9000 torrc-template-example.cfg
```

Omit the basename to reload the current template. Exit 0 means applied,
3 unchanged, 4 busy or healthy, and 1 failed. A root-only Unix socket
coordinates the idle check with the balancer's active stream reservations.
The balancer verifies the authenticated controller, PID and paths, runs
`tor --verify-config`, then uses synchronous LOADCONF. It replaces the
generated configuration atomically after acceptance. The next full launch
uses the configured offset again. Healthy and busy instances retain their
existing configuration until an explicit maintenance stop.

## Offline verification

```sh
python3 -m unittest discover -s tests
bash tests/test_managed_process.sh
python3 tests/bench_loopback.py
```

The benchmark uses 256 SOCKS connections, eight at a time, to a loopback
echo fixture. Peak process samples include the fixture. Pass a previous
revision's `lib` directory as the first argument to compare the same workload.
The benchmark excludes Tor startup and external transport performance.
Run `tests/test_tor_state.sh` only in a disposable network-disabled container
with an empty state directory, the launcher installed and no live mounts.
