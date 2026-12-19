# Real mode: the local lab runner

The page published on GitHub Pages is simulation only. It cannot send a request anywhere,
and that is deliberate: a public page that fires real attacks is a weapon, not a demo.

Real mode is the same page, served by this runner on your own machine, with the probes
actually sent to your own Thertix/Sentinel gateway over loopback.

## Start it

Your gateway first (the usual local lab build, listening on 127.0.0.1:8787), then:

```sh
node runner/server.cjs          # or: ./run-real.sh   (Windows: run-real.cmd)
```

Open <http://127.0.0.1:8790/>. The header says `REAL LAB · LIVE` and the target card names
your gateway. If the gateway runs on 8600 instead:

```sh
SENTINEL_PORT=8600 node runner/server.cjs
```

To see the gateway's own decision log next to the HTTP answers (recommended), pass the
control token your gateway was started with:

```sh
SENTINEL_CTL_TOKEN=<your CONTROL_TOKEN> node runner/server.cjs
```

Without it every probe still runs and the verdict is still the gateway's HTTP answer; only
the "gateway log" line in the trace is missing.

## What cannot be pointed elsewhere

- The target host is hard-coded to `127.0.0.1`. There is no target parameter in the API, so
  nothing in the browser can change it.
- The port must be a gateway port (`8787`, `8600`). Anything else is refused at startup.
- Cross-origin requests to the runner are refused, so another website cannot drive it.

## What a run does

1. Sends each probe in the chosen vector as a real HTTP request to the gateway.
2. Reads the gateway's own answer: `403` plus the rule id it fired, `429` for the rate limit,
   `401`/`200` when the request reached the protected app.
3. Compares the rule that fired with the rule the catalogue expected, and reports a
   **coverage gap** when the gateway let a payload through that a rule was supposed to stop.
4. Reads the gateway's decision log and shows the event that landed in the feed the
   dashboard reads.

A vector marked `SIM` in the catalogue cannot be sent at all (it needs a Wi-Fi card, a DNS
resolver, a victim's browser or a third party's cloud account). In real mode its run button
is disabled and says so; the page never invents a result for it.
