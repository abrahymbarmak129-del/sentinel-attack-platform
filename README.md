# Sentinel attack platform

One page, one catalogue, two honest modes.

- **Simulation (the published page).** <https://abrahymbarmak129-del.github.io/sentinel-attack-platform/>
  Every probe is evaluated in the browser against the gateway's own WAF rule set
  (`docs/rules.js`, copied from `gateway/defense/waf.js`). Nothing is sent anywhere.
- **Real lab (local).** The same page served by `runner/server.cjs` on your machine, sending
  the probes at your own Thertix/Sentinel gateway on `127.0.0.1`. The target is fixed and
  cannot be pointed elsewhere.

## The catalogue

100 vectors across 18 families, in `docs/catalog.js`. Each entry carries:

| field | meaning |
| --- | --- |
| `n` | name |
| `f` | family (SQL injection, XSS, command injection, … wireless, social) |
| `w` | what it actually does |
| `layer` | the layer of the stack that is supposed to stop it: WAF, flow model, request model, application |
| `rule` | the WAF rule id expected to fire, when one exists |
| `mode` | `real` (a request that can be sent) or `sim` (cannot be sent, with `why`) |
| `probes` | the requests: method, path, payload, headers, body |

76 vectors can genuinely run against his own gateway. 24 are simulation only, each with the
reason on the entry: they need a radio, a resolver, a victim's browser or a third party's
account. No result is invented for those, and the page says so on the row and on the run button.

## Real mode, step by step

1. **Start your gateway first.** In the local lab build it listens on `http://127.0.0.1:8787`.
   The runner does not start the gateway; it only sends requests at it.
2. **Start the runner** from this folder:

   ```sh
   node runner/server.cjs        # Windows: run-real.cmd  (double-click, or run it in cmd)
   ```

   It prints the page URL and the target it will use, then refuses to start if the port is
   not a gateway port.
3. **Open <http://127.0.0.1:8790/>.** The header must read `REAL LAB · LIVE` and the target
   card must show `http://127.0.0.1:8787`. If it still says `SIMULATION`, the page is being
   served by something other than the runner.
4. **Optional: read the gateway's decision log.** Without a token the trace still shows the
   real HTTP answer (403 and the rule id, 429, 401, 200); with it, the run also prints the
   event rows the gateway wrote to the feed the dashboard reads.

   ```sh
   # the token is the CONTROL_TOKEN your gateway was started with
   SENTINEL_CTL_TOKEN=<token> node runner/server.cjs        # sh / bash
   set SENTINEL_CTL_TOKEN=<token> && node runner\server.cjs  # cmd.exe
   $env:SENTINEL_CTL_TOKEN="<token>"; node runner\server.cjs # PowerShell
   ```

### Windows notes

- Node 18 or newer, which the Thertix platform already needs. The runner has **no dependencies**;
  there is nothing to `npm install`.
- The Windows firewall will ask about Node listening on 8790 the first time. The runner binds
  `127.0.0.1` only, so allow private networks, not public ones.
- Different gateway port? The runner accepts `8787` (local lab) and `8600` (dev) and refuses
  anything else: `set SENTINEL_PORT=8600 && node runner\server.cjs`.
- **A vector like brute force is supposed to get you banned.** The gateway bans the source
  address after five failed logins, and on loopback that is the whole lab for 15 minutes. With
  `SENTINEL_CTL_TOKEN` set the runner lifts the ban after the run and says so in the trace;
  without it, restart the gateway or call `/__sentinel/unblock` with an admin token.
- Built and tested on Linux, against the gateway code from the `sentinel` repo. The Windows run
  itself has not been executed here: the only Windows-specific parts are the two environment
  variable lines above and the firewall prompt.

## Deep links

`?v=sqli-02` selects a vector, `&run=1` runs it, e.g.
<http://127.0.0.1:8790/?v=sqli-02&run=1>.

## The old C++ console

`console-local.html` is the previous C++-driven console page, kept for reference. The C++ tool
in `src/` is unchanged and still builds with CMake.
