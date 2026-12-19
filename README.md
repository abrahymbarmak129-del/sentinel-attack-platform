# Sentinel attack platform

One page, one catalogue, two honest modes.

- **Simulation (the published page).** <https://abrahymbarmak129-del.github.io/sentinel-attack-platform/>
  Every probe is evaluated in the browser against the gateway's own WAF rule set
  (`docs/rules.js`, copied from `gateway/defense/waf.js`). Nothing is sent anywhere.
- **Real lab (local).** The same page served by `runner/server.cjs` on your machine, sending
  the probes at your own Thertix/Sentinel gateway on `127.0.0.1`. The target is fixed and
  cannot be pointed elsewhere. See [runner/README.md](runner/README.md).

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

## Run it locally

```sh
node runner/server.cjs     # http://127.0.0.1:8790  (gateway on 127.0.0.1:8787)
```

Deep links: `?v=sqli-02` selects a vector, `&run=1` runs it.

## The old C++ console

`console-local.html` is the previous C++-driven console page, kept for reference. The C++
tool in `src/` is unchanged and still builds with CMake.
