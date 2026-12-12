# attack-platform

A C++17 command line tool that fires real HTTP requests at a web platform and
labels every result with the attack category it came from.

**Use it only on systems you own or have written permission to test.** Pointing
it at anything else is unauthorised access in most jurisdictions. The tool
refuses non-HTTP targets and refuses loopback and private range addresses
unless you pass `--allow-local`.

## Web console

The binary serves a web console. It is the same page that is published at
<https://abrahymbarmak129-del.github.io/sentinel-attack-platform/>, and it is not
a mock-up: every row in it is a probe the binary actually sent.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/attack-platform serve --port 8080
# open http://127.0.0.1:8080
```

`serve` keeps the command line tool exactly as it was and adds:

| Endpoint | What it does |
| --- | --- |
| `GET /api/health` | version, uptime, running scans |
| `GET /api/categories` | the ten categories and how many probes each builds |
| `POST /api/preview` | the exact probe list for a target, sends nothing |
| `POST /api/scans` | starts a scan in a background thread |
| `GET /api/scans/<id>` | status and counters for one scan |
| `GET /api/scans/<id>/results?since=N` | results as they land, so the table streams |
| `GET /api/scans/<id>/report.json` / `.csv` | the finished report |
| `POST /api/scans/<id>/cancel` | stop the remaining probes |

The page holds no data of its own. If the console process is not running it says
so and prints the three commands above; it never fills the table with invented
traffic. GitHub Pages can serve the page but it cannot run a C++ process, so the
published URL is the console UI and the backend is the binary on your machine.

Assets live in `web/`; `docs/` is the same three files, published by GitHub Pages.
`scripts/sync-docs.sh` copies one to the other.

![the console](docs/preview.png)

## What it does

Ten categories, each probe tagged with its category so you can group results
later:

| Category | What it sends |
| --- | --- |
| `sqli` | error based, boolean and time based payloads against a query parameter |
| `xss` | reflected payloads, plus stored payload submission and a re-read to verify |
| `traversal` | path traversal and local file inclusion, plain, encoded, double encoded, wrappers |
| `cmdi` | command separators, subshells, backticks, Windows chaining |
| `files` | sensitive path probing: `.env`, `.git/config`, backups, admin panels, phpMyAdmin, `wp-login.php`, actuator, swagger |
| `methods` | HTTP verb tampering (OPTIONS, TRACE, PUT, DELETE, PATCH) and header tampering (`X-Forwarded-For`, `X-Original-URL`, host spoofing) |
| `redirect` | open redirect parameters with absolute, scheme relative and encoded destinations |
| `ssrf` | loopback, cloud metadata, `file://`, `gopher://` and internal range fetches |
| `idor` | sequential object access and identifier parameter swapping |
| `brute` | a small fixed credential list against a login endpoint, paced under a rate limit |

Nothing is exploited beyond the HTTP exchange. There are no shells, no
callbacks, no payloads that modify the target beyond one harmless `PUT` of a
text file that the `DELETE` probe then removes.

## Build

With CMake:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/attack-platform --help
```

Plain g++ on Linux or macOS:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -pthread -o attack-platform src/*.cpp
```

Plain g++ on Windows with MinGW:

```sh
g++ -std=c++17 -O2 -Wall -Wextra -o attack-platform.exe src/*.cpp -lws2_32
```

The HTTP client is written directly on sockets, so there is no package manager
step and no third party library. The standard library plus the platform socket
API is all it needs.

### HTTPS targets

The default build speaks plain HTTP only. For HTTPS, build with OpenSSL
installed (`libssl-dev` on Debian/Ubuntu, or vcpkg/OpenSSL on Windows):

```sh
cmake -S . -B build -DUSE_OPENSSL=ON
cmake --build build -j
```

Without that flag an `https://` target is refused with a clear message rather
than silently downgraded.

## Usage

```sh
export ATTACK_PLATFORM_TOKEN="your-ingest-bearer-token"

# everything, against your own platform
./attack-platform --target https://lab.example.com --all

# one category, quieter
./attack-platform --target http://lab.example.com --categories sqli,xss

# see exactly what would be sent, send nothing
./attack-platform --target http://lab.example.com --all --dry-run

# a local instance you own
./attack-platform --target http://127.0.0.1:8080 --allow-local --categories files,methods

# probe a specific endpoint and parameter, then push results into the platform
./attack-platform --target https://lab.example.com \
  --categories sqli,idor --param user_id --test-path /api/v1/users \
  --ingest --json results.json
```

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--target URL` | required | base URL, `http` or `https` |
| `--categories LIST` | all | comma separated category names |
| `--all` | | every category |
| `--concurrency N` | 4 | parallel requests |
| `--timeout MS` | 5000 | per request timeout |
| `--max-rps N` | 8 | global request rate cap |
| `--param NAME` | `id` | query parameter to inject into |
| `--test-path PATH` | `/` | path the parameter probes hit |
| `--login-path PATH` | `/login` | login endpoint for `brute` |
| `--redirect-path PATH` | `/` | path for open redirect probes |
| `--brute-max N` | 30 | login attempts (the built in list is 10 pairs) |
| `--brute-rate N` | 2 | login attempts per second |
| `--dry-run` | off | list probes and exit |
| `--allow-local` | off | permit loopback and private ranges |
| `--ingest` | off | post each result to the ingest endpoint |
| `--ingest-url URL` | `TARGET/api/ingest` | ingest endpoint override |
| `--token-env NAME` | `ATTACK_PLATFORM_TOKEN` | env var holding the bearer token |
| `--json FILE` | | write results as JSON |
| `--quiet` | off | only the summary table |

## Output

A live line per probe, then a summary table:

```
CATEGORY   PROBE                          METHOD  STATUS  BLOCKED  MS      URL
--------------------------------------------------------------------------------
sqli       error/quote-single             GET     500     no       41      http://lab.example.com/item?id=%27
sqli       time/mysql-sleep               GET     200     no       3042    http://lab.example.com/item?id=1%27+AND+SLEEP%283%29--+-
files      probe/dot-env                  GET     403     yes      12      http://lab.example.com/.env
methods    verb/options                   OPTIONS 200     no       9       http://lab.example.com/
--------------------------------------------------------------------------------
44 probes sent, 1 looked blocked, 43 passed through
```

`BLOCKED` is a heuristic: status 401, 403, 406, 429 or 503, a WAF or CDN
marker in the first 4 KB of the body, or a reset/timeout. A `yes` means
something answered before your application did. It is a triage signal, not
proof.

## Ingest mode

`--ingest` posts results to your platform in batches of 20:

```json
{
  "source": "attack-platform",
  "sent_at": "2026-12-11T00:53:00Z",
  "events": [
    {
      "type": "probe_result",
      "ts": "2026-12-11T00:53:00Z",
      "category": "sqli",
      "probe": "time/mysql-sleep",
      "method": "GET",
      "url": "http://lab.example.com/item?id=1%27+AND+SLEEP%283%29--+-",
      "payload": "",
      "status": 200,
      "blocked": false,
      "elapsed_ms": 3042,
      "evidence": "item page"
    }
  ]
}
```

The bearer token comes from an environment variable, never from the command
line, so it does not land in shell history:

```sh
export ATTACK_PLATFORM_TOKEN="..."
```

## Safety rails

* Only `http` and `https` schemes are accepted.
* Loopback, private, link local, CGNAT, multicast and IPv4-mapped addresses are
  refused unless `--allow-local` is passed. A hostname that resolves to any
  such address is refused too.
* Small concurrency (4), short timeouts (5s), one request per probe, no retries,
  and a global rate cap.
* The brute force category is ten fixed user/password pairs, paced at 2
  attempts per second by default, so it stays inside a normal rate limit
  instead of tripping one.

## Limitations

* Stored XSS needs a human to confirm the payload survived into a rendered
  page. The tool submits and re-reads, but only you can judge the result.
* Time based SQL injection is judged by the elapsed time in the table, not
  parsed automatically.
* Boolean SQL injection pairs are sent as separate probes; compare their
  response sizes yourself.
* `brute` is a smoke test for weak default credentials, not a password
  cracker.
