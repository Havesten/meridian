# Meridian Mihomo core extensions

This directory rebuilds the official Mihomo **v1.19.34** source, pinned to commit
`0455d0d28c4526937380505153e65a843d8612e8`, with additive traffic counters,
bounded connection summaries, and domain rule inspection.
The upstream is https://github.com/MetaCubeX/mihomo/tree/v1.19.34 and retains its
GNU GPL v3 license (see LICENSE). This is a locally modified core, identified as
**`v1.19.34-meridian.3`**; it is not an unmodified official release. The
management application's 1.0 version is independent of this core version.
[verified-build.json](verified-build.json) records compiler, source and artifact
SHA256 values, and completed verification for this modified build.

## Interface and counting semantics

GET `/connections`, including the existing Unix-domain controller and WebSocket
route, adds four numeric JSON fields:

* `proxyUploadTotal` and `proxyDownloadTotal`: cumulative application bytes
  forwarded through a proxy adapter.
* `directUploadTotal` and `directDownloadTotal`: cumulative application bytes
  forwarded through Direct or Compatible adapters.

Original `uploadTotal`, `downloadTotal`, `/traffic`, forwarding, routing, and
connection lifetimes are unchanged. The counters use the existing TCP and UDP
tracker accounting points, including buffered and optimized copy paths and
initial peeked payload. They survive connection closure and reset with the
core process or the existing ResetStatistic call. They do not represent outer
encrypted protocol overhead or WAN interface bytes. Rejected traffic and internal
Pass/Rematch/DNS handlers do not count as proxy or direct. Existing internal
trackers marked pushToManager=false remain excluded, avoiding double counting.

Classification is based on the actual leaf adapter enum recorded when its
connection is created. Policy group names, selected node names, provider names,
and misleading user labels cannot change the classification. The connection
wrapper interface carries the leaf enum through the existing embedded wrappers.
Group append operations retain that leaf value.

## Bounded connection summary

GET `/connections/summary?limit=30` returns the six cumulative total fields above,
numeric `connectionCount`, and `connections`. The count includes **all** live
connections even when only 30 details are retained.

* The default limit is 30. Supplied limits must be integers in **0..30**; invalid
  values return HTTP 400. `limit=0` returns counts and totals with an empty
  details array.
* The newest connections by tracker start time are retained, then returned
  oldest-to-newest within that retained set.
* Each detail contains only `metadata`, `rule`, `rulePayload`, and `chains`.
  Metadata includes host, source/destination IP and port, and network. Text fields
  are capped at 1024 bytes and chains at 16 entries.
* The core still traverses the live map. A bounded heap retains at most `limit`
  records, avoiding a complete `/connections` snapshot and its serialization.
  Traversal time still depends on the total live connection count.

The existing `/connections` response stays compatible. Meridian's manager probes
summary support once per core identity and falls back to `/connections` when an
older core returns 404 or 405.

## Domain rule inspection

GET `/rules/inspect?domain=sub.example.com` performs domain-only configuration
evaluation. It does not resolve DNS, open a connection, or increment rule hit
counters. Input is trimmed, lowercased, and stripped of one trailing dot. It must
have valid ASCII DNS labels and at most 253 characters; invalid input returns
HTTP 400. Supply internationalized names in ASCII/Punycode form.

Supported rules are Domain, DomainSuffix, DomainKeyword, DomainRegex,
DomainWildcard, GEOSITE, MATCH, and RULE-SET providers with `domain` behavior.
Disabled rules are skipped. IP, port, process, compound, and other unsupported
rules are counted as unresolved rather than executed.

The response contains `ok`, normalized `domain`, `mode: "configuration"`,
`matches`, `skipped_count`, `truncated`, `complete`, and `note`. Each match has
`index`, `rule`, `policy`, `source`, and `unresolved_before`. At most 32 matches
are returned. If the limit stops evaluation before the last configured rule,
`truncated` is true and `complete` is false. Exactly 32 matches ending at the last
rule are not marked as truncated. `complete` also requires no unresolved rules.
Earlier unsupported rules may change the outcome of a real connection; this
response is not a definitive live-routing result.

Both added endpoints reuse existing controller authentication and Unix controller
protections. Keep the controller private. The manager does not expose its secret
in these responses.

## Rebuild and verification

Use the go.dev distribution of Go **1.26.11**, Git, and Python 3. The upstream
release workflow uses the MetaCubeX Go fork; this local build currently uses the
standard go.dev toolchain at the same patch version, rather than claiming exact
toolchain equivalence. The builder refuses another compiler version and verifies the
tag commit, Go module checksums, and records artifact SHA256 values. Download Go
only from https://go.dev/dl/ and verify its ZIP/TAR SHA256 against the official
download JSON (`https://go.dev/dl/?mode=json&include=all`).

From the Meridian repository, choose a fresh build directory:

```powershell
python tools/mihomo-traffic/build.py --work-dir target/mihomo-traffic-rebuild --go C:/path/to/go/bin/go.exe
```

The default download proxy is `http://127.0.0.1:10808`; override `--proxy` when
needed. The builder applies `traffic-totals.patch` followed by
`management-routes.patch`, copies the companion Go sources and tests, and injects
the pinned public CA bundle. It runs
`go test ./tunnel/statistic ./component/ca ./hub/route -count=1 -timeout=90s` and
`go mod verify`, and builds static CGO-disabled Linux amd64 and arm64 binaries
with `with_gvisor`, `-trimpath`, and a fixed version string. The source checkout
and `build-manifest.json` are preserved beside the outputs. The manifest records
patch, source, test, CA, and artifact hashes.

On Linux/WSL, run the real-core regression against the resulting amd64 binary:

```sh
python3 tools/mihomo-traffic/test_loopback.py target/mihomo-traffic-rebuild/mihomo-linux-amd64
python3 tools/mihomo-traffic/test_management.py target/mihomo-traffic-rebuild/mihomo-linux-amd64
```

The test starts two isolated core processes and TCP/UDP echo servers, all bound
to loopback, and uses a private Unix controller. It verifies exact proxy/direct
payload totals, short TCP connections, UDP, retention after closure, misleading
node/group names, and REJECT/REJECT-DROP exclusion. Temporary cores are stopped
and test directories removed. No router or production configuration is touched.
The management regression checks at least 60 live connections, accurate total
counts with 30 retained details, zero/invalid limits, domain RULE-SET inspection,
unresolved earlier rules, domain validation, and unchanged rule hit statistics.
Companion Go tests cover 1000 live trackers and explicit inspection truncation
at 32 matches.

## Embedded public root certificates

The upstream tag contains a **zero-byte** `component/ca/ca-certificates.crt`. Its
official CI fills that placeholder from `/etc/ssl/certs/ca-certificates.crt` in
the **Update CA** step before building. Omitting that step produces a core that
cannot verify TLS proxy servers on firmware without a system CA store. The first
local `zxtraffic.1` build omitted it and must not be used. This version retains
the corrected input introduced in `zxtraffic.2`, without disabling certificate
or hostname verification.

`ca-certificates.crt` is a fixed copy of the 146 public Mozilla roots in Ubuntu's
`ca-certificates` package version `20240203`. Only package-owned files under
`/usr/share/ca-certificates/mozilla/` were concatenated, and their DER set was
verified equal to the WSL system bundle; no locally added root is included.
Its SHA256 is
`6d84ab71cb726c0641b0af84303c316e3fa50db941dc8507d09045eb2fa5d238`.
The builder checks that exact hash and certificate count before injecting it.
`ca-bundle-provenance.json` records its source and extraction. `CA-COPYRIGHT`
preserves Mozilla/Ubuntu package notices. Review and update this pin explicitly
when refreshing trust roots.

`embedded_ca_test.go` disables OS roots, verifies upstream's real Google/GTS
certificate chain against the embedded bundle at its historical validation time,
and rejects the wrong hostname. A second test performs real localhost TLS
handshakes: an untrusted CA fails, the explicitly added test CA succeeds, and an
incorrect hostname still fails. An empty bundle must fail the first regression.

The separate Go tests cover custom adapter types independent of names, existing
global counter compatibility, TCP/UDP close retention, initial payload, explicit
reset, and internal-dialer double-count prevention.

When redistributing this modified GPLv3 core, retain its GPL license and
corresponding source, including these patches and build instructions. Preserve
the separate CA notices with the embedded bundle. Update the source/CA pins and
rerun the tests when upgrading upstream; do not apply these patches blindly to a
different tag.
