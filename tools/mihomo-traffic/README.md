# Mihomo cumulative proxy traffic extension

This directory rebuilds the official Mihomo **v1.19.34** source, pinned to commit
`0455d0d28c4526937380505153e65a843d8612e8`, with a small additive statistics patch.
The upstream is https://github.com/MetaCubeX/mihomo/tree/v1.19.34 and retains its
GNU GPL v3 license (see LICENSE). This is a locally modified core, identified as
`v1.19.34-zxtraffic.2`; it is not an unmodified official release.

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

## Rebuild

Use the go.dev distribution of Go **1.26.11**, Git, and Python 3. The upstream
release workflow uses the MetaCubeX Go fork; this local build currently uses the
standard go.dev toolchain at the same patch version, rather than claiming exact
toolchain equivalence. The builder refuses another compiler version and verifies the
tag commit, Go module checksums, and records artifact SHA256 values. Download Go
only from https://go.dev/dl/ and verify its ZIP/TAR SHA256 against the official
download JSON (`https://go.dev/dl/?mode=json&include=all`).

From the zxproxy repository, choose a fresh build directory:

```powershell
python tools/mihomo-traffic/build.py --work-dir target/mihomo-traffic-rebuild --go C:/path/to/go/bin/go.exe
```

The default download proxy is `http://127.0.0.1:10808`; override `--proxy` when
needed. The builder applies only traffic-totals.patch, installs the accompanying
Go tests, injects the pinned public CA bundle, runs statistics and certificate
verification tests, then builds static CGO-disabled Linux amd64
and ARM64 binaries with the upstream `with_gvisor` tag. The source checkout and
build-manifest.json are preserved beside the outputs.

On Linux/WSL, run the real-core regression against the resulting amd64 binary:

```sh
python3 tools/mihomo-traffic/test_loopback.py target/mihomo-traffic-rebuild/mihomo-linux-amd64
```

The test starts two isolated core processes and TCP/UDP echo servers, all bound
to loopback, and uses a private Unix controller. It verifies exact proxy/direct
payload totals, short TCP connections, UDP, retention after closure, misleading
node/group names, and REJECT/REJECT-DROP exclusion. Temporary cores are stopped
and test directories removed. No router or production configuration is touched.

## Embedded public root certificates

The upstream tag contains a **zero-byte** `component/ca/ca-certificates.crt`. Its
official CI fills that placeholder from `/etc/ssl/certs/ca-certificates.crt` in
the **Update CA** step before building. Omitting that step produces a core that
cannot verify TLS proxy servers on firmware without a system CA store. The first
local `zxtraffic.1` build omitted it and must not be used. `zxtraffic.2` corrects
the build input, without disabling certificate or hostname verification.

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

Update this pin and rerun these tests when upgrading upstream; do not apply the
patch blindly to a different tag.
