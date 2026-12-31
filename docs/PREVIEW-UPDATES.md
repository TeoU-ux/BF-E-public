# Windows previews and Android conflict comparison

**Development report · 31 December 2026**

## What is in this repository?

The public source at `32b2043` uses TypeScript to detect line endings.
Android can compare a local draft with a fresh Windows read, showing
up to 4,096 UTF-16 units from each side. The dependency update in that
commit addressed four development advisories. `npm audit` reported zero
known vulnerabilities at verification time.

The following changes were tested in a separate development build.
This documentation update includes no native binaries or application changes.
Follow the [public setup instructions](../README.md) to run this version.

## Windows preview performance

The development server uses Node.js byte searches for files without
carriage returns. For other files, a Rust library scans the original
UTF-8 bytes for CR, LF and CRLF pairs. This avoids creating a second
string with all CRLF pairs removed. Node.js continues to handle
authentication, file access, UTF-8 validation, hashing and auditing.

| Synthetic input, about 1 MiB | Previous classifier | Development classifier | Ratio |
|---|---:|---:|---:|
| Windows CRLF, 78 characters per line | 1.038 ms | 0.509 ms | 2.04× |
| LF only | 0.216 ms | 0.086 ms | 2.51× |
| No line endings | 0.237 ms | 0.122 ms | 1.94× |
| Mixed endings | 0.714 ms | 0.384 ms | 1.86× |
| CRLF pairs only, stress case | 10.157 ms | 0.396 ms | 25.64× |

These are median times for line-ending detection alone, with 31 measured
runs after five warm-ups per input. The LF-only and no-ending improvements
come from Node.js byte searches. The benchmark excludes file access,
decoding, hashing and network latency. The [R0 baseline](RUST-BASELINE.md)
reports subsequent development measurements for loopback HTTPS requests,
combined process memory and watcher latency.

## Android comparison

In the development build, **Next** and **Previous** let readers inspect
changes beyond the first excerpt. Each side shows its own page number.
Long lines have continuation labels, and each page holds up to 64 lines
or 4,096 UTF-16 units. The shorter side stays on its final page.
The comparison is read-only. It neither merges changes nor writes to Windows.

The development build passed 96 focused server and browser checks, five
focused Android JVM tests, live pairing with paging, 31 emulator checks
and draft restart recovery. Physical-phone testing remains outstanding.
