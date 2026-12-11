# bindbc-libmicrohttpd

Unofficial BindBC dynamic and static bindings for libmicrohttpd, a small HTTP
daemon library.

On Windows, you'll need the
[libmicrohttpd-latest-w32-bin.zip](https://www.gnu.org/software/libmicrohttpd/)
archive.

On Debian and Ubuntu, you'll need the `libmicrohttpd12` (or `libmicrohttpd12t64`)
package for the shared library. The static configurations also need the
`libmicrohttpd-dev` package to link.

To run the example, execute `dub :example`, or `dub :example -c static` for the
static configuration. Both use BetterC and work with dmd and ldc2.

The static configuration links libmicrohttpd at build time, so the dependency
shows up in the executable (e.g., `ldd`). The dynamic configuration loads it at
runtime.

# Configuration

| DUB configuration | Binding | BetterC |
|---|---|---|
| `dynamic` (default) | Dynamic | No |
| `dynamicBC` | Dynamic | Yes |
| `static` | Static | No |
| `staticBC` | Static | Yes |

```sdl
subConfiguration "bindbc-libmicrohttpd" "staticBC"
```

## Static

The static configurations set the `BindBC_LibMicroHTTPD_Static` version and
link `microhttpd` on POSIX. On Windows, add the import library to `libs`.

Setting `BindBC_LibMicroHTTPD_Static` or `BindBC_Static` without these
configurations also works.

## Versioning

Currently, the supported versions are listed below.

| Version | Found in | Configuration |
|---|---|---|
| 0.9.59 | Ubuntu 18.04 | Baseline, no versions defined |
| 0.9.66 | Ubuntu 20.04 | `LibMicroHTTPD_v000966` |
| 0.9.75 | Ubuntu 22.04, Debian 12 | `LibMicroHTTPD_v000975` |
| 1.0.0 | Ubuntu 24.04 | `LibMicroHTTPD_v001000` |
| 1.0.1 | Debian 13 | `LibMicroHTTPD_v001001` (same API as 1.0.0) |
| 1.0.3 to 1.0.11 | Alpine 3.24, Arch, FreeBSD, Homebrew | `LibMicroHTTPD_v001003` |

Defined versions also effect static configurations.

Each version picks up the functions added since the previous one in the table,
so 0.9.72 additions come with 0.9.75 and 0.9.77 additions come with 1.0.0.
Constants are not gated.

With the dynamic configuration, loading a library older than the configured
version returns `LibMicroHTTPDSupport.badLibrary`, either from missing symbols
or from the version reported by `MHD_get_version()`.
`loadedLibMicroHTTPDVersion()` returns that version in packed BCD form (0 if
unknown), also after a `badLibrary` result.

The `MHD_VERSION` constant is defined depending on the version configured.

## Deprecation

Deprecated functions (`MHD_create_response_from_data` and
`MHD_create_response_from_fd_at_offset`) and constants (e.g. `MHD_USE_SSL`,
`MHD_HTTP_PAYLOAD_TOO_LARGE`) emit deprecation messages. Add
`LibMicroHTTPD_NoDeprecation` to `versions` to silence them, like
`MHD_NO_DEPRECATION` in C.

# License

While this package is using the Boost license (BSL-1.0), the libmicrohttpd library is
licensed LGPL 2.1.

libmicrohttpd Copyright:
```text
     Copyright (C) 2006-2021 Christian Grothoff (and other contributing authors)
     Copyright (C) 2014-2023 Evgeny Grin (Karlson2k)
```