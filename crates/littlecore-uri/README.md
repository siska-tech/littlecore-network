# littlecore-uri

**Status: Stable.** Borrowing RFC 3986 URI handling split into three layers: syntax, transformation and destination policy. `no_std`, no allocation, no `unsafe`, no recursion. Depends only on `littlecore-wire`.

| Layer | API |
| --- | --- |
| Syntax | `UriRef::parse` / `parse_absolute` validate against the ABNF and record component boundaries (no copies); borrowed views for each component and `Host::{RegName, Ipv4, Ipv6, IpFuture}` |
| Transformation | `percent` encoding per component, `normalize` (§6.2.2 and §6.2.3), reference `resolve` (§5.2) into caller buffers |
| Policy | `policy::Origin` and request-target rules that decide whether a destination is allowed, including private and special-purpose IP classes |

License: MIT OR Apache-2.0. Derived in part from KotoOS; RFC 3986 examples in tests (see NOTICE).
