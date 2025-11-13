# CRL Worker (Optimised)

An optimised Cloudflare Worker that validates mTLS client certificates against Certificate Revocation Lists (CRLs) and enforces Common Name (CN) whitelists. Features intelligent CRL caching, large CRL queue handling, and fail-open behavior for resilience.

## Overview

- **Entry**: `src/index.js`
- **KV Bindings**: Three KV namespaces (configured in `wrangler.toml`):
  - `CRL_NAMESPACE`: Stores parsed CRL data
  - `CN_WHITELIST`: Stores per-host CN allowlists
  - `LARGE_CRL_QUEUE`: Queue for large CRLs (>5MB) to be processed by housekeeping
- **Host gating**: Only processes mTLS requests when `Host` header matches `MTLS_HOST` environment variable; otherwise passes through.
- **Fail-open behavior**: If CRLs cannot be loaded or CRL checks fail, the request is allowed to proceed (fail-open)
- **Outcome**:
  - Adds `X-Client-Cert-CRL-URLs` header when URLs are found
  - Adds `X-Client-CN` header with extracted Common Name
  - Returns `560-564` for CN allowlist/CRL validation failures (see Error status codes)
  - Otherwise forwards the request upstream with updated headers

## Features

### Large CRL Handling
- CRLs larger than 5MB are automatically queued in `LARGE_CRL_QUEUE` for deferred processing by a housekeeping container
- Worker continues to operate (fail-open) while large CRLs are being processed
- Prevents Worker CPU/memory limits from being exceeded

### CN Whitelist
- Per-host Common Name (CN) allowlists stored in `CN_WHITELIST` KV namespace
- Controlled via `ENABLE_CN_WHITELIST` environment variable
- KV key format: `CN_WL_<base64(host)>`
- Value format: `{"common_names": {"CN1": true, "CN2": true}}`

### CRL Validation
- Extracts CRL Distribution Points from client certificates
- Validates certificate serial numbers against cached CRLs
- Uses Set data structure for O(1) serial number lookups
- Controlled via `ENABLE_CRL_CHECK` environment variable

### Deferred CRL Processing
- When `DEFER_NEW_CRLS=true`, new CRLs are queued for housekeeping processing instead of being fetched on-demand
- Reduces latency for first-time CRL encounters

### Special Headers
- **Force CRL refresh**: `force-crl-refresh` header (any value) forces immediate CRL refresh
- **Client cert**: `cf-client-cert-der-base64` (automatically provided by Cloudflare when mTLS succeeds)

## Deployment
- Ensure Wrangler is configured for your Cloudflare account and the KV namespace is created/bound as in `wrangler.toml`.

```bash
# from working directory
npm install
npm run deploy
# or
wrangler deploy
```

## Create KV Namespaces

This worker requires three KV namespaces:

```bash
# Create CRL storage namespace
wrangler kv namespace create CRL_NAMESPACE

# Create CN whitelist namespace
wrangler kv namespace create CN_WHITELIST

# Create large CRL queue namespace
wrangler kv namespace create LARGE_CRL_QUEUE
```

Note the returned IDs and bind them in `wrangler.toml`:

```toml
kv_namespaces = [
  { binding = "CRL_NAMESPACE", id = "<CRL_NAMESPACE_ID>" },
  { binding = "CN_WHITELIST", id = "<CN_WHITELIST_ID>" },
  { binding = "LARGE_CRL_QUEUE", id = "<LARGE_CRL_QUEUE_ID>" }
]
```

## Configuration

### Environment Variables

Set these in the `[vars]` section of `wrangler.toml`:

```toml
[vars]
ENABLE_CN_WHITELIST = "true"  # Enable/disable CN whitelist validation
ENABLE_CRL_CHECK = "true"     # Enable/disable CRL revocation checks
DEFER_NEW_CRLS = "true"       # Defer new CRL downloads to housekeeping
MTLS_HOST = "<HOST>:<PORT>"   # Host header to trigger mTLS processing
```

- **ENABLE_CN_WHITELIST**: Set to `"true"` to enforce CN allowlists, `"false"` to skip
- **ENABLE_CRL_CHECK**: Set to `"true"` to perform CRL validation, `"false"` to skip
- **DEFER_NEW_CRLS**: Set to `"true"` to queue new CRLs for housekeeping, `"false"` for immediate fetch
- **MTLS_HOST**: The host header (with port) that triggers mTLS certificate validation

### KV Namespace Bindings

Confirm all three KV namespaces are bound in `wrangler.toml`:

```toml
kv_namespaces = [
  { binding = "CRL_NAMESPACE", id = "<YOUR_CRL_NAMESPACE_ID>" },
  { binding = "CN_WHITELIST", id = "<YOUR_CN_WHITELIST_ID>" },
  { binding = "LARGE_CRL_QUEUE", id = "<YOUR_LARGE_CRL_QUEUE_ID>" }
]
```

## Add Routes in `wrangler.toml`

Add routes so traffic for your hostname is handled by this Worker:

```toml
routes = [
  { pattern = "<URI_PATH>/*", zone_name = "<ZONE_NAME>" },
  { pattern = "<URI_PATH>", zone_name = "<ZONE_NAME>" }
]
```

Replace `<URI_PATH>` with your hostname/path and `<ZONE_NAME>` with your Cloudflare zone.

**Note**: Ports are not part of route patterns; route by hostname/path only. Port matching is handled via the `MTLS_HOST` environment variable.

## Setting Up CN Whitelist

To configure a CN whitelist for a specific host:

```bash
# Create whitelist entry in KV
# Key format: CN_WL_<base64(host:port)>
# Value format: {"common_names": {"CN_NAME": true}}

wrangler kv:key put --binding=CN_WHITELIST "CN_WL_<base64_encoded_host>" \
  '{"common_names": {"client.example.com": true, "admin.example.com": true}}'
```

Replace `<base64_encoded_host>` with the base64 encoding of your host header (e.g., `btoa("example.com:443")`).

## Headers

### Input Headers
- **cf-client-cert-der-base64**: Cloudflare-provided DER-encoded client certificate (automatic)
- **force-crl-refresh**: Optional header to force CRL refresh (any value triggers refresh)

### Output Headers
- **X-Client-Cert-CRL-URLs**: Comma-separated list of CRL Distribution Point URLs
- **X-Client-CN**: Extracted Common Name from client certificate

## Error Status Codes

- **560**: `client CN allowlist not configured` - No CN allowlist configured for the host (when `ENABLE_CN_WHITELIST=true`)
- **561**: `client certificate not allowed` - Client CN not in the allowlist for this host
- **562**: `Certificate has been revoked` - Certificate serial number found in CRL
- **563**: *(Not currently used - worker fails open instead)*
- **564**: *(Not currently used - worker fails open or passes through)*

### Fail-Open Behavior

- If CRLs cannot be loaded from any distribution point, the worker **fails open** (allows request)
- If CRL check throws an exception, the worker **fails open** (allows request)
- If large CRL is queued but not yet processed, the worker **fails open** (allows request)
- Ensures availability even when CRL infrastructure is temporarily unavailable

## Architecture Notes

### Large CRL Queue Processing

CRLs larger than 5MB are queued with this structure:

```json
{
  "url": "http://example.com/crl",
  "kvKey": "CRL_<base64_url>",
  "sizeBytes": 10485760,
  "sizeMB": "10.00",
  "queuedAt": "2024-09-01T12:00:00.000Z",
  "processedByHousekeeping": false,
  "processedAt": null
}
```

Queue key format: `QUEUE_CRL_<base64_url>`

### Performance Optimizations

- **Set-based serial lookups**: O(1) revocation checks using JavaScript Set
- **Lazy CRL loading**: CRLs loaded on-demand, not preemptively
- **Smart caching**: CRLs cached in KV until `nextUpdate` time
- **Deferred processing**: Large CRLs offloaded to housekeeping container
