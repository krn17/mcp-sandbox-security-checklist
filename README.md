# MCP Server & AI Coding Preview Sandbox Security Checklist (2026)

A vendor-neutral defensive engineering checklist and minimal runnable reference implementations (Go & Python) for hardening **Model Context Protocol (MCP) servers**, **AI agent tool gateways**, and **untrusted web preview sandboxes**.

Maintained by [DomainFA Security](https://security.domainfa.com/ai-agent-mcp-security) · Companion writeups: [2026 MCP & Preview Sandbox Checklist](https://domainfa.com/blog/securing-mcp-servers-and-ai-preview-sandboxes-2026-checklist) · [Z3 SMT & Go Fuzzing Invariants](https://domainfa.com/blog/z3-formal-verification-and-fuzzing-security-invariants)

---

## Five Core Defensive Seams

### 1. Browser Origin Isolation for Generated Previews
- [ ] Serve untrusted AI-generated previews from a **completely separate registrable apex domain** (`<id>.preview-sandbox.example`), never from your primary application domain or a subdomain of it.
- [ ] Never combine `allow-scripts` and `allow-same-origin` on an `<iframe>` hosted on your control-plane apex (scripts inside can call `window.frameElement.removeAttribute("sandbox")` and access cookies/localStorage).
- [ ] Bind private draft preview tokens (`?pt=`) to a single `preview_id` with a short TTL, validate in constant time, emit `Cache-Control: private, no-store`, `Referrer-Policy: no-referrer`, and `X-Robots-Tag: noindex, nofollow`, and reject preview tokens on all `/api/*` routes.

### 2. Ephemeral Build & Tool Container Hardening
- [ ] Assume arbitrary code execution inside any container running `npm`, `vite`, `tsc`, or `python` on user- or agent-authored files.
- [ ] Isolate builds with user-space kernel virtualization (`gVisor` / `runsc` or microVM), `--network=none`, `--read-only`, `--ipc=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, non-root UID, and strict `--pids-limit` / `--memory` / `--cpus` bounds.
- [ ] Pin base images by immutable `@sha256:...` digest and mount zero production secrets or `.env` files into the build environment.
- [ ] For MCP tools requiring controlled outbound HTTP fetch, validate resolved IPs inside the socket `Control` hook before `connect()` and block `127.0.0.0/8`, `169.254.0.0/16` (cloud metadata), `100.64.0.0/10` (CGNAT), RFC 1918 private ranges, IPv4-mapped IPv6, and link-local/ULA IPv6 at both the dialer and host firewall.

### 3. Build-Time CSS (`@config` / `@plugin` / `@import`) RCE Prevention
- [ ] Pass a host-owned, read-only configuration path to Tailwind/PostCSS bundlers and reject `@config` and `@plugin` directives inside user-editable stylesheets.
- [ ] Restrict CSS `@import` resolution strictly to pre-bundled stylesheets or relative paths inside `src/styles/`, blocking `..`, `http://`, `data:`, and `.js`/`.cjs`/`.mjs` extensions.
- [ ] Keep bundler `content` globs static (never interpolate untrusted filenames into glob patterns).

### 4. Symlink-Safe Host Artifact Traversal (`dir_fd` + `O_NOFOLLOW`)
- [ ] Never grant API or web workers membership in the `docker` or `lxd` Unix groups (host root equivalence).
- [ ] Never validate untrusted workspace paths with `Lstat()` / `EvalSymlinks()` followed by `Open()` (intermediate symlink TOCTOU race).
- [ ] Walk untrusted relative paths one component at a time relative to a pinned directory file descriptor (`openat` with `O_DIRECTORY | O_NOFOLLOW`, or Linux `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`). See [`go/safe_fs.go`](go/safe_fs.go).

### 5. Bounded Fixed-Point Sanitization & Post-Canonicalization Validation
- [ ] Never rely on single-pass regex stripping for HTML, SVG, or Markdown outputs from MCP tools (nested constructs like `<scr<script>ipt>` reconstruct active tags after one pass).
- [ ] Run structural sanitization to a bounded fixed point (`output == prevOutput` within a strict iteration cap) and **fail closed** if it does not converge. See [`go/fixed_point_sanitizer.go`](go/fixed_point_sanitizer.go).
- [ ] Enforce length, redirect, and hostname bounds *after* canonicalization (Unicode/Punycode expansion, dot-segment cleaning) and test idempotency with Go `testing.F` fuzzing and Z3 SMT arithmetic checks. See [`python/z3_invariants_demo.py`](python/z3_invariants_demo.py).

---

## Running the Reference Tests

```bash
# Go reference helpers & negative security tests (zero external dependencies)
cd go && go test -v ./...

# Optional Z3 SMT arithmetic invariant demo (requires: pip install z3-solver)
python3 python/z3_invariants_demo.py
```

---

## License

MIT License — see [`LICENSE`](LICENSE).
