# [CVE-TBD] TP-Link TL-AP300DG Industrial V1.0 Unauthenticated Session Invalidation in LuCI confirm_login

## VulDB Submission Fields

- Vendor: TP-Link
- Product: TL-AP300DG Industrial
- Version or Commit: V1.0, firmware 1.0.8 Build 20231102 Rel.37389
- Vulnerability: Missing Authentication for Critical Function (CWE-306)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A vulnerability was discovered in the TP-Link TL-AP300DG Industrial firmware V1.0 (1.0.8 Build 20231102 Rel.37389). The LuCI web dispatcher exposes a confirm_login action without authentication: a POST to /cgi-bin/luci/ds with body {"confirm_login":true,"method":"do"} and no session token reaches do_confirm_login, which scans the session directory and kills every session whose token does not match the token embedded in the request URI. With no token in the URI, every active web session is terminated. An unauthenticated remote attacker can repeatedly log out all administrators, causing a management-plane denial of service. In the laboratory a session file was created, the unauthenticated request returned {"error_code":0}, and the session directory was emptied; the same result was obtained when the attacker had no session for its own IP. Proposed CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L (5.3).
```

---

## Technical Disclosure

# CVE-TBD: Unauthenticated session invalidation in the LuCI dispatcher of TP-Link TL-AP300DG Industrial

## Summary

The LuCI web dispatcher ( `/www/cgi-bin/luci`, `/usr/lib/lua/luci/dispatcher.lua`) has a
`confirm_login` action used by the UI to convert a token session into an IP-bound session.
The dispatcher lets requests that carry `confirm_login` in the JSON body skip the session
token mismatch rejection, and `do_confirm_login()` then iterates over the session directory
and deletes every session whose token differs from the token parsed out of the request URI.
When the request contains no `=.../` token, all session files are deleted. The request needs
no credentials and no prior session.

## Affected Product and Firmware

- Vendor: TP-Link
- Product: TL-AP300DG Industrial (industrial dual-band wireless access point, China market)
- Firmware: V1.0 upgrade software `20231102_1.0.8`
  - upgrade archive: `TL-AP300DG Industrial V1.0_1.0.8_Build_20231102_Rel.37389.bin`
  - SHA-256 of the vendor ZIP: `b095cadc53dc40800d4cb2a73f78dc14fae6ef6b2f0c5aa5edb642f53f716240`
  - SHA-256 of the firmware image: `a76fe1940519757077485994684721207574f7812a10f28ff99d2732ebbe56d3`
- Architecture: MIPS32 big-endian, uClibc 0.9.33.2; OpenWrt-style root filesystem
- Vulnerable components:
  - `/www/cgi-bin/luci` — SHA-256 `b206ffce026c320d4d550855eba112c8bfe3f5ff0580a1eef497f460429522f5`
  - `/usr/lib/lua/luci/dispatcher.lua` — SHA-256 `c461207e68eefc068aaec590b39b5675626dbeb26e76a4c6eff45d1b221f7aaa`
- Status: latest publicly available firmware for the model at the time of research

## Vulnerability Details and Root Cause

### Request path

The LuCI CGI receives the request and calls `luci.dispatcher.httpdispatch`. The dispatcher
parses the PATH_INFO into `context.urltoken` (segments matching `name=hex`) and, for paths
containing `ds`, parses the JSON request body into `u`.

The session check (dispatcher.lua, around lines 410-432):

```lua
if (a and t.urltoken.stok and t.urltoken.stok ~= a.token)
   or (not a and t.urltoken.stok)
   or (t.urltoken.stok and s and s.token ~= t.urltoken.stok and not u["confirm_login"]) then
    ... write EUNAUTH and return ...
end
if u["confirm_login"] then
    if u.method ~= "do" then
        ... invalid argument ...
    end
    return do_confirm_login()
end
```

A request with `confirm_login` in the JSON body therefore bypasses the token mismatch
rejection and reaches `do_confirm_login()`.

### Session deletion

`do_confirm_login()` (around lines 290-300):

```lua
function do_confirm_login()
    local n = h.sessionpath
    local t = {}
    c.util.consume((i.glob(n.."*/*")), t)
    local o = luci.http.getenv("REQUEST_URI")
    o = string.match(o, "=(.+)/")
    if t ~= {} then
        for _, e in pairs(t) do
            local e = string.match(e, ".+/(.+)")
            local s = h.read(e)
            if s.token ~= o then
                h.kill(e)          -- delete session
            else
                ... rebind session to the client IP ...
            end
        end
    end
    ... return success JSON ...
end
```

- `o` is the token parsed from `=.../` in the URI.
- Every session whose token differs is deleted.
- If the URI contains no `=.../` token, `o` is nil, so **every** session is deleted.

### Authentication requirements

- No credentials, no stok token and no prior session are required.
- The POST body is `{"confirm_login":true,"method":"do"}`.
- The path must contain `ds` so that the JSON body is parsed (for example
  `/cgi-bin/luci/ds`).

## Vulnerable Component / Function / Call Chain

```
POST /cgi-bin/luci/ds  (JSON: confirm_login=true, method=do, no stok)
  -> luci.dispatcher.httpdispatch
  -> dispatch()
     -> confirm_login branch (dispatcher.lua ~427)
     -> do_confirm_login() (dispatcher.lua ~290)
        -> glob(sessionpath*/*) -> for each session
           -> token != URI token (nil) -> luci.sauth.kill(session)
```

## Attack Conditions

- Reachability: the LuCI web interface on the management network (HTTP/HTTPS, default LAN).
- Authentication: none.
- Effect: all active web sessions are terminated; administrators are logged out. The
  device keeps serving traffic and the web server stays up; administrators can log in again,
  but repeated requests keep invalidating their sessions.

## Proof of Concept and Reproduction

`poc.sh <host> [port]` sends the unauthenticated request and prints the result:

```
$ ./poc.sh 192.168.0.254
[*] POST http://192.168.0.254/cgi-bin/luci/ds (no session token, no credentials)
[+] HTTP 200 {"error_code":0}: confirm_login accepted; all active sessions were killed
```

On a device, log in to the web UI in a browser, run the script, then use the UI again:
the session is invalidated and the browser is returned to the login screen. The same can be
verified in the lab by creating a mode-600 session file under the session directory and
observing it being deleted (see the evidence section).

## Observed Results and Evidence

Laboratory (original rootfs under qemu-mips-static, LuCI CGI active, session path
`/tmp/luci-sessions`):

- Test 1: a mode-600 session file for the client IP existed; the unauthenticated POST
  returned `HTTP 200 {"error_code":0}` and the session file was deleted.
- Test 2: no session existed for the attacker IP, but a session for another IP existed;
  the same request returned success and the other session was deleted as well.
- A request without `method:"do"` errors at dispatcher.lua line 429 before reaching the
  deletion loop; `method:"do"` is required.

## Security Impact

Unauthenticated management-plane denial of service: all web administrator sessions are
invalidated. No confidentiality or integrity impact, and no code execution. An attacker on
the management network can keep logging administrators out with a single cheap request.

## CWE and CVSS Vector

- CWE-306: Missing Authentication for Critical Function
- CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L = 5.3

## Related CVEs / Novelty Analysis

- NVD keyword search for `TL-AP300DG`: no results.
- No public CVE was found for the TP-Link LuCI `confirm_login` session-invalidation path.
- Repository: F1-F7 cover configuration restore, TDDPv2, cloud upload, dev_discover,
  lldp and cloud-client certificate validation; this is the first LuCI session-handling
  finding.

## Suggested Remediation

1. Require an authenticated session or a valid token before entering `do_confirm_login()`;
   do not exempt the request from the token mismatch check based solely on the body.
2. Only delete the session identified by the request token, never all sessions whose token
   differs from a missing/invalid value.
3. Bind the confirm_login operation to the session being confirmed and require the correct
   current token.

## Disclosure Status

- Research status: dynamically verified in an isolated MIPS32 laboratory with the original
  rootfs and LuCI CGI; no physical device was modified.
- Reported to the vendor: yes.
- CVE status: CVE-TBD (not assigned yet).
- Advisory URL: to be filled after the public repository copy is created.
