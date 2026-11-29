# [CVE-TBD] TP-Link TL-WR841N v14 Unauthenticated Administrative Credential Modification via /cgi/auth (CWE-306)

## VulDB Submission Fields

- Vendor: TP-Link
- Product: TL-WR841N v14
- Version or Commit: 0.9.1 4.19 Build 260312 Rel.49108 (US)
- Vulnerability: Missing Authentication for Critical Function / Unverified Password Change (CWE-306)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A missing authentication vulnerability was discovered in the TP-Link TL-WR841N v14 wireless router firmware 0.9.1 4.19 Build 260312 Rel.49108. The /cgi/auth handler (http_rpm_auth_main in /usr/bin/httpd) reads the data-model object USER_CFG and, when the request carries an oldPwd attribute equal to the current administrator password together with name and pwd attributes, writes a new administrator name and password back through rdp_setObj; the handler performs no session, cookie or credential check of its own. The only server-side gate is checkOidAuth(), which returns true for the pair ("/cgi/auth", act=8) only when the byte at offset 13 of the MULTIMODE data-model object (field First_login, factory default 1, loaded by the cos data-model daemon from /etc/reduced_data_model.xml at boot) is non-zero, so the endpoint is reachable before login; that byte is never cleared by the credential-change path, because libcmm's rsl_setUserCfgObj clears the neighbouring byte at offset 12 (Webauth_first_login) instead, and no other writer of First_login exists in httpd, libcmm or cos. Consequently an unauthenticated LAN client can disclose the administrator user name with a single POST to /cgi?8 whose body header is [/cgi/auth#0,0,0,0,0,0#0,0,0,0,0,0]0,1 followed by a dummy attribute (the response contains var curName="admin";), and can replace the administrator name and password by sending the same request with three attributes oldPwd, name and pwd, which returns $.ret=0 and is confirmed by re-reading the user name; the request is identical on a device whose First_login byte is zero and is then rejected with [error]71111, which shows that the parameter set alone is insufficient and that the state established by another program is what opens the path. Because the factory administrator password is the well-known value admin (the vendor's own login page hard-codes oldPwd:"admin" for this flow) and because /cgi/auth performs no attempt throttling while /cgi/login applies one, an attacker on the LAN can take over a device that still uses the factory password without authenticating, and can use the same endpoint as an unthrottled password oracle. Reproduction: curl -e http://<host>/ -d '[/cgi/auth#0,0,0,0,0,0#0,0,0,0,0,0]0,3\r\noldPwd=admin\r\nname=pwned\r\npwd=NewPass123\r\n' 'http://<host>/cgi?8' returns $.ret=0 and a following read returns var curName="pwned"; Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

# CVE-TBD: Unauthenticated administrative credential modification via /cgi/auth in TP-Link TL-WR841N v14

## Summary

The TL-WR841N v14 firmware implements its whole web API on two endpoints, `/cgi` and `/cgi_gdpr`,
which carry a small "data model" protocol (`act`, object name, attribute list). The handler
`/cgi/auth` is meant to let a first-time user set the administrator password during initial
provisioning. The handler itself never checks a session: authorisation is decided earlier by
`checkOidAuth()`, and for `/cgi/auth` that function returns true only while a factory data-model
flag (`MULTIMODE.First_login`) is set. That flag is loaded by the `cos` data-model daemon at boot and
is never cleared afterwards, so the endpoint remains reachable without authentication and performs a
privileged write of `USER_CFG.AdminName` / `USER_CFG.AdminPwd` on request.

## Affected Product and Firmware

- Vendor: TP-Link
- Product: TL-WR841N v14 (Wireless N Router, MT7628, US SKU)
- Firmware tested: `0.9.1 4.19 Build 260312 Rel.49108` (archive member
  `TL-WR841Nv14_US_0.9.1_4.19_up_boot[260312-rel49108]_2026-03-12_05.39.19.bin`)
- Firmware image SHA-256: `abd1210c7e9c0c41194fe73240cc44e95ed4285e53598d6203c3ceb9773eaed9`
- Architecture: MIPS32 little-endian, uClibc 0.9.33.2, web server `/usr/bin/httpd`,
  data-model library `/lib/libcmm.so`, supervisor/data-model daemon `/usr/bin/cos`
- Other versions and hardware revisions were not tested.

## Vulnerability Details and Root Cause

Two cooperating defects:

1. `httpd` performs no authentication inside the handler.
   `/usr/bin/httpd`, `http_rpm_auth_main` (0x40c2a0) reads `USER_CFG` from the data model and, if
   the request attribute `oldPwd` equals the current `adminPwd` and both `name` and `pwd` are present,
   writes the new values with `rdp_setObj(0,"USER_CFG",...)`. Nothing in the function inspects the
   session index (`a1[13]`), a cookie, or an `Authorization` header; the only normalisation is
   `if ((unsigned)(uid-1) >= 2) uid = 1;`, which simply forces the admin branch.

2. The gate that is supposed to restrict the handler to the first-boot window never closes, and it
   tests a different byte than the one the credential-write path clears.
   `checkOidAuth` (0x40b11c) compares the requested object/act against a static allow-list and then:

   ```c
   if (!rdp_getObjStruct("MULTIMODE", addr, 176, obj)) {
       if (obj[13]) {                                   /* MULTIMODE.First_login */
           if (!strcmp("/cgi/auth", oid)) return act == 8;
       }
   }
   ```

   The `MULTIMODE` object layout in the decrypted data-model file is
   `+0 Device_first_setup, +1 Webauth_first_login_user, +2 OneKeyRePressed, +3 Mode[9],
   +12 Webauth_first_login, +13 First_login, +14 IsDefaultPwd, +15 Router_IPInterfaceIPAddress[16], ...`
   with `First_login d=1`, i.e. offset 13 defaults to 1 on a factory device.

   The only code that clears a first-login marker is libcmm's `rsl_setUserCfgObj`, which is executed on
   every `USER_CFG` write:

   ```c
   dm_getObj(0xF4 /* MULTIMODE */, addr, 0xB0, obj);
   if (obj[12]) { obj[12] = 0; dm_setObj(0xF4, addr, obj); }   /* clears Webauth_first_login */
   rsl_sendHttpdUserCfg(...);
   ```

   It clears offset 12, while `checkOidAuth` reads offset 13; `First_login` is consequently never
   written after the factory data model is loaded, and the pre-authentication path stays open for the
   lifetime of the device. A static sweep of `httpd`, `libcmm.so` and `cos` found no other writer of
   `First_login`.

## Vulnerable Component / Function / Call Chain

```
POST /cgi?8
  http_parser_main (executes the handler directly for any URI containing "/cgi")
    http_cgi_main (act 8 → ACT_CGI)
      checkOidAuth("/cgi/auth", 8)
        rdp_getObjStruct("MULTIMODE")      -> reads First_login (offset 13)
      http_alias_getAlias("/cgi/auth")
      http_rpm_auth_main
        rdp_getObj(0,"USER_CFG")           -> adminName / adminPwd
        strcmp(oldPwd, adminPwd)
        rdp_setObj(0,"USER_CFG",...)       -> writes AdminName / AdminPwd
          rsl_setObj -> rsl_setUserCfgObj
            dm_setObj(0xF4)                -> clears Webauth_first_login (offset 12, not 13)
            dm_setObj(USER_CFG)            -> credential write
```

## State Dependency Analysis

| Item | Value |
|---|---|
| State variable | `MULTIMODE.First_login`, data-model object offset 13, type `b`, model default `d=1` |
| Storage | TP-Link data model in System V shared memory (key 1234), built by `cos` |
| Writer | `cos`/`libcmm` `dm_restoreCfg` at boot from `/etc/reduced_data_model.xml` defaults; no runtime writer exists |
| Reader | `httpd` `checkOidAuth`, per `/cgi` request |
| Read timing | every request (T0) |
| Effective timing | immediate (no restart required) |
| Gate | `checkOidAuth("/cgi/auth", 8)` true only while offset 13 is non-zero |
| Sink | `rdp_setObj` → `dm_setObj` write of `AdminName` / `AdminPwd` |

This is an S4 phase state with an M4 (stage window) justification: the state exists only because the
factory data model defines it, cannot be produced by the request itself, and the code that was
supposed to end the window clears a different byte.

## Why Parameter Constraints Are Insufficient

The credential-change request is complete and correct (valid current password, new name, new
password) and is nevertheless rejected with `[error]71111` when `First_login` is 0, because the
authorisation decision is taken from a data-model byte and not from any request field. Conversely,
the same request is accepted when the byte is 1. The differentiating factor is therefore device
state written by another program (`cos`), not an input constraint; no request parameter can satisfy
the gate when the state is absent.

## Required Operation Sequence

1. Device boots; `cos` builds the data model from the factory image and leaves `First_login = 1`.
2. No login is performed (no cookie, no `Authorization` header).
3. `POST /cgi?8` with body header `[/cgi/auth#0,0,0,0,0,0#0,0,0,0,0,0]0,3` and attributes
   `oldPwd=<current password>`, `name=<new name>`, `pwd=<new password>`.
4. The gate hits and the credential write is executed.

## Counterfactual Validation

All runs were performed against a rehosted instance of the tested firmware in an isolated QEMU
Maltese/MIPS virtual machine with the original user-space binaries; the client was a host in the
router's LAN subnet.

| Run | State | Request | Observed |
|---|---|---|---|
| A | `First_login = 0` (data-model default patched in the test image) | read + change with the correct current password | `[error]71111` for both — gate not hit, no user-name leak, no write |
| B | `First_login = 1` (factory model) | `[/cgi/auth#...#...]0,1` + dummy attribute | `var curName="admin";` |
| B | `First_login = 1` | three attributes, `oldPwd=wrongpwd` | `$.ret=71233;` (handler reached, comparison performed, no write) |
| B | `First_login = 1` | three attributes, `oldPwd=admin, name=pwned, pwd=NewPass123` | `$.ret=0;`, read-back `var curName="pwned";` |
| B | `First_login = 1` | second change with the new password | `$.ret=0;`, read-back `var curName="pwned2";` — the endpoint stays open |
| C | `First_login = 0`, then the same valid change request | — | `[error]71111` — denied although the password is correct |
| D | `First_login = 1`, no target request | — | read-back `var curName="admin";` (unchanged) |

## Authentication Requirements and Attack Conditions

- No authentication, no session, no CSRF token.
- The client must be able to reach the web management port (LAN side by default; also via the
  remote-management listener when enabled).
- A `Referer` header containing `http://<device-address>/` is required by the HTTP parser for any
  non-root URI; it is set by any browser and trivially by a script.
- Changing the credentials additionally requires knowledge of the current administrator password.
  On a factory device that password is `admin` (model default `AdminPwd d=admin`), which the vendor's
  login page itself hard-codes (`oldPwd:"admin"`), so a device still using the default can be taken
  over without authentication.

## Proof of Concept and Reproduction

`poc.sh` (same directory) performs, by default, the non-destructive checks: it reads the state byte,
discloses the administrator user name, and probes the handler with a wrong password (proving that the
handler is reachable and evaluates the password without a session). The credential write itself is
opt-in (`--change`) and the script restores the original name and password afterwards.

Expected output of `./poc.sh <host>`:

```
[*] MULTIMODE.First_login = "1"
[*] unauthenticated admin user name: var curName="admin";
[*] wrong-password probe (no session): $.ret=71233        <- handler reached, not 401
```

Expected output of `./poc.sh <host> --change` (test device only):

```
[*] change request: $.ret=0
[*] read-back user name: var curName="pwned"
[*] restore request: $.ret=0
```

## Observed Results and Evidence

- A: `[error]71111` (denied) with `first_login=0`.
- B: `var curName="admin";` then `$.ret=0;` then `var curName="pwned";` then a second change
  `$.ret=0;` → `var curName="pwned2";`.
- The wrong-password control returns `$.ret=71233;`, distinguishing "handler not reached" from
  "authentication check performed".

## Security Impact

An unauthenticated attacker on the LAN (or on the WAN when remote management is enabled) can:
1. disclose the administrator user name;
2. replace the administrator name and password on any device that still uses the factory password,
   thereby taking over the device (and locking out the owner) without ever authenticating;
3. use `/cgi/auth` as an unthrottled password oracle: unlike `/cgi/login`, which increments
   `g_http_authUsrInfo` and enforces `forbidTime`, the handler performs no attempt counting, so the
   login lockout can be bypassed for online guessing.

## CWE and CVSS Vector

- CWE-306 Missing Authentication for Critical Function (primary), CWE-620 Unverified Password Change
- CVSS 3.1: `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (8.8) — LAN attacker, no privileges, full
  confidentiality/integrity impact when the factory password is in use. If only the user-name
  disclosure and the unauthenticated-but-password-gated change are considered, the score is
  `AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` (5.4).

## Related CVEs / Novelty Analysis

- Public TL-WR841N v14 entries found during the novelty check cover authenticated command injection
  (CVE-2026-3227 family) and a null-pointer dereference (CVE-2025-9014); none describes
  `/cgi/auth`, the `USER_CFG` write path, or the `MULTIMODE.First_login` gate.
- The team firmware repository contains no `tp-link/tl-wr841n` entry (checked root index and tree).
- The defect is not a variant of a published `/cgi` OID authorisation issue for this model that the
  novelty search could locate.

## Suggested Remediation

- Require an authenticated administrator session (or the pre-login CSRF/RSA handshake) for
  `/cgi/auth`; do not rely on a data-model byte for authorisation.
- Clear `MULTIMODE.First_login` (offset 13) — or remove the dynamic rule — once the administrator
  password has been set, and re-check it atomically with the write.
- Apply the same attempt counter and lockout used by `/cgi/login` to `/cgi/auth`.
- Do not ship a fixed default administrator password; force a per-device password or a physical
  presence check for first-time provisioning.

## Disclosure Status

- Reported to the vendor: yes (team process)
- CVE: CVE-TBD
- Public advisory: pending
