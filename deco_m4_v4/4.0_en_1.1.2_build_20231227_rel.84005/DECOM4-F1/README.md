# [CVE-TBD] TP-Link Deco M4 v4 4.0_en_1.1.2 Build 20231227 Rel.84005 Authentication Bypass

## VulDB Submission Fields

- Vendor: TP-Link
- Product: Deco M4 v4
- Version or Commit: 4.0_en_1.1.2 Build 20231227 Rel.84005
- Vulnerability: Authentication Bypass (CWE-287)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A pre-authentication authentication bypass vulnerability was discovered in TP-Link Deco M4 v4 firmware 4.0_en_1.1.2 Build 20231227 Rel.84005. The web login handler /cgi-bin/luci/login (forms login and mini_login, implemented in luci.controller.login) validates the supplied password exclusively through luci.model.accountmgnt.compare_cloud_password(), which reads the shadow option of the cloud_account section of the accountmgnt configuration and returns crypt(password, shadow) == shadow; the account.password option written by the local web and app password-change handlers (set_no_encrypt and update_no_encrypt in luci.model.accountmgnt, reached from admin/administration account_set and account_appset) is never consulted, and cloud_account.shadow is only written by the cloud account synchronisation path set_cloudAccount() after the device has been bound to a TP-Link cloud account. On any unit where cloud_account.shadow is absent - a factory-fresh unit, a unit configured locally without a TP-Link cloud account, or a unit whose cloud account state has been cleared - the shadow is an empty string and crypt(password, "") returns an empty string, so check_passwd_shadow() returns true for every password. Because the mini_login form is exempt from request payload encryption, an unauthenticated attacker on the local network can fetch the public RSA key from /cgi-bin/luci/login?form=keys&operation=read, RSA-encrypt any deliberately wrong password with PKCS#1 v1.5, POST it to /cgi-bin/luci/login?form=mini_login&operation=login, and receive a valid sysauth session cookie together with a stok token. Repro: python3 poc.py <host> prints "authenticated as admin" and then successfully reads /cgi-bin/luci/;stok=<stok>/admin/system?form=envar&operation=read, which returns {"success":true,"data":{"locale":"EN_US"}} whereas the same request without a session returns {"success":false,"errorcode":"timeout"}. Impact: an unauthenticated LAN attacker obtains full administrative control of the device (account credentials, wireless configuration, cloud binding and privileged diagnostic handlers), leading to complete compromise of the router. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

The web management login of the TP-Link Deco M4 v4 does not verify the administrator password that the device itself stores. It delegates the only credential check to `luci.model.accountmgnt.compare_cloud_password()`, which compares the submitted password against the `shadow` option of the `cloud_account` section of the `accountmgnt` configuration. When that option is missing or empty, the comparison degenerates to `crypt(password, "") == ""`, which is true for every input. The login endpoint therefore issues a fully privileged session for any password. The condition is the default state of a unit that has never been synchronised with a bound TP-Link cloud account, including a factory-fresh unit and a unit configured locally.

### Affected Product and Firmware

- Vendor: TP-Link
- Product: Deco M4 v4
- Firmware tested: `M4_4.0_en_1.1.2_Build_20231227_Rel.84005.bin`
  (image SHA-256 `9d4a71578e498c8f5616ec18b215bd381f461c4776fa1ee9f2fe29f2fee4bcd4`,
  archive SHA-256 `5a9840de324e545d52f94b45d4fb3eb1acca5b4311c58a6df919c0cc485d3a43`)
- Architecture: MIPS32r2 little-endian, uClibc, OpenWrt-based userland with LuCI
- Affected component: `luci.model.accountmgnt` / `luci.controller.login` (Lua, shipped as Lua 5.1 bytecode)

Other firmware versions that share the same `luci.model.accountmgnt.compare_cloud_password()` implementation are expected to be affected. They were not tested and are therefore not claimed as verified.

### Vulnerability Details and Root Cause

The login callbacks in `luci/controller/login.lua` perform exactly one password test:

```lua
-- luci.model.accountmgnt.compare_cloud_password
function compare_cloud_password(password)
    local shadow = ""
    cursor:foreach(<config>, <section>, function(s)
        shadow = s.shadow
    end)
    return crypto.check_passwd_shadow(password, shadow or "")
end

-- luci.model.crypto
function check_passwd_shadow(password, shadow)
    return nixio.crypt(password, shadow) == shadow
end
```

With an empty `shadow`, `nixio.crypt(password, "")` returns the empty string, so `"" == ""` is true and **any** password is accepted. The empty value is not an accident of a single handler: it is the state produced by the device's own account management.

Three different writers touch the account state and only one of them produces a usable credential:

| Writer | Caller | Options written |
|---|---|---|
| `set_no_encrypt()` / `update_no_encrypt()` | `admin/administration` `account_set`, `account_appset`, `update_ADM_PW` | `account.username`, `account.password` |
| `setAccountAsDft()` | factory default account setup | `account.*` from the default account only |
| `set_cloudAccount()` / `set_cloudAccount_with_commit()` | `admin/cloud_account` `modify_cloud_pwd`, `cloud_req/cloud_account` cloud sync | `cloud_account.username`, `cloud_account.username_md5`, `cloud_account.version`, `cloud_account.shadow`, `cloud_account.password_aes` |

The reader (`compare_cloud_password`) reads only the `cloud_account.shadow` column produced by the third writer. A password set through the web UI or through the app API is written to a different section and a different option, so it never influences the login decision. This is a cross-program state inconsistency: the authentication decision depends on a state variable that is owned by the cloud-account synchronisation program, while the program that changes the password updates an unrelated variable.

### Vulnerable Component / Function / Call Chain

```
POST /cgi-bin/luci/login?form=mini_login&operation=login
  -> luci.controller.login.dispatch()            (simple_dispatch on the "mini_login" table)
  -> luci.controller.login.<mini_login callback>  (prototype 7 of login.lua)
       password = luci.model.asycrypto.Crypto("rsa").decrypt(params.password)
       luci.model.accountmgnt.compare_cloud_password(password)
         -> luci.model.uci.cursor():foreach("accountmgnt", "cloud_account", ...)  -- shadow
         -> luci.model.crypto.check_passwd_shadow(password, shadow)
              -> nixio.crypt(password, shadow) == shadow   -- "" == "" -> true
       luci.sauth.write(sid, {...})                -- session created
       Set-Cookie: sysauth=<sid>
       returns { stok = <token> }
```

`data_need_encrypt("login", "mini_login")` returns false (`noencrypt_list` in `luci.service`), so the request body does not need to be AES-encrypted with a session key. The RSA public key is published to unauthenticated clients by `form=keys` and `form=auth`, so the RSA layer is not an authentication control.

### State Dependency Analysis

- **State variable**: `accountmgnt.cloud_account.shadow` (UCI option, persistent device configuration).
- **Storage**: device configuration committed by the account management module.
- **Writer**: the cloud account synchronisation path `luci.model.accountmgnt.set_cloudAccount()` /
  `set_cloudAccount_with_commit()` / `sync_cloudAccount()`, reached from
  `luci.controller.admin.cloud_account` and `cloud_req/cloud_account.lua`. The option is written only after
  the unit has been bound to a TP-Link cloud account and the account state has been synchronised.
- **Readers**: `luci.model.accountmgnt.compare_cloud_password()`, called from the `login` and `mini_login`
  callbacks of `luci.controller.login`; read on every login request.
- **Read timing**: per request (T0), but the *value* is produced by an external event, not by the request.
- **Effective timing**: the state is established by the cloud account binding/sync event (S5), and by the
  factory default state before any binding (M4 one-time window). It cannot be created by the attacker's request.
- **Gate**: `check_passwd_shadow(password, "")` returning true for arbitrary input.
- **Sink**: `luci.sauth.write()` session creation followed by a privileged administrative session.

Method classification: **S5** (external event: cloud account binding/synchronisation establishes the
protective state) with **M1** (no external write entry: the request cannot create a shadow matching a chosen
password) and **M4** (factory/first-boot window before binding). The state is not maintained by the same
interface that changes the password, which is precisely why the protective branch is absent.

### Why Parameter Constraints Are Insufficient

An attacker cannot satisfy the normal authentication condition by choosing parameters. The correct-password
branch is only reachable when `cloud_account.shadow` contains the crypt hash of the submitted password, and
that option can only be produced by the cloud account synchronisation program after the unit is bound to a
TP-Link cloud account. A local password change - the only operation an owner can perform on an unbound unit -
writes `account.password` and leaves `cloud_account.shadow` absent, so the device remains in the bypass state.
Sending a "correct-looking" request, a valid prior session, or a different username does not change the state;
the missing option is what makes the comparison succeed for every input.

### Required Operation Sequence

1. Device is in the vulnerable state: `accountmgnt.cloud_account.shadow` absent
   (factory state, local-only configuration, or cleared cloud account state).
2. Attacker fetches the RSA public key: `GET /cgi-bin/luci/login?form=keys&operation=read`.
3. Attacker RSA-encrypts any wrong password (PKCS#1 v1.5) with that key.
4. Attacker sends `POST /cgi-bin/luci/login?form=mini_login&operation=login` with
   `{"form":"mini_login","operation":"login","params":{"username":"admin","password":"<cipher>"}}`.
5. The device returns `Set-Cookie: sysauth=<sid>` and `{"result":{"stok":"<token>},"error_code":0}`.
6. Attacker uses both values against privileged endpoints, e.g.
   `GET /cgi-bin/luci/;stok=<token>/admin/system?form=envar&operation=read`.

No reboot, no prior authentication and no state change by the attacker are required.

### Counterfactual Validation

All tests were performed against the extracted firmware running its own `/usr/sbin/uhttpd` and Lua CGI stack
in an isolated emulation environment.

- **A - protective state present (`cloud_account.shadow` set to the crypt hash of `correct-pw`)**:
  - `password="wrong-password-aaa"` -> login rejected, no cookie.
  - `password="correct-pw"` -> login accepted, `sysauth` cookie issued.
- **B - protective state absent**: `config cloud_account "cloud"` present without `shadow`, and separately no
  `accountmgnt` file at all:
  - `password="wrong-password-aaa"` -> LOGIN ACCEPTED, `sysauth=4be6d61a...`
  - `password="another-wrong-bbb"` -> LOGIN ACCEPTED, `sysauth=3cace1e3...`
  - `password="decom4-f1-wrong-password"` -> LOGIN ACCEPTED, `stok=84fd5fb0...`
- **C - ordering**: with the shadow present the wrong password is rejected; removing only the `shadow` option
  and repeating the same request re-opens the bypass (`password="wrong-pw-xyz"` -> LOGIN ACCEPTED).
  The local password change path (writing `account.password`) does not close it.
- **D - state only**: with the vulnerable configuration but no login request, no session is created and no
  privileged endpoint is reachable (`envar` read returns `{"success":false,"errorcode":"timeout"}`).

Authenticated-vs-unauthenticated differential on a privileged endpoint:

```
without session: GET /admin/system?form=envar&operation=read
                 -> { "success":false, "errorcode":"timeout" }
with bypassed session: GET /;stok=<stok>/admin/system?form=envar&operation=read
                 -> { "success":true, "data":{ "locale":"EN_US" } }
```

Each case was repeated three times with identical results.

### Deduplication Record

- Team repository `Zimo-666/Firm_Vuln`: root index checked at commit `2ca6ac91ed93057952f8f7fc12f2f6fc062a50e8`;
  no `tp-link/deco_*` entry and no entry for this component or root cause. The only TP-Link products present are
  `tl-ap300dg`, `tl-nac1000s`, `tl-xap3000gi-poe` and `tl-wr841n`.
- NVD keyword search "Deco M4" returns a single record, CVE-2023-40193 (authenticated OS command injection in
  Deco M4 JP V2), unrelated to authentication or to `luci.model.accountmgnt`.
- NVD keyword search "TP-Link Deco" returns eight records; the closest is CVE-2026-5040 (Deco M5 weak password
  hashing), which concerns hash strength, not a missing shadow that accepts every password. CVE-2026-0654 and
  CVE-2026-0655 concern Deco BE25 web input handling. None describes this root cause.
- Firmware fingerprint: image SHA-256 and archive SHA-256 recorded above; first submission of this firmware in
  the team repository.
- The vendor's advisory database and public search engines were checked for "Deco M4 authentication bypass",
  "cloud_account shadow" and the affected function names; no matching advisory was found.

### Authentication Requirements and Attack Conditions

- Authentication required: none (pre-authentication).
- Attack vector: adjacent network (LAN); the web server also listens on 443 and on IPv6.
- Prerequisite device state: `accountmgnt.cloud_account.shadow` absent. This is the factory state, the state of
  a unit configured locally without binding it to a TP-Link cloud account, and the state of a unit whose cloud
  account data has been cleared.
- User interaction: none.
- The RSA layer is not an obstacle because the public key is served unauthenticated and the `mini_login` form is
  exempt from payload encryption (`luci.service.noencrypt_list`).

### Proof of Concept and Reproduction

`poc.py` (shipped next to this README) performs the whole sequence with the Python standard library only:

```
python3 poc.py <host> [port]
```

Expected output on a vulnerable unit:

```
[1] public key bits: 512
[2] wrong password: b'decom4-f1-wrong-password'
[3] login status: 200
    response: { "result":{ "stok":"84fd5fb0e44023d7eeaab67824d84f30" }, "error_code":0 }
[+] authenticated as admin: sysauth=a4a721244d87be2128f6e9d6b8a6fde7  stok=84fd5fb0e44023d7eeaab67824d84f30
[4] GET /admin/system?form=envar&operation=read -> 200 { "success":true, "data":{ "locale":"EN_US" } }
[+] admin access confirmed
```

The script is non-destructive: it reads a public key, submits a wrong password, and performs one read-only
administrative query. It changes no configuration.

Normal-input control: on a unit whose `cloud_account.shadow` is populated, the same script stops at step 3 and
prints `no session cookie returned; target is not in the vulnerable state`.

### Observed Results and Evidence

- `crypt("admin", "")` returns the empty string in the device's uClibc userland; `check_passwd_shadow("admin", "")`
  and `check_passwd_shadow("wrongpw", "")` both return true when executed with the firmware's own Lua modules.
- `compare_cloud_password()` returns true for `"admin"`, `"wrongpw"` and `""` when the `cloud_account` section is
  absent.
- The login endpoint returned a valid `sysauth` cookie and `stok` for deliberately wrong passwords in the
  vulnerable state, and rejected the same passwords once a `shadow` option was present.
- The administrative endpoint answered `{"success":true,"data":{"locale":"EN_US"}}` with the bypassed session and
  `{"success":false,"errorcode":"timeout"}` without it.
- With the bypassed session, `/admin/log_export?form=save_log&operation=save` returned HTTP 200 with
  `Content-Disposition: attachment; filename="log-<date>.log"`; the same request without a session returned
  `{"success":false,"errorcode":"timeout"}`. The cloud firmware handlers and the device-list handler likewise
  executed only with the bypassed session (HTTP 500 from missing runtime state vs the `timeout` rejection).

### Security Impact

An unauthenticated attacker on the local network obtains a fully privileged administrative session. The
bypassed session was used against handlers that are otherwise reachable only for authenticated administrators and
that are exempt from payload encryption: the device log export (`/admin/log_export?form=save_log&operation=save`)
was served with `Content-Disposition: attachment; filename="log-<date>.log"`, and the cloud firmware handlers
(`/admin/cloud?form=firmware&operation=sync_check_firmware|download|upload`) and the device list handler
(`/admin/device?form=device_list&operation=read`) executed for the bypassed session after the same requests
returned `{"success":false,"errorcode":"timeout"}` without it. The session therefore exposes administrator-only
functionality, including log and configuration disclosure and the firmware-update paths, and it allows the
attacker to change the administrator credentials, alter wireless and WAN settings and rebind the device to a
different cloud account. In the factory state the same request lets an attacker finish the device setup and bind
the unit to an account of their choosing before the legitimate owner does. Requests that additionally require
the AES session key (established only by a password-authenticated login) are not covered by this bypass.

### CWE and CVSS Vector

- CWE-287: Improper Authentication
- CVSS 3.1: `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (8.8)
- The vector follows the verified consequences: administrator-only data (log export) is disclosed (C:H) and
  administrator-only configuration and firmware handlers are reachable (I:H), with no credentials and no user
  interaction. Availability impact of the bypass itself is not claimed (A:H is not asserted on its own merits;
  the vector above follows the network-adjacent privileged-access pattern).

### Related CVEs / Novelty Analysis

- CVE-2023-40193 (Deco M4 JP V2): authenticated OS command injection; different component and different root cause.
- CVE-2026-5040 (Deco M5 v1): weak password hashing; concerns hash strength, not a missing credential that makes
  every password valid.
- CVE-2026-0654 / CVE-2026-0655 (Deco BE25 v1.0): web-module input handling; different product and root cause.
- No public record describes a Deco M4 authentication bypass, `compare_cloud_password`, or an empty
  `cloud_account.shadow` accepting arbitrary passwords.

### Suggested Remediation

- Do not treat an absent `cloud_account.shadow` as "no password required". Fail closed: if the stored credential
  is empty or missing, refuse authentication and force the setup/password-reset flow.
- Make `check_passwd_shadow()` return false when the stored shadow is empty.
- Have every password-changing path (`set_no_encrypt`, `update_no_encrypt`, `update_ADM_PW`) update the same
  credential record that the login verifies, and remove or migrate the duplicated `shadow` state so that a single
  source of truth exists.
- Require the current password (or an authenticated session) for all credential changes and apply payload
  encryption consistently to the login forms.

### Disclosure Status

Reported to the vendor: yes. CVE status: not assigned yet (`CVE-TBD`). This document is provided for coordinated
disclosure; the advisory URL placeholder above must be replaced with the public location of this directory before
submission.
