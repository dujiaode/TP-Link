# [CVE-TBD] TP-Link RE450 V4_260915 Improper Authentication

## VulDB Submission Fields

- Vendor: TP-Link
- Product: RE450
- Version or Commit: V4_260915
- Vulnerability: Improper Authentication (CWE-287)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
An improper authentication vulnerability was discovered in TP-Link RE450 firmware V4_260915.
The HTTP management server authorization routine has a default-state branch that permits a code=1 write request when the request body starts with the 11-byte string "id 70|1,0,0". The branch uses a length-bounded memcmp instead of validating the complete write operation, and the request is then dispatched to the configuration write handler, which passes the whole body to the multi-section configuration parser. Because the parser accepts additional "id <model>" and field lines after the allowed prefix, an unauthenticated adjacent attacker can append arbitrary model writes (for example the SYSTEM authKey, which stores the administrator password value) and take over the device while it is in the default authentication state (SYSTEM authKey equals FACTORY authKey).
Reproduction: curl -i -X POST "http://<host>/?code=1&asyn=0" --data-binary "id 70|1,0,0" returns HTTP 200 on a device in the default state (the request passes the authentication gate; the empty setup write reports command status 00003), while a configured device returns 401; the same request extended with "id 1|1,0,0" and "authKey <value>" writes the SYSTEM record.
Impact: an unauthenticated adjacent attacker can modify arbitrary configuration, including the administrator credential, cloud ownership and factory settings, resulting in full device takeover on default-state devices. The submitted PoC request is non-destructive (it contains no field write).
Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8).
```

---

## Technical Disclosure

### Summary

The RE450 web management server implements a state-dependent authentication gate for the setup flow. When the device is in the default authentication state (the SYSTEM authKey equals the FACTORY authKey), the gate allows a small set of pre-authentication operations, including a write request whose body starts with the model-70 setup record `id 70|1,0,0`. The check is a length-bounded memcmp of 11 bytes, after which the request is routed by its `code` parameter to the configuration write handler. The handler passes the complete request body to the multi-section configuration parser that is also used to apply the factory configuration, so appending additional `id <model>` sections and field lines results in unauthenticated writes to arbitrary model records.

### Affected Product

- Vendor: TP-Link
- Product: RE450 (hardware v4 family; the tested firmware is also the fixed build for the web-login issue CVE-2026-109506)
- Version: V4_260915 (ver1-1-10[20260915-rel27409])

### Vulnerability Details

The HTTP request dispatcher routes `?code=1` requests to the configuration write handler `httpOpWrite` (0x403B13E8). Before dispatch, the authorization gate `httpErrCode` (0x403AF1E4) runs. Its first branch is taken when `httpDoAuthorize` (0x403AF1A0) reports the default authentication state, i.e. when the SYSTEM authKey (model 1, offset 0x2C) equals the FACTORY authKey (model 11, offset 0x08).

Inside that branch the gate evaluates the request body with a length-bounded comparison:

```
memcmp(ctx->body, "id 70|1,0,0", 11) == 0   &&   code == 1
```

`memcmp` here is implemented by `sub_40451EBC(a, b, n)`, a byte-wise comparison of exactly `n` bytes. The comparison therefore accepts any body whose first 11 bytes are `id 70|1,0,0`, regardless of the remaining content. The dispatcher then routes the request by `code` to `httpOpWrite`, which calls `ctrlUpdateText` (0x403F9998) with the entire body. That function builds a model mask with `modelTextToBinaryMask` (0x404151F4) and then parses the body with `modelTextToBinary` (0x40414CE4), the same multi-section parser used to apply the factory configuration file. The parser accepts multiple `id` sections in one text (the factory configuration uses this exact format), so the appended sections are parsed and passed to the model setter `modelSetElmValueInner` (0x4041369C).

As a result, a body such as

```
id 70|1,0,0
id 1|1,0,0
authKey <value>
setWzd 1
```

is accepted without authentication and writes the SYSTEM record, including the authKey field that stores the administrator password value (the `su_encrypt` ciphertext). A device in the default state can consequently be taken over by an unauthenticated adjacent attacker. The same primitive can write other models (FACTORY data, cloud ownership, manufacture settings, LAN/Wi-Fi configuration).

The state requirement is the same condition the setup wizard relies on: a factory-fresh device, a factory-reset device, or a device still using the default administrator password.

### Proof of Concept

Non-destructive request (no field write, no configuration change):

```
POST /?code=1&asyn=0 HTTP/1.1
Host: <host>
Content-Length: 12

id 70|1,0,0
```

Expected result on a device in the default authentication state: HTTP 200 (the unauthenticated write-class request passes the authorization gate; the empty setup write reports command status 00003). On a configured device the same request returns HTTP 401. The write capability is then exercised by extending the body with `id 1|1,0,0` and an `authKey` line; because the parser and model setter process the complete multi-section body, the SYSTEM record is written.

### Impact

An unauthenticated attacker on the adjacent network can write arbitrary device configuration while the device is in the default authentication state. Writing the SYSTEM authKey sets a known administrator password value and enables full administrative takeover; writing the FACTORY or cloud-ownership models can persist the change or redirect cloud management. The submitted PoC request itself performs no field write.

### CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (8.8)

### Mitigation

Validate the complete setup write instead of an 11-byte prefix: parse the body, allow only the model-70 setup section and its expected fields, and require a server-issued setup token. Do not route a request to the write handler based only on `code` when the authorization exception was granted for a read-shaped setup record.
