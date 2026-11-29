# [CVE-TBD] TP-Link TL-AP300DG Industrial V1.0 Improper Certificate Validation in Cloud Download Client

## VulDB Submission Fields

- Vendor: TP-Link
- Product: TL-AP300DG Industrial
- Version or Commit: V1.0, firmware 1.0.8 Build 20231102 Rel.37389
- Vulnerability: Improper Certificate Validation (CWE-295)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
A vulnerability was discovered in the TP-Link TL-AP300DG Industrial firmware V1.0 (1.0.8 Build 20231102 Rel.37389). The cloud client /bin/cloud-client downloads plugins, cloud templates and other resources over HTTPS with libcurl while setting CURLOPT_SSL_VERIFYPEER and CURLOPT_SSL_VERIFYHOST to 0. The download wrapper fcn.00409620 takes a resource type; types 1 and 0xb use the verified branch (VERIFYPEER=1), while types 0, 2, 0xa and 3 use the unverified branch. Type 2 is the plugin download (downloadPluginThreadHandle) and type 0xa the cloud template download (downloadTemplateFromCloud). An on-path attacker can present a self-signed certificate for the cloud download host and replace the plugin/template/resource content. Firmware-class downloads are TLS-verified and additionally RSA-checked by slpupgrade; plugin packages are installed by a vendor-patched opkg that contains RSA package verification (pkg_verify_rsa_sign), which may mitigate malicious plugin substitution, but templates and resources have no transport-independent integrity check. In the laboratory the internal wrapper was called with type 0xa and a self-signed HTTPS URL; the client completed the TLS handshake and issued HEAD and GET requests. Proposed CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N (5.9).
```

---

## Technical Disclosure

# CVE-TBD: Improper certificate validation in the cloud download client of TP-Link TL-AP300DG Industrial

## Summary

`/bin/cloud-client` maintains the device's cloud connection and downloads plugins, cloud
templates, firmware and other resources from cloud-provided URLs. The generic download
wrapper `fcn.00409620` passes a resource type to `httpClientGet`; `setCommonOptions`
(`0x40807c`) enables certificate and hostname verification only when that type takes the
"verified" branch. For plugin downloads (type 2), cloud template downloads (type 0xa) and
several other resource types (0, 3), libcurl is configured with
`CURLOPT_SSL_VERIFYPEER=0` and `CURLOPT_SSL_VERIFYHOST=0`. An on-path attacker can complete
the TLS handshake with a self-signed certificate and replace the downloaded content. The
plugin is then handled by `plugin_service`; no integrity check of the downloaded plugin was
identified in the download path.

## Affected Product and Firmware

- Vendor: TP-Link
- Product: TL-AP300DG Industrial (industrial dual-band wireless access point, China market)
- Firmware: V1.0 upgrade software `20231102_1.0.8`
  - upgrade archive: `TL-AP300DG Industrial V1.0_1.0.8_Build_20231102_Rel.37389.bin`
  - SHA-256 of the vendor ZIP: `b095cadc53dc40800d4cb2a73f78dc14fae6ef6b2f0c5aa5edb642f53f716240`
  - SHA-256 of the firmware image: `a76fe1940519757077485994684721207574f7812a10f28ff99d2732ebbe56d3`
- Architecture: MIPS32 big-endian, uClibc 0.9.33.2; OpenWrt-style root filesystem
- Vulnerable binary: `/bin/cloud-client`
  - SHA-256: `c44c7bf86a2cb4742d6e1f0770c2a52fa5bec3c04fc8eeed2d22c2c1ac5986f5`
- Status: latest publicly available firmware for the model at the time of research

## Vulnerability Details and Root Cause

### Download path

The cloud controller invokes the `cloudclient` ubus methods (`download_fw`, `download_file`,
plugin/template flows). The actual HTTP(S) download goes through:

```
fcn.00409620(url, resource_type)         ; download wrapper
  -> httpClientGet(url, path, type)      ; fcn.00408ee4
     -> setCommonOptions(method, curl, url, verify_flag)  ; fcn.0040807c
        if (verify_flag) curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1)
        else { curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0)
               curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0) }
```

`httpClientGet` sets `verify_flag=1` only when the resource type is 1 or 0xb
(`0x408f80`/`0x408f8c` jump to `0x4090cc` with `a3=1`); all other types fall through to
`setCommonOptions(..., a3=0)`.

### Resource types at the six download wrapper call sites

| Call site | Type | Download path | TLS verification |
|---|---|---|---|
| 0x423ff8 | 0xb | cloud resource | verified |
| 0x425b40 | 1 | firmware-class | verified |
| 0x425d2c | 0xa | `downloadTemplateFromCloud` | **unverified** |
| 0x426a78 | 1 | firmware-class | verified |
| 0x42720c | 2 | `downloadPluginThreadHandle` | **unverified** |
| 0x4333a0 | 3 | cloud resource | **unverified** |

`0x409ce0` additionally calls the download wrapper with type 0 (unverified).

### Dynamic evidence

A self-signed HTTPS server was started in the laboratory and the internal download wrapper
was invoked with type 0xa and the URL `https://127.0.0.1:8443/a` (gdb-assisted call on the
original binary under qemu-mips-static). The client accepted the self-signed certificate
and performed the request:

```
[gdb] === CALLING DOWNLOAD type=0xa ===
[server] listening 8443
[server] LOG "HEAD /a HTTP/1.1" 200 -
[server] GET /a
[server] LOG "GET /a HTTP/1.1" 200 -
```

The process was then stopped by the laboratory harness (return address set to 0); the TLS
handshake and HTTP request prove that no certificate or hostname validation took place.

## Vulnerable Component / Function / Call Chain

```
cloud download command (plugin/template/resource)
  -> cloudclient ubus / cloud_message handler
  -> fcn.00409620(url, resource_type)
  -> httpClientGet -> setCommonOptions(verify_flag=0)
  -> libcurl HTTPS with VERIFYPEER=0, VERIFYHOST=0
  -> attacker self-signed server serves modified plugin/template
  -> plugin_service installs the plugin
```

## Authentication Requirements and Attack Conditions

- No device authentication is needed for the network attacker; the attacker must be on the
  path between the device and the cloud download endpoint (rogue AP, DNS/route hijack, ISP
  or upstream MITM).
- The device must download a plugin/template/resource, which happens on cloud commands or
  cloud-initiated updates; firmware downloads are not affected (verified + RSA-signed).
- The device needs an active cloud (CWM) connection for plugin/template downloads.

## Proof of Concept and Reproduction

`poc.sh` starts a self-signed HTTPS server serving a benign file and prints the URL and a
gdb command file that calls the internal download wrapper with resource type 0xa. In the
reference laboratory (qemu-mips-static, original binary) the request is accepted and the
server logs `HEAD /a` and `GET /a`.

On a device, the same download is reached through the cloud plugin/template download
command; the attacker's self-signed certificate is accepted and the content replaced.

## Observed Results and Evidence

- Self-signed HTTPS server received `HEAD /a` and `GET /a` from cloud-client.
- No TLS error or certificate rejection occurred.
- Static branch analysis: types 1/0xb verified; types 0/2/0xa/3 unverified.
- Firmware-class downloads are additionally verified by `slpupgrade` RSA signature.

## Security Impact

Integrity compromise of cloud-delivered templates, plugins and resources. Templates and
resources are replaced directly and can alter the cloud UI/configuration. Plugin packages
are installed by a vendor-patched opkg that contains RSA package verification
(`pkg_verify_rsa_sign`, function 0x40ae1c); whether the check is enforced for cloud plugins
depends on the opkg configuration, so malicious plugin installation is not proven. The
firmware update path is protected by certificate verification and the RSA signature check.

## CWE and CVSS Vector

- CWE-295: Improper Certificate Validation
- CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N = 5.9
  (network MITM, integrity impact on cloud-delivered templates/plugins/resources)

## Related CVEs / Novelty Analysis

- NVD keyword search for `TL-AP300DG`: no results.
- No public CVE was found for certificate validation in the TP-Link cloud-client download
  path; TP-Link cloud security advisories found concern other products/components.
- Repository: F1-F6 affect configuration restore, TDDPv2, dev_discover and lldp; this is the
  first cloud-client finding and the first CWE-295 issue in the firmware.

## Suggested Remediation

1. Set `CURLOPT_SSL_VERIFYPEER=1` and `CURLOPT_SSL_VERIFYHOST=2` for every download and
   load the TP-Link root CA (`/etc/cloud-sdk/tp-link-root-CA.pem`).
2. Verify a cloud-provided hash or signature over each template/resource before use,
   independent of the transport, and enforce the opkg package signature check for plugins.
3. Reject downloads from URLs whose host does not match the expected cloud service.

## Disclosure Status

- Research status: dynamically verified with the original binary and a self-signed HTTPS
  server in an isolated MIPS32 laboratory; no physical device was modified.
- Reported to the vendor: yes.
- CVE status: CVE-TBD (not assigned yet).
- Advisory URL: to be filled after the public repository copy is created.
