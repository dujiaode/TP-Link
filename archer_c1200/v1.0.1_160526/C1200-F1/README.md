# [CVE-TBD] TP-Link Archer C1200 Local Management Access Control Bypass

## VulDB Submission Fields

- Vendor: TP-Link
- Product: Archer C1200 V1
- Version or Commit: 1.0.1 Build 20160526 rel.40017 (US)
- Vulnerability: Improper Access Control (CWE-284)
- Advisory / Exploit URL: replace this with the URL of this directory after copying it to your public repository
- Description:

```
An improper access control vulnerability was discovered in the TP-Link Archer C1200 V1 wireless router firmware 1.0.1 Build 20160526 rel.40017. The firmware offers a documented local management restriction ("Manage via MAC") that is meant to limit LAN access to the router administrative services TCP 80, TCP 22 and TCP 20002 to an administrator-supplied MAC allow list; /lib/firewall/core_tpcmd.sh fw_load_tpcmd only creates the netfilter chain local_mgnt and appends a terminal DROP to it, while the jump from zone_lan into local_mgnt for ports 80,22,20002 and the per-MAC RETURN entries are installed exclusively by administration_start in /lib/administration/core.sh, which is reached only from the boot-time service /etc/init.d/administration (start order 47) or from the LuCI handler that re-saves that page. Because /lib/firewall/core.sh fw_start runs fw_clear and rebuilds every chain on each firewall (re)start, any firewall reload discards that jump and those RETURN entries while /etc/config/administration still reads local.mode=partial, and since administration is absent from /etc/config/ucitrack and has no re-apply hook the restriction remains unenforced until the device is rebooted or the page is saved again. Parameter constraints alone are insufficient because the configuration is already correct and no request parameter influences the loss: the effective enforcement state is a boot-time snapshot written into the packet filter by one program and destroyed by another, so an administrator who reloads the firewall after enabling the restriction, or who later enables IPTV, whose /etc/hotplug.d/iface/65-iptv handler runs fw restart on interface events, or who changes NAT/port forwarding, whose luci.model.nat restarts /etc/init.d/firewall, silently returns the device to permitting every LAN host. Reproduction: with administration.local.mode set to partial and one device entry present, run /etc/init.d/administration start and observe iptables -S containing -A zone_lan -p tcp -m multiport --ports 80,22,20002 -j local_mgnt together with -A local_mgnt -m mac --mac-source <allowed> -j RETURN; then run /sbin/fw restart and observe that both rules disappear and only -A local_mgnt -j DROP remains while uci get administration.local.mode still prints partial; running /etc/init.d/administration start again restores them. A LAN host whose MAC was excluded from the list therefore regains access to the web management interface, the SSH daemon and the TMP service on port 20002. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (5.4).
```

---

## Technical Disclosure

# CVE-TBD: Local management access control is discarded by every firewall reload in TP-Link Archer C1200 V1

## Summary

The Archer C1200 V1 firmware exposes a local management restriction ("Manage via MAC", UCI
`administration.local`) that is intended to be the only thing that limits which LAN hosts may reach
the router's administrative listeners on TCP 80 (`uhttpd`), TCP 22 (`dropbear`) and TCP 20002
(`tmpServer`). The restriction is implemented as a dedicated netfilter chain whose default action is
DROP, entered only through a jump rule that is installed by a *different service* than the one that
creates the chain.

The chain lifecycle and the rule lifecycle are owned by two programs:

* `/etc/init.d/firewall` (start order 45) creates the chain `local_mgnt` and its terminal DROP on
  every firewall (re)start, because `fw_start()` calls `fw_load_tpcmd()`.
* `/etc/init.d/administration` (start order 47) installs the jump rule
  `zone_lan -p tcp -m multiport --ports 80,22,20002 -j local_mgnt` and the per-MAC `RETURN`
  allow-list entries, and does so exactly once per invocation.

Any firewall reload therefore deletes the only path into the chain. The chain itself is recreated
empty (DROP only) and is unreachable, so every LAN host is allowed again. The UCI configuration is
not modified, so nothing in the web interface indicates that the administrator's restriction is no
longer enforced, and no component reinstalls it: `administration` does not appear in
`/etc/config/ucitrack`, is not ordered as a dependency of `firewall`, and has no hotplug, cron or
`uci`-tracking re-apply hook.

## Affected Product and Firmware

- Vendor: TP-Link
- Product: Archer C1200 V1 (AC1200 Wireless Dual Band Gigabit Router, Broadcom ARM, US SKU)
- Firmware tested: `1.0.1 Build 20160526 rel.40017` (archive member
  `C1200v1_us-up-boot-1.0.1 Build 20160526 rel.40017.bin`)
- Firmware image SHA-256:
  `5dcc1f9305ec56c7ad69ada6c94b05ef7e2f0bcfa35609e57c3d76714fad7f6a`
- Root filesystem: SquashFS 4.0 (xz), image SHA-256
  `4063f10f9aa045fc5179548f8a5de6ce931f523e9562678c26d029a828c28aef` (extracted from the same
  image at offset 0x22AF7B, length 11607610)
- Architecture: ARMv7 little-endian, uClibc, OpenWrt-derived userspace with LuCI
- Relevant components: `/lib/administration/core.sh`, `/etc/init.d/administration`,
  `/lib/firewall/core.sh`, `/lib/firewall/core_tpcmd.sh`, `/sbin/fw`, `/etc/init.d/firewall`,
  `/etc/config/ucitrack`
- Other firmware versions and hardware revisions of this product were not tested. Later Archer C1200
  releases exist; the affected range is stated as the tested build only.

## Vulnerability Details and Root Cause

### Components

`/lib/administration/core.sh`, `administration_start()`:

```sh
config_load 'administration'
config_get lmode 'local' mode 'all'
if [ "$lmode" == 'all' ]; then
    fw unload_local_mgnt
elif [ "$lmode" == 'partial' ]; then
    fw load_local_mgnt
    config_foreach add_device device      # one fw add_local_mgnt <mac> per allowed device
fi
```

`/lib/firewall/tpcmd.sh`, `fw_load_local_mgnt()` / `fw_add_local_mgnt()`:

```sh
fw_load_local_mgnt() {
    local rule="-p tcp -m multiport --ports 80,22,20002"
    fw_s_add 4 f zone_lan local_mgnt 1 { "$rule" }     # the only path into the chain
}
fw_add_local_mgnt() {
    local mac=$(echo $1 | tr [a-z] [A-Z])
    local rule="-m mac --mac-source ${mac//-/:}"
    fw_s_add 4 f local_mgnt RETURN 1 { "$rule" }       # allow-list entry
}
```

`/lib/firewall/core_tpcmd.sh`, `fw_load_tpcmd()`:

```sh
fw add 4 f local_mgnt            # chain exists
fw add 4 f local_mgnt DROP       # default action, but no jump into the chain here
```

`/lib/firewall/core.sh`, `fw_start()`:

```sh
fw_clear DROP                    # flush / delete every table the firewall owns
... rebuild zones, forwardings, rules, redirects, includes ...
fw_load_tpcmd                    # creates local_mgnt + DROP again
```

### Root cause

The enforcement state is split across two services and two lifetimes:

1. The chain body (`local_mgnt` + terminal `DROP`) is (re)created by `firewall` at every start.
2. The chain entry (the `zone_lan` jump) and the allow-list (`RETURN` rules) are created **only** by
   `administration`, whose init script is a plain `START=47` script with no dependency on
   `firewall`, no `reload()` implementation that re-applies the rules, and no entry in
   `/etc/config/ucitrack`:

```text
$ cat /etc/config/ucitrack | grep -A2 administration
(no output - administration is not tracked)
```

Because `fw_start()` begins with `fw_clear DROP`, a firewall reload destroys the jump and the
allow-list entries created by the other service. After the reload the chain exists, contains only
`-j DROP`, and is unreachable, so `zone_lan` traffic to 80/22/20002 is accepted by the ordinary zone
policy. The UCI state is untouched: `administration.local.mode` still returns `partial`, and the
device entry is still present, so the administrator has no signal that the restriction stopped being
enforced.

Nothing else re-installs the state:

* `/etc/init.d/administration` is only run at boot (`S47administration`) or when the LuCI handler
  `local_mgnt_write` in `luci.controller.admin.administration` is executed (it calls
  `/sbin/fw load_local_mgnt`, `/sbin/fw add_local_mgnt`, `/sbin/fw del_local_mgnt` directly).
* `/etc/config/ucitrack` maps UCI packages to init scripts for `luci-reload`; `administration` is
  not present, so saving a *different* page never re-runs the service.
* No cron entry, hotplug handler or `uci-defaults` script touches `administration`.

### Who destroys the state

Any consumer of `/etc/init.d/firewall` `reload` / `restart` / `/sbin/fw restart`:

* `luci.model.nat` restarts `/etc/init.d/nat`, `/etc/init.d/firewall` and `/etc/init.d/miniupnpd`
  when NAT / port forwarding (virtual servers, DMZ) is saved, which is a routine administrative
  action.
* `/etc/hotplug.d/iface/65-iptv` ends with `fw restart` and is executed on interface hotplug events
  whenever the IPTV feature is active; after IPTV has been configured once, ordinary link events
  (WAN reconnect, cable re-plug, DHCP re-acquisition causing `ifup`) therefore reload the firewall
  without any further administrative action.
* `/etc/init.d/firewall` itself, and `luci-reload` for the `firewall` package.

## State Dependency Analysis

| Element | Value |
| --- | --- |
| State variable `s` | Effective local-management access-control state: presence of the `zone_lan -> local_mgnt` jump for TCP 80/22/20002 plus the per-MAC `RETURN` entries, held in the kernel packet filter |
| Persistent configuration | `/etc/config/administration`: `local.mode=partial`, one `config device` per allowed MAC (unchanged before and after the loss) |
| Writer `W(s)` | `/etc/init.d/administration` -> `/lib/administration/core.sh administration_start()` -> `/sbin/fw load_local_mgnt` + `fw add_local_mgnt` |
| Destructor `D(s)` | `/etc/init.d/firewall` -> `/lib/firewall/core.sh fw_start()` -> `fw_clear DROP` + `fw_load_tpcmd` (which re-creates the chain without the jump) |
| Reader `R(s)` | The kernel netfilter hooks in the `zone_lan` path; effectively `uhttpd` (80), `dropbear` (22) and `tmpServer` (20002) decide reachability |
| Read time | Per packet, continuously |
| Effect time | At service invocation: `administration` start (boot / page save) only; never re-derived from UCI afterwards |
| Gate | "The chain is entered" - a rule installed by a different program at a different time than the configuration |
| Sink | Reachability of the administrative listeners on TCP 80/22/20002 from any LAN host |
| Strength | S2 (the enforcement state is a snapshot materialised by another program's start-up) with an M3 flavour (ordering: `administration` S47 injects into chains owned by `firewall` S45, and a later `firewall` start discards it); parameter-insufficiency mechanism M2 (the reader never re-reads the configuration) |

## Why Parameter Constraints Are Insufficient

The vulnerability is not reachable by choosing request parameters. The configuration is already
correct and remains correct throughout: `uci get administration.local.mode` returns `partial` before
and after the enforcement disappears, and the allowed MAC is unchanged. No HTTP parameter, header or
body value participates in the decision to keep or drop the jump rule.

What decides reachability is device state produced by other programs: whether `firewall` has been
(re)started after `administration` last ran. A request-only attacker, or an administrator who only
saves the restriction page, cannot observe or change that ordering; only the sequence
"administration start, then firewall start" produces the restricted state, and the reverse order (or
any later firewall start) produces the unrestricted state.

The A/B/C/D counters in the verification section show exactly this: identical configuration, three
different netfilter states depending only on which service ran last.

## Required Operation Sequence

1. Administrator enables "Manage via MAC" and saves: LuCI writes `administration.local.mode=partial`
   and the device list, then runs `/sbin/fw load_local_mgnt` and `/sbin/fw add_local_mgnt <mac>`
   (equivalently `/etc/init.d/administration start` at boot).
   -> restriction enforced.
2. Any later firewall (re)start: `/etc/init.d/firewall reload` (NAT/port-forward save, IPTV interface
   event, firewall settings save, `luci-reload`).
   -> jump and allow-list entries removed, chain re-created empty; configuration unchanged.
3. A LAN host with a MAC that is not in the list connects to TCP 80, 22 or 20002.
   -> the connection is accepted although the administrator's restriction says it must be dropped.

The order is what matters: step 1 after step 2 restores enforcement, step 2 after step 1 removes it,
and no single request can produce the restricted state on its own.

## Counterfactual Validation

Performed on the extracted firmware in an isolated Linux network namespace, with the firmware
userspace executed under `qemu-armel-static` in a chroot. Because a 32-bit `iptables` cannot pass its
structs to a 64-bit kernel through `qemu-user`, the real firmware scripts were executed with
`iptables` replaced by a shim in `PATH` that records the exact command lines the firmware issues;
those command lines were then replayed, unmodified and in order, into the isolated namespace with the
host `iptables`, and the resulting kernel rule set was read back. The shim records nothing that the
firmware does not itself execute: `fw()` in `/lib/firewall/fw.sh` builds the command line and runs it
through `PATH`.

Configuration used for all four runs (identical, never changed):

```text
administration.local.mode = partial
administration.dev0.mac   = 00:11:22:33:44:55
administration.dev0.enable= on
```

### A - configuration only, restriction feature off (`mode=all`)

`/etc/init.d/administration start` issues no `local_mgnt` operation at all
(`local_mgnt rule ops: 0`). No jump, no allow-list: every LAN host is allowed. This is the baseline
the feature is supposed to change.

### B - configuration `partial`, services started in boot order (`firewall` then `administration`)

```text
-N local_mgnt
-A local_mgnt -m mac --mac-source 00:11:22:33:44:55 -j RETURN
-A local_mgnt -j DROP
-A zone_lan -p tcp -m multiport --ports 80,22,20002 -j local_mgnt
-A zone_lan -p tcp -m multiport --ports 80,22,20002 -j block_entry_list
```

The jump is present, the allow-listed MAC returns before the DROP. The restriction is enforced.

### C - same configuration, after one firewall reload (`/sbin/fw restart`, as issued by the NAT/IPTV paths)

```text
-N local_mgnt
-A local_mgnt -j DROP
-A zone_lan -p tcp -m multiport --ports 80,22,20002 -j block_entry_list
```

The jump and the allow-list `RETURN` are gone; the chain is unreachable. `uci get
administration.local.mode` still returns `partial`. The restriction is no longer enforced, although
nothing in the configuration changed.

### D - enforcement is restored only by re-running the other service

```text
-N local_mgnt
-A local_mgnt -m mac --mac-source 00:11:22:33:44:55 -j RETURN
-A local_mgnt -j DROP
-A zone_lan -p tcp -m multiport --ports 80,22,20002 -j local_mgnt
-A zone_lan -p tcp -m multiport --ports 80,22,20002 -j block_entry_list
```

`/etc/init.d/administration start` re-installs the jump and the allow-list, proving which program owns
the state and that a firewall reload alone is sufficient to lose it.

### Raw operation counts

`fw start` (boot): 98 recorded rule operations; `administration start`: 4 (the three `local_mgnt`
operations above plus one `--list-rules`); `fw restart`: 124 operations, of which the `local_mgnt`
ones are only `--new-chain local_mgnt` and `--append local_mgnt --jump DROP`.

## Authentication Requirements and Attack Conditions

* The attacker needs LAN adjacency only: no credentials, no session, no user interaction.
* The precondition is that the administrator has used the product's own local management restriction
  (`mode=partial`), i.e. the situation in which the device is supposed to be *more* protected.
* The transition to the vulnerable state does not require the attacker: it happens on ordinary
  firewall reloads, including automatic ones when IPTV is configured.
* The attacker does not need to know that the transition happened; excluded hosts simply get answers
  from TCP 80/22/20002 again.

## Proof of Concept and Reproduction

`poc.sh` (shipped next to this README) runs on the device shell and is read-only by default. It

1. reads `administration.local.mode` and the device list (no writes),
2. prints the current `local_mgnt` rule set,
3. if the restriction is enabled, performs one non-persistent `fw restart` (a firewall reload, no
   configuration is written), repeats the rule-set dump, and reports whether the jump and the
   allow-list entries disappeared while the configuration stayed `partial`,
4. optionally (`--lab-setup <mac>`) enables `mode=partial` with a single entry for a laboratory
   device, then restores the previous configuration with `uci revert` + `administration start`.

Minimal manual reproduction (device shell, one allowed MAC):

```sh
uci set administration.local.mode=partial
uci add administration device >/dev/null
uci set administration.@device[-1].mac=00:11:22:33:44:55
uci set administration.@device[-1].enable=on
uci commit administration
/etc/init.d/administration start
iptables -S | grep -E 'local_mgnt|80,22,20002'
#  -A zone_lan -p tcp -m multiport --ports 80,22,20002 -j local_mgnt
#  -A local_mgnt -m mac --mac-source 00:11:22:33:44:55 -j RETURN
#  -A local_mgnt -j DROP
/sbin/fw restart
iptables -S | grep -E 'local_mgnt|80,22,20002'
#  -A local_mgnt -j DROP            <- jump and allow-list gone
uci get administration.local.mode
#  partial                          <- configuration unchanged
```

From a LAN host whose MAC is not in the list:

```sh
nc -w 2 <host> 80    # or 22, or 20002
```

Before the firewall reload the connection is dropped; after it, the listener answers.

Expected outputs are reproduced verbatim in the Counterfactual Validation section above.

## Observed Results and Evidence

* A/B/C/D netfilter rule sets as quoted above, produced by executing the firmware's own init scripts
  (`/etc/init.d/administration`, `/sbin/fw start`, `/sbin/fw restart`) with the firmware's own
  `/lib/administration/core.sh`, `/lib/firewall/core.sh`, `/lib/firewall/tpcmd.sh`,
  `/lib/firewall/core_tpcmd.sh` and `/sbin/fw`.
* `administration.local.mode` equals `partial` in runs B, C and D.
* Operation counts: `administration start` = 4 rule operations; `fw restart` = 124 rule operations of
  which two touch `local_mgnt`, none re-creating the jump.
* Files and hashes of the analysed components:

```text
9a6415895797afaab8e5df11d9b2b64fa355616357864038dc2a1d475508e0df  lib/administration/core.sh
870c13a5cdac507376f813d0a46e93f8f29f9850227763c8f7b20224092f6f00  lib/firewall/core.sh
107433af6bf14856734dd726e2e7308c294382a64b465920f113afb679e375e4  lib/firewall/core_tpcmd.sh
d06d52f9224e275961dcc17bb6871894923314580b400fc125c5a70a08e35977  etc/init.d/firewall
9c698e3e07cb87ae0e4903d54aa9d26fd6d59b7e4adb5028a991b0e5bb0e3966  etc/init.d/administration
5499fa05a173f246391fa95ef87723579b54341dddaff66dc40dbfeb89748fcc  etc/config/ucitrack
```

## Security Impact

The only mechanism that restricts which LAN hosts may reach the router's administrative plane is
silently disabled. Consequences:

* A host whose MAC the administrator deliberately excluded (untrusted guest device, decommissioned
  device, a device that was found to be compromised) regains access to the web interface, SSH and
  the TMP service on TCP 20002.
* The device is left in a state that contradicts its own configuration, so the administrator's
  security decision is not enforced and is not reported anywhere.
* On this firmware the exposed services include pre-authentication parsers; returning them to
  reachability widens the attack surface for any LAN host, independently of the present finding.

The impact is scoped to LAN adjacency (`AV:A`); no credentials and no user interaction are needed, and
confidentiality/integrity are limited because the regained access is to interfaces that still require
authentication for most operations.

## CWE and CVSS Vector

* CWE-284: Improper Access Control (primary); CWE-669 is applicable to the resource-transfer aspect
  between the two services.
* `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` = 5.4

## Related CVEs / Novelty Analysis

Known TP-Link Archer C1200 issues found during deduplication do not cover this defect:

* CVE-2018-13134, CVE-2020-17891 - cross-site scripting in the web UI.
* CVE-2019-13614 - stack buffer overflow in `CMD_SET_CONFIG_COUNTRY` of the TDDP protocol.
* CVE-2023-38563, CVE-2025-6983 - other, unrelated web-interface issues.

The firewall-bypass class exists for other TP-Link models (for example CVE-2021-27245, Archer A7,
IPv6 SSH filtering), but that issue is a missing IPv6 rule for a different product and a different
mechanism. No public report describes the two-service split of the `local_mgnt` chain, the loss of the
`zone_lan` jump on firewall reload, or the absence of `administration` from `ucitrack` on this
product. The finding is therefore considered novel for Archer C1200 V1.

## Suggested Remediation

* Make the access-control state self-contained: install the `zone_lan -> local_mgnt` jump and the
  per-MAC entries from `fw_load_tpcmd()` (i.e. inside `fw_start()`), deriving them from
  `/etc/config/administration`, so the state is rebuilt together with the chains it belongs to.
* Alternatively, register `administration` in `/etc/config/ucitrack` with `option init administration`
  and give it a `reload()` that re-applies the rules, and add an explicit dependency so it runs after
  `firewall` on every reload.
* Do not create the `local_mgnt` chain with a terminal DROP unless the chain is also entered; a
  missing jump is otherwise indistinguishable from a working configuration.
* Surface the effective enforcement state in the web interface so that an administrator can see when
  the restriction is not applied.

## Disclosure Status

* Reported to the vendor: yes (coordinated by the team).
* CVE: requested through the CNA process, no identifier assigned yet (`CVE-TBD`).
* Public advisory: to be published together with this directory.
