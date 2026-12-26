# Monitoring a second Mac

`mac_system_summary` and `mac_process_list` take an optional `host` (`local`, the default, or `m4`).
`mac_system_summary` also takes `include_usage`, which adds CPU, memory, swap, GPU and volume capacity.
No tool name or scope is new. Both contracts now declare `network_policy: explicit_provisioned_allowlist`.

The Broker reads the second Mac with `/usr/bin/ssh`. Every ssh option is fixed, the host key is pinned, and the only
thing sent is one of the words `summary` or `processes`. A tool argument cannot name an address, user or command.
Process lists carry executable paths but no command arguments.

## Setup

`<keys>` below is an owner-only directory whose path has no spaces, such as `~/.mac-operator-remote`.
`<data>` is the service's `personal` directory.

1. Make a dedicated key without a passphrase (a background service cannot type one):
   `ssh-keygen -t ed25519 -N "" -f <keys>/monitor`
2. Copy `packages/broker/scripts/host-probe.sh` to the second Mac and add the public key to its
   `~/.ssh/authorized_keys` as
   `restrict,command="/bin/sh /Users/<user>/.mac-operator/host-probe.sh" ssh-ed25519 AAAA...`
3. Put its host key in `<keys>/known_hosts`.
4. Write `<data>/remote-host.json` with mode 0600, then restart the service:

```json
{
  "schemaVersion": "0.1",
  "address": "10.10.0.2",
  "user": "<user>",
  "identityFile": "<keys>/monitor",
  "knownHostsFile": "<keys>/known_hosts"
}
```

Paths in the file must be absolute.

## Temperatures, SSD health and alerts

`usage.disks` carries each physical disk's SMART status, and with Homebrew `smartmontools` also temperature, wear and
media errors. CPU and GPU temperatures need Homebrew `macmon`; without it they are omitted. Neither needs root.

The service checks each configured Mac every five minutes and shows a notification on this Mac when two checks in a row
find: a volume under 10% free, 4 GiB or more of swap, an SSD at 75 °C or more, a CPU at 100 °C or more, a failing SMART
status or media errors, or a Mac that cannot be read. The same problem is repeated at most every six hours. Each alert is
also written to `service.log` as `HOST_ALERT`. Alerts only report; nothing is stopped or changed.

Without the file, `host=m4` returns `UNSUPPORTED_CAPABILITY`; an invalid file only disables it. To withdraw access,
remove the line from `authorized_keys` on the second Mac.

macOS may ask to let the background service reach the local network the first time.
