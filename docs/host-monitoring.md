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

Without the file, `host=m4` returns `UNSUPPORTED_CAPABILITY`; an invalid file only disables it. To withdraw access,
remove the line from `authorized_keys` on the second Mac.

macOS may ask to let the background service reach the local network the first time.
