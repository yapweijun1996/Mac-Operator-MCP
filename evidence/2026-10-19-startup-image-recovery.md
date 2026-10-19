# Personal service startup recovery — 2026-10-19

## Cause

The installed `personal-20261015-1d2849b` release repeatedly failed before
Edge/Auth could listen. The configured OrbStack Engine identity still matched,
but inspection of the approved image returned 404. Its exact image ID was
`sha256:90e9d231f56d358dd792b928da7a1da4ce1349306e91dacaa83d9a73defa5b25`.

The weekly `com.yapweijun.docker-prune` LaunchAgent ran
`docker builder prune -af && docker image prune -af`. Its log explicitly records
untagging `mac-operator-yap-runtime:recovery-20261005` and deleting that exact
image. A development runtime image may have no container referencing it between
tasks, so being unused by a container does not mean it is disposable.

## Recovery

- Verified the retained `backups/before-personal-20261005-5fbc317/recovery-image.tar`
  archive SHA-256 against the October 13 evidence:
  `76982c163bc342aef15f99341223b88412e7c2ef23b8c5c4def2a65f18fc3115`.
  Its OCI index names the exact approved image. Loaded it into the configured
  OrbStack Engine; no replacement image or runtime binding was introduced.
- Changed only the image cleanup command to `docker image prune -f`, preserving
  tagged images. Builder-cache cleanup and the weekly schedule remain unchanged.
  Reloaded the LaunchAgent without executing the destructive cleanup commands.
- PM2 recovered the service automatically. A subsequent controlled restart
  succeeded after dependency restoration.
- Original LaunchAgent and a non-secret configuration-hash/process baseline are
  retained in the private directory
  `~/Library/Application Support/MacOperator/backups/startup-repair-20261019T085127`.

## Verification

- LaunchAgent plist validation and loaded-command readback: PASS.
- Auth, Edge, signed policy and development runtime configuration hashes:
  unchanged from the pre-repair baseline.
- Other PM2 process PID/status/restart-count snapshots: unchanged at readback.
- Edge and Auth listen only on `127.0.0.1:3443` and `127.0.0.1:3444`.
- Public HTTPS via curl: `/mcp` returns 401; protected-resource and
  authorization-server discovery each return 200.
- Existing authenticated Mac-MCP connector: `mac_health` is healthy,
  `mac_system_summary` succeeds, and `mac_capabilities` succeeds with production
  LaunchServices, Accessibility and Screen Recording permission readback.
- Actual `mac_docker_status`: succeeds, daemon available, exact approved image
  present. A diagnostic runtime probe after recovery encountered the live
  service's managed-inventory lock; it was not removed or bypassed.
- After the controlled restart, PM2 stayed online with PID 6041 and restart
  count 30 throughout the 60-second observation window. Port connections and
  authenticated `mac_health` were rechecked successfully after restart.
- A Python urllib request received 403, while curl and authenticated connector
  requests succeeded. The 403 was not treated as evidence that the origin was
  unavailable; no public access control was relaxed.

This is an operational recovery, not a source deployment. No build, source
tests, policy re-signing, OAuth grant changes or permission grants were needed.
Full container task execution and a host reboot are outside this verification.

KB recall supplied historical recovery leads, which were verified locally.
A preview of a generic, non-sensitive Docker cleanup lesson returned an internal
KB error; no memory was written. This local evidence is the durable record.
