# Mac deployment writer coordination

The configuration transition in `deploy/mac_hia_activation.py` and the three-resource upgrade in `deploy/mac_runtime_upgrade.py` can both replace the same Runtime configuration. They must serialize their effects and preserve each other's unfinished operations.

Both helpers acquire the following mutexes in this order for a configuration path `config`:

1. `config.parent / .hepta-mac-hia-deployment.lock`
2. `str(config) + .runtime-upgrade.lock`

The second path is the primary lease recorded in both newly prepared plans. The first path also coordinates a command that still holds the original configuration-transition mutex. Both retain the original descriptor, owner, permission, inode, and no-symlink checks. Failure to acquire the second mutex releases the first one.

An operation remains active between commands, when its transient mutexes have been released. Each revised helper therefore checks for the other protocol's persistent owner while holding both mutexes:

| Current operation | Its own persistent owner | Foreign owner that prevents entry |
| --- | --- | --- |
| Configuration transition | `config.parent / .hepta-mac-hia-active.json` | `str(config) + .runtime-upgrade.active.json` |
| Runtime upgrade | `str(config) + .runtime-upgrade.active.json` | `config.parent / .hepta-mac-hia-active.json` |

Any directory entry at the foreign owner path prevents entry, including a dangling symlink or an unreadable record. Neither helper follows, parses, expires, overwrites, or removes the foreign owner. Existing checks immediately before effects also check both mutex identities and the foreign owner. Original intent journals, recovery of uncertain effects, rollback selection, and own-owner release rules remain in place.

## Operation and rollout

Use the two revised helpers together. Their changed source identities require newly prepared plans and independently reviewed maintenance admissions. Previously frozen plans, helper copies, and recovery owners retain their exact original identities. A source update does not replace an installed helper or renew a recovery owner's deadline.

The original helper versions do not check the other protocol's persistent owner. Holding their mutex excludes a concurrent command, but does not make an old helper recognize an unfinished operation between commands. The deployment writer inventory must identify every actual entry point and establish participation before a live switch. The shared locks do not establish that an unknown writer is absent, and do not coordinate arbitrary same-UID code that ignores them.

## Validation

The original 42 configuration-transition tests and 81 Runtime-upgrade tests are retained. Nine additional configuration-transition methods and eight additional Runtime-upgrade methods cover both mutex conflicts and cleanup after partial acquisition, foreign owner preservation, dangling owner links, exclusion between commands, refusal after a durable intent and before its effect, rebound lock inodes, redirected coordination paths, and cleanup when legacy parent admission fails before its context is entered. The fixtures use temporary files and fake services. Installed-host writer admission, live state compatibility, and actual launchd readiness remain separate checks.
