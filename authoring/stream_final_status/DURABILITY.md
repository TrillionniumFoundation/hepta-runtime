# Terminal durability admission

The public stream reader accepts a retained final.json only after a separate HIA image has completed a durability barrier. Frame formats, JSON contracts, archive limits, and original module budgets are unchanged. The main image has 123 functions, 1288 blocks, and 8102 operations; the independent durability image has 23 functions, 230 blocks, and 980 operations.

## Entry and memory

Coordinator phase 16 completes the existing final-name checks, sets D_PHASE=0, and requests mechanical effect 29 with continuation 17. The carrier selects the durability image until it returns 0 or 2. All intermediate effect returns stay in that image. The coordinator owns the final response and returns an existing reason with no JSON body after a refusal.

Both images use the original workspace extent. author.py:shared_constants defines the common layout. Durability words occupy 3200 through 3248; stat snapshots start at 3312, 3456, 3600, and 3744. They end before the existing record frame at 4072. No caller workspace or module limit was increased.

## Barrier

HIA binds snapshots of the session and base directories, the already parsed final file and its fixed name, and the original request identity. It opens fixed stdout.log and stderr.log names read-only with nonblocking and no-follow flags. Each present log must be a private regular file with one link. Absent logs must remain absent.

HIA synchronizes each present log, the actual final file descriptor, and the session directory descriptor, in that order. It then checks each log descriptor and name, final descriptor and name, request name, and both directory descriptors and names. Full comparisons include device, inode, link count, mode, owner, extent, modification time, and change time. Existing coordinator request/session/base checks remain.

After an archive payload read, the coordinator enters the barrier again. The selected log must still match the metadata used for that payload. Bytes added after the first barrier therefore cannot be returned successfully without synchronization.

Failed synchronization produces existing reason 7 and zero body bytes. The selected archive's original type rejection remains reason 16. Only interrupted fsync calls are retried, after a monotonic clock check. Existing live deadlines are retained; listing uses its original 20-second deadline, and direct terminal admission uses the original 8-second status budget. The helper invalidates its own descriptor slot before close and never retries close after EINTR.

## Carrier

Effects 30 through 34 provide fixed-descriptor fsync, fixed log fstat, fixed log name stat, helper-owned descriptor close, and read-only fixed-log open. The carrier contains no durability policy. It cannot write logs, replace final records, replay input writes, or repeat input close.

The existing call_os edge explicitly jumps to effect_result; inserting helper code must not change the original syscall return path.

## Compatibility and qualification

The barrier covers terminal status, either archive frame when it finds a final, final rows in a list, and final-path write/close decisions. Live socket and persisted nonterminal-state paths retain their original behavior.

Both the original Python producer and the native owner are supported. A reader can independently synchronize a visible final after the producer failed directory fsync or was killed after rename. That establishes the reader's own qualification at observation. It does not alter the producer's failure receipt, retry business effects, or turn its original uncertain outcome into a successful producer exit.

qualify_durability.py supplements the unchanged status, archive, list, and effect qualifiers with actual syscall failures, bounded EINTR, metadata/name races, descriptor-close uncertainty, and recovery of the same physical files produced by the native owner.
