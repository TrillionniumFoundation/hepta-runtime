# Runtime descriptor preparation

The request audit archive retains the original descriptor for every one of its
256 shard directories. That lifetime is part of its identity checks. Closing a
shard and reopening its name later would change the security contract, so the
runtime keeps those descriptors and prepares process capacity for them.

On Unix, runtime configuration installation checks capacity after configuration
validation and before creating the controller state directory. Loading an
existing shard layout, starting a new layout, and resuming an interrupted layout
check capacity again before opening the complete set or changing layout state.
An ordinary flat archive read does not require a new shard layout's capacity.

The calculation uses a complete current process descriptor enumeration:

| Component | Descriptors |
| --- | ---: |
| Observed open descriptors, including existing live archives | Actual snapshot count |
| Prospective shard directory pins | 256 |
| Prospective shard root | 1 |
| Linux content watch stream | 1 on Linux, 0 elsewhere |
| Startup controller/audit/result roots and owner locks | 8 at startup only |
| Temporary path, lock, anchor, directory walk and record work allowance | 32 |

Linux and Android use `/proc/self/fd`; other Unix targets use `/dev/fd`. The
enumerator's own descriptor may be counted conservatively. Enumeration errors,
nonnumeric entries, invalid descriptor numbers, or more than 1,048,576 entries
refuse preparation; a prefix is never treated as a complete observation.

Preparation only raises the current process's `RLIMIT_NOFILE` soft limit when
the calculation exceeds it. It preserves the hard limit and does not change
launchd, systemd, kernel settings, another process, or the independent REA parser
workers' smaller limits. An already sufficient soft limit is unchanged. A hard
limit shortage or an OS refusal reports the stage, observed count, additional
pins, allowance, required limit and inherited soft/hard limits. Hard-limit
shortage at startup precedes controller state creation; shortage during archive
transition precedes creation or resumption of its layout records.

The snapshot and the 32-descriptor allowance are capacity preparation, not an
atomic reservation against unrelated concurrent opens. Preparation calls within
the runtime serialize their own limit changes. Subsequent allocation or I/O
failure still uses the existing safe refusal and interrupted-layout recovery
paths. No descriptor is evicted, no identity guard is relaxed, and no failed
request is automatically replayed.

Regression tests execute the production startup and archive paths in separate
test processes with real low soft limits, insufficient hard limits, existing
higher limits, two simultaneously live archives, and an interrupted original
layout. Lowering a hard limit is confined to those disposable test children.

Archive admission retains a typed capacity failure through both serial and group
commit paths. MCP responses expose only fixed operation labels and numeric
capacity facts. Other archive failures keep their existing path-hiding errors.
The process uses the same dynamic calculation and one preparation lock; a fixed
1024-descriptor floor does not replace it. Tests include a usable hard limit of
512, and lower the hard limit after startup to exercise real MCP recovery
refusals without bypassing the earlier startup gate.
