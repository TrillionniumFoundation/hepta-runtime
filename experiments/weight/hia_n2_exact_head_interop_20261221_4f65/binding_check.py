"""Immutable closure for saved-input interoperability, without numeric decoding."""
from pathlib import Path
from io_support import need,parse,pin_read,sha,stable_read
from upstream_binding import read_absolute
ROOT=Path(__file__).resolve().parent
def immutable_check(p):
 for pin in p['driver_files']:pin_read(ROOT,pin)
 for pin in p['source_files']:pin_read(ROOT/'source',pin)
 for pin in p['input_files']:pin_read(Path(p['input_root']),pin)
 for pin in p['preparation_evidence'].values():read_absolute(pin)
 inventory=parse(read_absolute(p['upstream_inventory']))
 for pin in inventory['input_roles'].values():read_absolute(pin)
 for name,pin in p['host_files'].items():
  need(pin==inventory['host_files'][name],'qualified host closure')
  read_absolute(pin)
 need(p['kernel']==inventory['input_roles']['KERNEL'],'same qualified ELF')
 need(p['generated_source']==inventory['input_roles']['HIA_SOURCE'],'same qualified HIA')
