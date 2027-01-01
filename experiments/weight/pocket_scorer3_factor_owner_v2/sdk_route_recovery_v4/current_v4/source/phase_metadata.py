# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source/environment metadata only; never compile or load a target HIA image."""
import os,sys
from sdk_route_common import need

def run(b):
    def no_child(event,args):
        if event in {"subprocess.Popen","os.system","os.fork"}:
            raise PermissionError("METADATA_HAS_NO_COMPILER_OR_EXECUTION_CHILD")
    sys.addaudithook(no_child)
    b.activate_import_paths();service=b.make_service(fresh=True)
    try:
        result={"schema":"hepta.pocket768.sdk-metadata.v1",
            "status":"completed_source_environment_metadata",
            "installation":b.installation(),"python":sys.version,"executable":sys.executable,
            "platform":{"system":sys.platform,"machine":os.uname().machine,"byteorder":sys.byteorder},
            "phase_service_root":str(b.service_root),"private_research_instance":True,
            "installed_x230_configuration_changed":False,
            "source_and_runtime_closure_prechecked":True,
            "compiler_calls":0,"target_native_calls":0,"lease_acquisitions":0,
            "models_or_tensors_or_training_constructed":False,"target_ELF_loaded":False,
            "service_instantiations":b.counts["service_constructor_completed"],
            "service_constructor_attempts":b.counts["service_constructor_attempts"],
            "constructor_discovery_Core_parse_verify_may_occur":True,
            "original_SQL_lease_rows":service.store.db.execute("SELECT COUNT(*) FROM leases").fetchone()[0]}
        need(result["original_SQL_lease_rows"]==0,"NEW_PREFLIGHT_STORE_NO_LEASES")
        return result
    finally:b.close_service()
