"""Finite derived-image extension of the unchanged reviewed r4 open guard."""
from __future__ import annotations
import os,sys,types
from pathlib import Path
from bound_open_guard import BoundOpenGuard,require,code_shape,file_identity,directory_identity
from fullnorm_common import LAYERS,read_exact,sha

class ImageOpenGuard(BoundOpenGuard):
    def init_artifact_path_guard(self):
        self.artifact_root=self.boundary.out/"captured_images"
        self.artifact_store_path=self.compiler/"hepta/hia_agent_store.py"
        d=self.frozen.get(str(self.artifact_store_path))
        require(d is not None and d["bytes"]==21825
          and d["sha256"]=="d51503beefbf043075deb7e626f1810b42d8842a51da21f4f71abddf1a3f0f9e",
          "ORIGINAL_ARTIFACT_RESOLVER_SOURCE")
        for key in ("artifact_resolver_python_compile_attempts",
                    "artifact_resolver_python_compile_completed",
                    "artifact_fd_leaf_open_attempts","artifact_fd_refusals"):
            self.audit_counts[key]=0
        self.audit_counts["artifact_resolver_python_compile_attempts"]+=1
        top=compile(self.boundary.bytes(self.artifact_store_path),
                    str(self.artifact_store_path),"exec",dont_inherit=True,optimize=0)
        found=[c for c in top.co_consts if type(c) is types.CodeType and c.co_name in ("capture_path","stable_read")]
        require(len(found)==2,"ORIGINAL_TWO_ARTIFACT_RESOLVER_FUNCTIONS")
        self.artifact_code_shapes={c.co_name:code_shape(c) for c in found}
        self.artifact_verified={};self.artifact_files={};self.capture_registered=False
        self.audit_counts["artifact_resolver_python_compile_completed"]+=1
        self.boundary.open_guard_metadata["artifact_path_extension"]={
          "schema":"hepta.full-image-exact-norm582.finite-derived-input-guard.v1",
          "new_finite_root_requires_separate_Root_admission":True,
          "registered_image_files":0,"SDK_source_or_function_monkeypatched":False,
          "arbitrary_relative_read_permission":False}
    def register_completed_capture(self,capture):
        require(not self.capture_registered and len(capture["images"])==6
          and capture["restored_before_any_HIA_call"] is True
          and capture["original_cpu_gate_accepted"] is True,
          "ONE_SUCCESSFUL_RESTORED_SAME_IMAGE_CAPTURE")
        expected={(name,role):(shape,n) for name,shape,n in LAYERS for role in ("parent","candidate")}
        seen=set()
        for d in capture["images"]:
            key=(d["layer"],d["role"]);require(key in expected and key not in seen,"EXACT_SIX_IMAGE_ROLES")
            shape,n=expected[key];seen.add(key)
            name=d["layer"].replace(".","_")+"."+d["role"]+".f32le"
            p=self.artifact_root/name
            require(Path(d["path"])==p and d["bytes"]==4*n and d["shape"]==list(shape)
              and d["words"]==n and d["dtype"]=="<f4","FULL_F32_IMAGE_DESCRIPTOR")
            raw=read_exact(d);require(sha(raw)==d["sha256"],"DERIVED_IMAGE_RAW_BYTES")
            self.boundary.add(d)
            self.artifact_files[name]={"path":p,"descriptor":self.frozen[str(p)],
              "identity":file_identity(os.stat(p,follow_symlinks=False))}
        require(seen==set(expected) and self.artifact_root.resolve()==self.artifact_root,
          "FIXED_DERIVED_ROOT_IDENTITY")
        self.directories[str(self.artifact_root)]=directory_identity(os.stat(self.artifact_root,follow_symlinks=False))
        self.capture_registered=True
        self.boundary.open_guard_metadata["artifact_path_extension"]["registered_image_files"]=6
        self.boundary.open_guard_metadata["artifact_path_extension"]["image_descriptors"]=capture["images"]

def install(boundary,tasks):
    guard=ImageOpenGuard(boundary,tasks)
    boundary.bound_open_guard=guard
    sys.addaudithook(guard.audit)
    return guard
