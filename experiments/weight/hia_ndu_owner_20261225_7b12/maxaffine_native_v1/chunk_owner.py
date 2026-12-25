# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse the durable F64 owner for immutable, bounded coefficient chunks."""
from pathlib import Path
import os
from dot_contract import canonical,sha,PROFILE_SHA,VECTOR_BYTES,MAX_VECTORS
from wsp_parameter_owner import SnapshotOwner,OwnerRejected


class ReadonlyChunkOwner(SnapshotOwner):
    def __init__(self,database,backend,*,specification):
        self.specification=dict(specification)
        expected={"profile_sha256","source_head_sha256","weights_sha256","root","node","action","first_vector","vectors"}
        spec=self.specification
        if set(spec)!=expected or spec["profile_sha256"]!=PROFILE_SHA:
            raise OwnerRejected("E_ALPHA_OWNER_PROFILE","exact coefficient profile required")
        for name in ("source_head_sha256","weights_sha256"):
            value=spec[name]
            if type(value) is not str or len(value)!=64 or set(value)-set("0123456789abcdef") or value=="0"*64:
                raise OwnerRejected("E_ALPHA_OWNER_PROFILE","canonical coefficient identity required")
        for name in ("root","node","action","first_vector","vectors"):
            if type(spec[name]) is not int:
                raise OwnerRejected("E_ALPHA_OWNER_PROFILE","typed coefficient coordinates required")
        if not (0<=spec["root"]<3 and 0<=spec["node"]<4096 and 0<=spec["action"]<6
                and 1<=spec["vectors"]<=MAX_VECTORS and 0<=spec["first_vector"]<=16384-spec["vectors"]):
            raise OwnerRejected("E_ALPHA_OWNER_PROFILE","bounded coefficient slice required")
        self.specification_sha256=sha(canonical(spec))
        self.namespace="alpha48-readonly/"+self.specification_sha256
        path=Path(database)
        if path.is_symlink():
            raise OwnerRejected("E_ALPHA_OWNER_FILE","symlink is not a physical owner binding")
        self.database_path=path.resolve()
        def unavailable(_):
            raise OwnerRejected("E_ALPHA_READONLY","this profile has no weight-quality promotion authority")
        super().__init__(self.database_path,backend,quality_validator=unavailable)
        try:self.bind_identity(self.namespace)
        except BaseException:
            self.close();raise

    def _guard(self):
        if sha(canonical(self.specification))!=self.specification_sha256 or self.identity()["namespace"]!=self.namespace:
            raise OwnerRejected("E_ALPHA_OWNER_PROFILE","coefficient specification changed")

    def initialize(self,artifact):
        self._guard()
        if artifact.get("sha256")!=self.specification["weights_sha256"]:
            raise OwnerRejected("E_ALPHA_OWNER_WEIGHT","initial coefficient tensor identity differs")
        body=self.read(artifact)
        if len(body)!=self.specification["vectors"]*VECTOR_BYTES:
            raise OwnerRejected("E_ALPHA_OWNER_SHAPE","complete coefficient tensor slice required")
        return super().initialize(artifact)

    def inspect(self):
        self._guard()
        head=super().inspect()
        if (head["generation"]!=0 or head["epoch"]!=0 or head["state"]!="ready"
                or head["reservation"] is not None or head["pending_stage"] is not None
                or head["artifact"]["sha256"]!=self.specification["weights_sha256"]
                or head["byte_length"]!=self.specification["vectors"]*VECTOR_BYTES):
            raise OwnerRejected("E_ALPHA_OWNER_CHANGED","immutable coefficient head changed")
        return head

    def physical_identity(self):
        self._guard()
        main=[row for row in self.db.execute("PRAGMA database_list") if row[1]=="main"]
        if len(main)!=1 or Path(main[0][2]).resolve()!=self.database_path or self.database_path.is_symlink():
            raise OwnerRejected("E_ALPHA_OWNER_FILE","SQLite connection and bound file differ")
        observed=os.stat(self.database_path,follow_symlinks=False)
        if self.db.execute("SELECT COUNT(*) FROM operations").fetchone()[0]!=0:
            raise OwnerRejected("E_ALPHA_READONLY","read-only coefficient owner contains a parameter operation")
        return dict(parameter_owner=self.identity(),path=str(self.database_path),device=observed.st_dev,
            inode=observed.st_ino,specification_sha256=self.specification_sha256)

    def stage(self,*arguments,**keywords):
        raise OwnerRejected("E_ALPHA_READONLY","composite observation does not authorize a parameter edit")

    def decide(self,*arguments,**keywords):
        raise OwnerRejected("E_ALPHA_READONLY","composite observation does not authorize a weight-quality decision")
