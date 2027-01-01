"""Observed original invoke_lease calls; no replacement of backend or runner."""
from __future__ import annotations
import contextlib
import json
import sys
from pathlib import Path
from fullnorm_common import need

EXPECTED = {
    "stage":("wsp_f32_page_stage_v1","wsp_transition"),
    "restore":("wsp_transition","wsp_f32_page_stage_v1"),
    "postcommit":("wsp_transition",),
}

class ParameterProfile:
    def __init__(self,b):
        self.b=b;self.operation=None;self.index=0;self.active={};self.unknown=False
        self.entries=0;self.terminal_returns=0;self.measured_calls=0;self.full_returns=0
        self.compile_entries=0
        self.started_operations=[];self.finished_operations=[]

    @contextlib.contextmanager
    def operation_scope(self,name):
        need(name in EXPECTED and name not in self.started_operations and self.operation is None
             and not self.active and sys.getprofile() is None,"EXCLUSIVE_PARAMETER_PROFILE_SCOPE")
        want=("stage","restore","postcommit")[len(self.started_operations)]
        need(name==want,"ORIGINAL_PARAMETER_OPERATION_ORDER")
        # Contexts permit up to 10 s each.  Reserve the two stage calls plus
        # the capture gate, or two inverse calls plus postcommit and close.
        self.b.due(90 if name=="stage" else 35 if name=="restore" else 15)
        self.started_operations.append(name);self.operation=name;self.index=0
        sys.setprofile(self.profile)
        try:
            yield
            need(self.index==len(EXPECTED[name]) and not self.active and not self.unknown,
                 "EVERY_EXPECTED_PARAMETER_RUNNER_RETURNED")
            self.finished_operations.append(name)
        finally:
            sys.setprofile(None);self.operation=None

    def profile(self,frame,event,arg):
        if event not in ("call","return"):return
        name=frame.f_code.co_name
        if name not in ("_compile","run_native_batch"):return
        p=Path(frame.f_code.co_filename)
        if name=="_compile" and p==self.b.compiler/"hepta/hia_agent_service.py":
            if event=="call":
                self.compile_entries+=1
                raise PermissionError("NO_NEW_PARAMETER_COMPILE")
            return
        if name!="run_native_batch" or p!=self.b.compiler/"hepta/hia_agent_runner.py":return
        key=id(frame)
        if event=="call":
            self.entries+=1
            caller=frame.f_back
            need(self.entries<=5 and self.operation in EXPECTED and self.index<len(EXPECTED[self.operation]),
                 "FIXED_FIVE_PARAMETER_ENTRY_CAP")
            need(caller is not None and caller.f_code.co_name=="invoke_lease"
                 and caller.f_code.co_filename==str(self.b.compiler/"hepta/hia_agent_service.py")
                 and caller.f_locals.get("self") is self.b.parameter_service,
                 "ORIGINAL_INVOKE_ON_EXACT_PARAMETER_SERVICE")
            function=EXPECTED[self.operation][self.index]
            cases=frame.f_locals.get("cases")
            lease=caller.f_locals.get("lease")
            label="page" if function=="wsp_f32_page_stage_v1" else "transition"
            need(frame.f_locals.get("_mode","native")=="native"
                 and type(cases) is list and len(cases)==1
                 and cases[0]["function"]==function
                 and cases[0]["arguments"]==caller.f_locals.get("arguments")
                 and caller.f_locals.get("function")==function
                 and lease==self.b.parameter_leases[label]
                 and frame.f_locals.get("warmup")==0 and frame.f_locals.get("repetitions")==1
                 and frame.f_locals.get("capture_buffers") is True,
                 "EXACT_ORIGINAL_SINGLE_PARAMETER_CALL")
            self.index+=1
            self.active[key]={"ordinal":self.entries,"operation":self.operation,"function":function}
            self.b.record({"event":"PARAMETER_RUNNER_ENTRY",**self.active[key]})
            return
        active=self.active.pop(key,None)
        if active is None:return
        terminal=type(arg) is dict and arg.get("termination_confirmed") is True
        report=arg.get("report") if type(arg) is dict else None
        observed=report.get("measured_calls") if type(report) is dict else None
        need(observed is None or type(observed) is int and 0<=observed<=1,"BOUNDED_PARAMETER_CALL_REPORT")
        if terminal:self.terminal_returns+=1
        if observed is not None:self.measured_calls+=observed
        full=(terminal and arg.get("status")=="returned" and type(report) is dict
              and report.get("complete") is True and report.get("completed_cases")==1
              and observed==1 and report.get("warmup")==0 and report.get("repetitions")==1)
        if full:self.full_returns+=1
        if not terminal:self.unknown=True;self.b.unknown=True
        self.b.record({"event":"PARAMETER_RUNNER_RETURN",**active,
          "termination_confirmed":terminal,"full_success":full,"measured_calls":observed,
          "report":json.loads(json.dumps(report,allow_nan=False)) if type(report) is dict else None})

    def finalized(self):
        need(self.started_operations==self.finished_operations==["stage","restore","postcommit"]
             and self.entries==self.terminal_returns==self.measured_calls==self.full_returns==5
             and self.compile_entries==0 and not self.unknown and not self.active,"COMPLETE_ORIGINAL_FIVE_CALLS")
        return {"entries":self.entries,"termination_confirmed_returns":self.terminal_returns,
          "reported_native_calls":self.measured_calls,"full_success_returns":self.full_returns,
          "parameter_page_calls":2,"transition_calls":3,"compile_entries":self.compile_entries,"acceptance_calls":0}
