"""Independent nonrecursive verification of supplied values; never computes a value DP."""
from fractions import Fraction as Q
from verify_io import (require,integer,stored,exact_string,bounded,canonical,
 structured_digest,digest,action_hash,vector_summary,FramedHash,add,LAWS)

def world_structure(inp,public,schedule,c):
    require(type(inp) is dict and set(inp)==
      {"schema","public","states","masks","raw","state_keys"},"INPUT_SCHEMA_KEYS")
    require(inp["schema"]=="additional-frozen-fit53-new-graph-v1","ORIGINAL_GRAPH_SCHEMA")
    p=inp["public"];states=inp["states"];keys=inp["state_keys"];masks=inp["masks"]
    require(canonical(p)==canonical(schedule["public"]) and
      structured_digest(p)==public["public_sha256"] and p["id"]==public["world_id"],
      "PUBLIC_IDENTITY")
    require(type(states) is list and 1<=len(states)<=1024,"STATE_EXTENT")
    n=len(states)
    require(public["states"]==n and type(keys) is list and type(masks) is list
      and len(keys)==len(masks)==n and len(set(keys))==n,"FULL_STATE_EXTENTS")
    require(all(type(k) is str and k==canonical(s) for k,s in zip(keys,states,strict=True))
      and structured_digest(keys)==public["state_order_sha256"],"ORIGINAL_STATE_ORDER")
    initial={"tick":0,"budget":3,"pending":None,"broken":False,"last_symbol":0,
      "last_reliability":.5,"history":[],"elapsed":0.,"charges":0.,"terminal":False,"submitted":None}
    require(canonical(states[0])==canonical(initial),"ORIGINAL_ROOT_STATE")
    require(p["deadline"]==p["target_tick"]==6 and p["initial_budget"]==3 and
      type(p["read_delay"]) is list and len(p["read_delay"])==6,"FIXED_PUBLIC_LEGALITY")
    delays=[integer(x,1,2) for x in p["read_delay"]]
    ticks=[];legal=[]
    for i,s in enumerate(states):
        t=integer(s["tick"],0,6);budget=integer(s["budget"],0,3)
        require(type(s["broken"]) is bool and s["terminal"] is False and s["submitted"] is None,
                "ACTIVE_STATE_TYPES")
        pending=s["pending"]
        if pending is not None:
            require(type(pending) is dict and set(pending)=={"source_tick","due_tick"},
                    "PENDING_STRUCTURE")
            src=integer(pending["source_tick"],0,5);due=integer(pending["due_tick"],1,6)
            require(src<t<due and due==src+delays[src],"PENDING_DUE")
        before=t<6
        actual=(True,before,bool(before and budget>0 and not s["broken"] and
                pending is None and t+delays[t]<=6),bool(before and s["broken"]),True,True)
        row=masks[i]
        require(type(row) is list and len(row)==6 and all(type(z) is bool for z in row)
                and tuple(row)==actual,"ALL_LEGAL_MASKS")
        ticks.append(t);legal.append(actual);add(c,"source_legality_state_rows")
    require(ticks==sorted(ticks) and set(inp["raw"])==set(LAWS),"LAW_AND_TOPOLOGY_KEYS")
    require(digest(bytes(int(x) for row in legal for x in row))==public["mask_sha256"],
            "ORIGINAL_MASK_WORDS")
    return n,ticks,legal

def verify_law(world,law,inp,public,structure,saved,other_A_actions,cert,root_claim,
               certificate_pin,c,check):
    n,ticks,masks=structure;g=inp["raw"][law]
    require(type(g) is dict and set(g)==
      {"edges","terminal_rewards","posterior","probability_sum_error_max"},"RAW_FOUR_KEYS")
    diag=stored(g["probability_sum_error_max"])
    require(0<=diag<stored(2e-11),"SOURCE_MASS_DIAGNOSTIC")
    require(all(type(g[k]) is list and len(g[k])==n
      for k in ("edges","terminal_rewards","posterior")),"ALL_GRAPH_EXTENTS")
    actions=saved["actions"]["A"]
    require(type(actions) is list and len(actions)==n and actions==other_A_actions and
      all(type(a) is int and 0<=a<6 for a in actions),"COMMON_RETAINED_A_ACTIONS")
    require(action_hash(actions)==public["full_forward"]["actions_sha256"]["A"],
            "A_ACTUAL_FORWARD_ACTION_WORDS")
    av_str=saved["values"]["normalized"]["A"];d_str=saved["occupancy"]["A"]
    require(type(av_str) is list and type(d_str) is list and len(av_str)==len(d_str)==n,
            "A_VECTOR_EXTENTS")
    av=tuple(exact_string(x) for x in av_str);occupancy=tuple(exact_string(x) for x in d_str)
    require(all(0<=x<=1 for x in occupancy) and occupancy[0]==1,"A_OCCUPANCY_RANGE")
    original_arm=public["laws"][law]["arms"]["A"]
    require(vector_summary(av)==original_arm["normalized_value"] and
      structured_digest(d_str)==original_arm["occupancy"]["candidate_occupancy_sha256"],
      "ORIGINAL_A_VALUE_AND_FLOW_HASHES")
    require(cert["schema"]=="headfree64-exact-Bellman-certificate-v1" and
      cert["world"]==world and cert["law"]==law,"PROOF_WORLD_LAW")
    uv_str=cert["oracle_values_exact"];chosen=cert["oracle_action_witnesses"]
    proof_rows=cert["all_action_rows"]
    require(type(uv_str) is list and type(chosen) is list and type(proof_rows) is list and
      len(uv_str)==len(chosen)==len(proof_rows)==n and cert["A_values_exact"]==av_str,
      "PROOF_COMPLETE_VECTORS")
    # All values are read before row checks. No slot is assigned a recursively computed value.
    u=tuple(exact_string(x) for x in uv_str)
    require(all(type(a) is int and 0<=a<6 for a in chosen),"ORACLE_ACTION_TYPES")
    require(cert["all_action_rows_columns"]==
      ["source_action","one_step_oracle_Q_exact","oracle_minus_Q_exact"],"PROOF_ROW_COLUMNS")
    incoming=[Q(0) for _ in range(n)];incoming[0]=Q(1)
    terminal_occupancy=Q(0);edge_count=continue_count=action_count=0;max_mass_error=Q(0)
    ledger=FramedHash("independent-original-row-Bellman-substitution-v1")
    for i in range(n):
        if i%32==0:check()
        add(c,"law_states_started")
        require(masks[i][actions[i]] and masks[i][chosen[i]],"BOTH_POLICIES_LEGAL")
        require(u[i]>=av[i],"ORACLE_AT_LEAST_A");add(c,"all_state_A_dominance_checks")
        posterior=stored(g["posterior"][i]);require(0<=posterior<=1,"POSTERIOR_RANGE")
        tr=g["terminal_rewards"][i];er=g["edges"][i]
        require(type(tr) is list and len(tr)==6 and type(er) is list and len(er)==3,
                "ALL_ACTION_STORAGE")
        rewards=[stored(x) for x in tr];require(rewards[0]==0,"STOP_REWARD_ZERO")
        prows=proof_rows[i]
        expected_actions=[a for a in range(6) if masks[i][a]]
        require(type(prows) is list and len(prows)==len(expected_actions),"PROOF_ALL_LEGAL_ROWS")
        equal_actions=[];A_equality_checked=False
        for a in range(6):
            if a in (0,4,5):
                require(masks[i][a],"TERMINAL_ACTUATORS_LEGAL")
                row_edges=();q_oracle=rewards[a];q_A=rewards[a] if a==actions[i] else None
            else:
                source_edges=er[a-1]
                require(type(source_edges) is list and len(source_edges)<=64,"EDGE_ROW_BOUND")
                if not masks[i][a]:
                    require(not source_edges,"ILLEGAL_ROW_EMPTY");continue
                require(source_edges,"LEGAL_CONTINUATION_NONEMPTY")
                decoded=[];mass=Q(0)
                for e in source_edges:
                    require(type(e) in (list,tuple) and len(e)==3,"EDGE_TRIPLE")
                    weight=stored(e[0]);child=integer(e[1],i+1,n-1);fee=stored(e[2])
                    require(weight>=0 and fee>=0 and ticks[child]==ticks[i]+1,
                            "STRICT_ONE_TICK_SOURCE_DAG")
                    mass+=weight;decoded.append((weight,child,fee));edge_count+=1
                    add(c,"source_edges_checked")
                require(mass>0,"POSITIVE_ROW_MASS")
                max_mass_error=max(max_mass_error,abs(mass-1));continue_count+=1
                add(c,"source_continuation_rows")
                row_edges=tuple((bounded(weight/mass),child,fee) for weight,child,fee in decoded)
                add(c,"normalized_probability_terms",len(row_edges))
                require(sum((p for p,j,fee in row_edges),Q(0))==1,"EXACT_ROW_NORMALIZATION")
                # Independent formula: sum p*(supplied child value - original edge fee).
                # Unlike producer, no folded b table or reverse recurrence is used.
                q_oracle=Q(0)
                q_A=Q(0) if a==actions[i] else None
                for p,j,fee in row_edges:
                    q_oracle+=p*(u[j]-fee);add(c,"oracle_substitution_edge_terms")
                    if q_A is not None:
                        q_A+=p*(av[j]-fee);add(c,"A_substitution_edge_terms")
                q_oracle=bounded(q_oracle)
                if q_A is not None:q_A=bounded(q_A)
            position=expected_actions.index(a);claimed=prows[position]
            require(type(claimed) is list and len(claimed)==3 and
                    type(claimed[0]) is int and claimed[0]==a,"PROOF_ACTION_ORDER")
            residual=bounded(u[i]-q_oracle)
            require(exact_string(claimed[1])==q_oracle and
                    exact_string(claimed[2])==residual,"STORED_Q_AND_RESIDUAL_REBUILT")
            require(residual>=0,"ALL_LEGAL_BELLMAN_UPPER_INEQUALITIES")
            add(c,"Bellman_inequalities_checked");action_count+=1
            if residual==0:equal_actions.append(a)
            if a==actions[i]:
                require(q_A==av[i],"CACHED_A_BELLMAN_EQUALITY")
                add(c,"A_Bellman_equalities_checked");A_equality_checked=True
                if row_edges:
                    for p,j,fee in row_edges:
                        incoming[j]=bounded(incoming[j]+occupancy[i]*p)
                        add(c,"A_flow_edge_terms")
                else:terminal_occupancy+=occupancy[i]
            ledger.add([world,law,i,a,str(q_oracle),str(residual)])
        require(equal_actions and chosen[i]==min(equal_actions),"SELECTED_EQUALITY_AND_FIRST_TIE")
        require(A_equality_checked and u[i]>=0,"A_ROW_AND_STOP_UPPER")
        add(c,"selected_equalities_checked");add(c,"law_states_completed")
    # Substitution in the supplied flow vector, not an occupancy solve.
    for i in range(n):
        require(incoming[i]==occupancy[i],"A_FLOW_EQUATION");add(c,"A_flow_equalities_checked")
    require(terminal_occupancy==1,"A_TERMINAL_OCCUPANCY")
    gv=public["laws"][law]["graph_validation"]
    require(gv["topological_graph"] is True and gv["edges"]==edge_count and
      gv["continuation_rows"]==continue_count and
      gv["raw_row_mass_deviation_max_exact"]==str(max_mass_error),"SOURCE_GRAPH_SUMMARY")
    require(root_claim["world"]==world and root_claim["law"]==law and
      root_claim["states"]==n and root_claim["private_oracle_certificate"]==certificate_pin,
      "ROOT_PROOF_OWNER")
    require(exact_string(root_claim["A_root_exact"])==av[0] and
      exact_string(root_claim["head_free_oracle_upper_root_exact"])==u[0] and
      exact_string(root_claim["oracle_minus_A_exact"])==u[0]-av[0] and
      root_claim["oracle_value_vector_sha256"]==structured_digest(uv_str),
      "PUBLIC_ROOTS_MATCH_COMPLETE_PRIVATE_VECTOR")
    add(c,"world_law_certificates_completed")
    return {"world":world,"law":law,"states":n,"legal_actions":action_count,
      "source_edges":edge_count,"A_root_exact":str(av[0]),
      "head_free_oracle_upper_root_exact":str(u[0]),"oracle_minus_A_exact":str(u[0]-av[0]),
      "independent_inequality_ledger":ledger.result(),"source_and_certificate_equations_all_pass":True,
      "computed_oracle_DP":False}
