function(scene,tests,helper,testsAddition) {
 const before=`    with release.directory(str(Path(config["state_dir"]) / "jobs")) as parent:
        with release.ordinary(parent, job_id + ".json") as fd:
            _, raw, _ = release._read(fd, 1 << 20, time.monotonic() + 30)
    owner = release._json(raw)
    require(owner.get("id") == job_id and owner.get("host") == "loopback"
            and owner.get("idempotency_key") == owner_key
            and owner.get("execution_mode") == "operator"
            and owner.get("system_jobctl") is False,
            "snapshot does not retain its original exact durable observation owner")
`;
 const after=`    rows, payloads = capture_installed_slot_owner_records(admission, job_id, owner_key)
    directory = output / "slot-observation-output"
    directory.mkdir(mode=0o700, exist_ok=True)
    for label, raw in payloads.items():
        with (directory / (job_id + "." + label + ".json")).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    write_json(directory / (job_id + ".OWNER_BEFORE.json"), rows)
    owner = release._json(payloads["job"], 1 << 20)
    frozen = release._json(payloads["release-owner"], 4 << 20)
    binding = validate_installed_slot_owner(admission, request, response, owner, frozen)
`;
 const end=`    return {"owner": owner, "status": status, "capture": capture, "worker": worker}`;
 const newEnd=`    after_rows, after_payloads = capture_installed_slot_owner_records(admission, job_id, owner_key)
    write_json(directory / (job_id + ".OWNER_AFTER.json"), after_rows)
    for label, raw in after_payloads.items():
        with (directory / (job_id + "." + label + ".after.json")).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    require(after_rows == rows and after_payloads == payloads,
            "snapshot original owner or JobRecord changed across full output retention")
    return {"owner": owner, "release_owner": frozen, "owner_binding": binding,
            "owner_capture": rows, "status": status, "capture": capture, "worker": worker}`;
 const once=(s,x,y)=>{if(s.split(x).length!==2)throw new Error("exact occurrence differs");return s.replace(x,y);};
 let next=once(scene,before,after);next=once(next,end,newEnd);
 const marker="def retain_installed_slot_report(";next=once(next,marker,helper+"\n\n"+marker);
 let inverse=once(next,helper+"\n\n"+marker,marker);inverse=once(inverse,after,before);inverse=once(inverse,newEnd,end);
 if(inverse!==scene)throw new Error("full source inverse differs");
 const testMarker='\nif __name__ == "__main__":\n';const newTests=once(tests,testMarker,testsAddition+testMarker);
 if(once(newTests,testsAddition+testMarker,testMarker)!==tests)throw new Error("full test inverse differs");
 return {scene:next,tests:newTests,full_inverse:true};
}
