"""CPU epoch support; no model import, allocation, or execution at import time."""

def device_observation(torch_module=None):
    """Observation only. An open ROCm FD is not represented as CPU-only proof."""
    fds=[]
    entries=list(Path('/proc/self/fd').iterdir())
    need(len(entries)<=8192,'Bounded own fd inventory')
    for item in entries:
        try:target=os.readlink(item)
        except FileNotFoundError:continue
        if target=='/dev/kfd' or target.startswith(('/dev/dri/','/dev/accel/')):
            fds.append({'fd':int(item.name),'target':target})
    return {'gpu_device_fds':sorted(fds,key=lambda x:x['fd']),
            'torch_cuda_initialized':None if torch_module is None else torch_module.cuda.is_initialized(),
            'cuda_availability_or_device_count_queried':False,
            'strict_CPU_only_device_access_claimed':False}


def enter_worker_sandbox(control,protocol,work,evidence):
    """Use exact original Landlock/seccomp boundary, with task-owned writes only."""
    pin=protocol['sandbox_source'];path=work/'source'/'sandbox.py'
    raw=path.read_bytes();need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'Original sandbox source')
    import importlib.util
    spec=importlib.util.spec_from_file_location('hepta_cpu_epoch_sandbox',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    profile=protocol['cpu_runtime']
    config={'output_dir':str(work),'period_path':str(work/'PROTOCOL.json'),
            'legacy_capture':str(work/'PROTOCOL.json'),'oms_path':str(work/'PROTOCOL.json'),
            'export_dir':str(work/'source'),'read_only_paths':[profile['venv'],profile['base_directory']]}
    report=module.enter(config)
    report.update(original_sandbox_sha256=pin['sha256'],task_owned_write_root=str(work),
                  reused_ROCm_device_allowlist=True,strict_CPU_only_device_access_claimed=False,
                  no_production_write_path_added=True,model_loaded_before_boundary=False)
    save(evidence/'SANDBOX_ENTERED.json',report)


def configure_cpu_epoch(torch,versions,provider_version,protocol,evidence):
    profile=protocol['cpu_runtime']
    need(versions==protocol['private_packages'],'Existing CPU epoch packages')
    need(provider_version==profile['torch_distribution_version'],'Existing Torch distribution')
    need(str(torch.__version__)==profile['torch_runtime_version'],'Existing Torch runtime')
    need(torch.version.hip==profile['torch_hip_version'] and torch.version.cuda is None,'Pinned ROCm build on CPU')
    need(str(Path(torch.__file__).resolve())==profile['torch_origin'],'Existing Torch origin')
    need(list(sys.version_info[:3])==profile['python_version'],'Existing Python version')
    need(Path(sys.prefix).resolve()==Path(profile['venv']).resolve(),'Existing immutable environment')
    torch.set_num_threads(2);torch.set_num_interop_threads(1)
    torch.set_float32_matmul_precision('highest')
    torch.use_deterministic_algorithms(True,warn_only=False)
    torch.backends.mkldnn.enabled=False
    torch.backends.mha.set_fastpath_enabled(False)
    torch.backends.cuda.enable_flash_sdp(False);torch.backends.cuda.enable_mem_efficient_sdp(False)
    torch.backends.cuda.enable_math_sdp(True)
    if hasattr(torch.backends.cuda,'enable_cudnn_sdp'):torch.backends.cuda.enable_cudnn_sdp(False)
    need(torch.get_num_threads()==2 and torch.get_num_interop_threads()==1,'Fixed CPU thread counts')
    need(torch.get_float32_matmul_precision()=='highest' and not torch.backends.mkldnn.enabled,'FP32 CPU policy')
    runtime={'python':sys.version,'executable':sys.executable,'platform':platform.platform(),
             'torch':str(torch.__version__),'torch_distribution_version':provider_version,
             'torch_origin':str(Path(torch.__file__).resolve()),'hip':torch.version.hip,'cuda':torch.version.cuda,
             'packages':versions,'tensor_device':'cpu','cpu_threads':torch.get_num_threads(),
             'cpu_interop_threads':torch.get_num_interop_threads(),'float32_matmul_precision':torch.get_float32_matmul_precision(),
             'mkldnn_enabled':torch.backends.mkldnn.enabled,'mha_fastpath_enabled':False,'sdpa_backends':['MATH'],
             'deterministic_algorithms':torch.are_deterministic_algorithms_enabled(),'autocast':False,
             'forwards_before_record':0,'new_epoch_not_original_ROCm':True,
             'T4_or_RTX4060_equivalence_claimed':False,'strict_CPU_only_device_access_claimed':False,
             'gpu_rng_policy':'Snapshot all CUDA RNG only if already initialized; never initialize to observe; initialization flag must remain unchanged after baseline',
             'device_observation':device_observation(torch)}
    save(evidence/'NUMERIC_PROFILE.json',runtime)
    return runtime
