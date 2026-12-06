// Test-only std handoff observer. The Core::command body is inserted whole.
use std::io::{Read,Write};
use std::os::fd::{AsRawFd,IntoRawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Stdio;
use tokio::process::Command;
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    argv:Vec<String>,
    agent_bytes:Vec<u8>,
    mode:u64,
    #[serde(default)] close_stdin:bool,
    #[serde(default)] trace:bool,
    #[serde(default)] drop_before_consume:bool,
}
struct CommandProfile {agent:PathBuf}
struct Core {profile:CommandProfile}
impl Core {
ORIGINAL_COMPLETE_COMMAND
}
fn flags<T:AsRawFd>(pipe:&Option<T>)->Option<(i32,i32,i32)> {
    pipe.as_ref().map(|p|{let fd=p.as_raw_fd();
        (fd,unsafe{libc::fcntl(fd,libc::F_GETFD)},unsafe{libc::fcntl(fd,libc::F_GETFL)})})
}
pub(super) fn run()->anyhow::Result<()> {
    let mut input=Vec::new();std::io::stdin().read_to_end(&mut input)?;
    let request:Request=serde_json::from_slice(&input)?;
    anyhow::ensure!(!request.argv.is_empty() && matches!(request.mode,1|2),"private request domain");
    let core=Core{profile:CommandProfile{agent:PathBuf::from(std::ffi::OsString::from_vec(request.agent_bytes))}};
    let mut command=core.command(&request.argv);
    if request.mode==1 {command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());}
    else {command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());}
    if request.close_stdin {anyhow::ensure!(unsafe{libc::close(0)}==0,"close stdin");}
    if request.trace {
        anyhow::ensure!(unsafe{libc::ptrace(libc::PTRACE_TRACEME,0,0,0)}==0,"trace");
        unsafe{libc::raise(libc::SIGSTOP);}
    }
    // This exact boundary intentionally ends before Tokio build_child/reaper.
    let outcome=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||command.as_std_mut().spawn()));
    let value=match outcome {
        Err(_) => serde_json::json!({"ok":false,"panic":true}),
        Ok(Err(error)) => serde_json::json!({"ok":false,"panic":false,
            "raw_errno":error.raw_os_error(),"error_kind":format!("{:?}",error.kind()),"diagnostic":error.to_string()}),
        Ok(Ok(mut child)) => {
            let pid=child.id();
            let pipes=[flags(&child.stdin),flags(&child.stdout),flags(&child.stderr)];
            if request.drop_before_consume {
                drop(child);
                let mut status=0;
                loop {
                    let rc=unsafe{libc::waitpid(pid as i32,&mut status,0)};
                    if rc==pid as i32 {break}
                    anyhow::ensure!(rc<0 && std::io::Error::last_os_error().raw_os_error()==Some(libc::EINTR),"reap fixture child after StdChild Drop");
                }
                serde_json::json!({"ok":true,"pid":pid,"pipes":pipes,"drop_before_consume":true,
                    "status":status,"stdout":[],"stderr":[],"cached_present":false,"std_pidfd_present":false})
            }else{
                drop(child.stdin.take());
                let mut stdout=Vec::new();let mut stderr=Vec::new();
                if let Some(mut pipe)=child.stdout.take(){pipe.read_to_end(&mut stdout)?;}
                if let Some(mut pipe)=child.stderr.take(){pipe.read_to_end(&mut stderr)?;}
                let status=child.wait()?.into_raw();
                serde_json::json!({"ok":true,"pid":pid,"pipes":pipes,"drop_before_consume":false,
                    "status":status,"stdout":stdout,"stderr":stderr,"cached_present":false,"std_pidfd_present":false})
            }
        }
    };
    let raw=serde_json::to_vec(&value)?;std::io::stdout().write_all(&raw)?;
    std::io::stdout().write_all(b"\n")?;Ok(())
}
