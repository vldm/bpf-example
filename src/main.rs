use anyhow::Context as _;
use aya::programs::TracePoint;
use aya::{include_bytes_aligned, Ebpf};
use log::{info, warn};
use tokio::signal;

fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        log::debug!("remove limit on locked memory failed, ret is: {ret}");
    }
}

async fn init_logger(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    match aya_log::EbpfLogger::init(ebpf) {
        Err(e) => {
            warn!("failed to initialize eBPF logger: {e}");
            Ok(())
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
            Ok(())
        }
    }
}

fn attach_tracepoint(
    ebpf: &mut Ebpf,
    program: &str,
    category: &str,
    name: &str,
) -> anyhow::Result<bool> {
    let prog: &mut TracePoint = ebpf
        .program_mut(program)
        .with_context(|| format!("program {program} not found"))?
        .try_into()?;
    prog.load()?;
    match prog.attach(category, name) {
        Ok(_) => {
            info!("attached {category}/{name}");
            Ok(true)
        }
        Err(e) => {
            warn!("could not attach {category}/{name}: {e}");
            Ok(false)
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_default_env()
        .filter_level(log::LevelFilter::Info)
        .init();
    bump_memlock_rlimit();

    let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/bpf-example"
    )))?;

    init_logger(&mut ebpf).await?;

    let open = attach_tracepoint(&mut ebpf, "sys_enter_open", "syscalls", "sys_enter_open")?;
    let openat =
        attach_tracepoint(&mut ebpf, "sys_enter_openat", "syscalls", "sys_enter_openat")?;

    if !open && !openat {
        anyhow::bail!("failed to attach any open/openat tracepoints");
    }

    eprintln!("open_trace loaded; printing logs on file open...");
    eprintln!("trigger with: cat /etc/hostname");

    signal::ctrl_c().await?;
    Ok(())
}
