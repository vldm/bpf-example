#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_probe_read_user_str_bytes,
    macros::{map, tracepoint},
    maps::PerCpuArray,
    programs::TracePointContext,
};
use aya_log_ebpf::info;

const PATH_BUF_SIZE: u32 = 256;
const OPEN_FILENAME_OFFSET: usize = 16;
const OPENAT_FILENAME_OFFSET: usize = 24;

#[repr(C)]
struct PathBuf {
    buf: [u8; PATH_BUF_SIZE as usize],
}

#[map]
static FILENAME_BUF: PerCpuArray<PathBuf> = PerCpuArray::with_max_entries(1, 0);

fn try_log_open_path(ctx: TracePointContext, filename_offset: usize) -> Result<(), i64> {
    let filename_ptr: *const u8 = unsafe { ctx.read_at(filename_offset)? };
    let path_buf = FILENAME_BUF.get_ptr_mut(0).ok_or(0i64)?;
    let path = unsafe {
        core::str::from_utf8_unchecked(bpf_probe_read_user_str_bytes(
            filename_ptr,
            &mut (*path_buf).buf,
        )?)
    };
    info!(&ctx, "open: {}", path);
    Ok(())
}

#[tracepoint]
pub fn sys_enter_open(ctx: TracePointContext) -> u32 {
    match try_log_open_path(ctx, OPEN_FILENAME_OFFSET) {
        Ok(()) => 0,
        Err(_) => 0,
    }
}

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    match try_log_open_path(ctx, OPENAT_FILENAME_OFFSET) {
        Ok(()) => 0,
        Err(_) => 0,
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
