//! Linux primitives shared by the trusted executables.
use libc::*;
use nix::sys::resource::{Resource, setrlimit};
use std::{
    io,
    os::fd::{FromRawFd, OwnedFd},
    time::Duration,
};
pub type Result<T> = io::Result<T>;
pub fn check(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}
fn syscall_result(n: c_long) -> Result<c_long> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n)
    }
}
pub fn now() -> Result<Duration> {
    let t = nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME)?;
    Ok(Duration::new(t.tv_sec() as u64, t.tv_nsec() as u32))
}
pub fn protect() -> Result<()> {
    check(!nix::unistd::Uid::effective().is_root())?;
    // Reject file capabilities, ambient privileges and setuid execution.
    check(nix::unistd::Uid::effective() == nix::unistd::Uid::current())?;
    let status = std::fs::read_to_string("/proc/self/status")?;
    for name in ["CapEff:", "CapPrm:", "CapAmb:"] {
        check(
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .is_some_and(|v| v.trim() == "0000000000000000"),
        )?;
    }
    setrlimit(Resource::RLIMIT_CORE, 0, 0)?;
    // SAFETY: scalar prctl arguments only. Apply again after exec.
    unsafe {
        syscall_result(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) as _)?;
        check(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0)?;
        syscall_result(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as _)?;
    }
    Ok(())
}
pub fn lock_memory() -> Result<()> {
    let (_, hard) = nix::sys::resource::getrlimit(Resource::RLIMIT_MEMLOCK)?;
    setrlimit(Resource::RLIMIT_MEMLOCK, hard, hard)?;
    // SAFETY: locks the calling process, no pointers.
    syscall_result(unsafe { mlockall(MCL_CURRENT | MCL_FUTURE) } as _)?;
    Ok(())
}
pub fn pidfd(pid: u32) -> Result<OwnedFd> {
    // SAFETY: successful pidfd_open returns a new descriptor owned by us.
    unsafe {
        Ok(OwnedFd::from_raw_fd(
            syscall_result(syscall(SYS_pidfd_open, pid, 0))? as i32,
        ))
    }
}
pub fn kill_child(fd: &OwnedFd) -> Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: fd stays live and NULL selects default signal metadata.
    syscall_result(unsafe { syscall(SYS_pidfd_send_signal, fd.as_raw_fd(), SIGKILL, 0usize, 0) })?;
    Ok(())
}

const SESSION: i32 = -3;
const MASK: usize = 0x0b000000;
const RING_MASK: usize = 0x0f000000;
// Only call with valid buffers for pointer-bearing commands.
unsafe fn keyctl(cmd: i32, id: i32, a: usize, b: usize) -> Result<i32> {
    // SAFETY: caller supplies the buffers, kernel copies synchronously.
    Ok(syscall_result(unsafe { syscall(SYS_keyctl, cmd, id, a, b, 0usize) })? as i32)
}
fn permissions(id: i32, mask: usize) -> Result<()> {
    let mut buf = [0u8; 256];
    // SAFETY: writable description buffer of stated length.
    let len = unsafe { keyctl(6, id, buf.as_mut_ptr() as _, buf.len())? } as usize;
    check(
        len <= buf.len()
            && buf.split(|b| *b == b';').nth(3) == Some(format!("{mask:08x}").as_bytes()),
    )
}
pub fn join() -> Result<i32> {
    // SAFETY: NULL requests a fresh anonymous session, SETPERM takes a scalar.
    let id = unsafe {
        let id = syscall_result(syscall(SYS_keyctl, 1, 0usize, 0usize, 0usize, 0usize))? as i32;
        keyctl(5, id, RING_MASK, 0)?;
        id
    };
    permissions(id, RING_MASK)?;
    Ok(id)
}
pub fn verify_ring() -> Result<()> {
    permissions(SESSION, RING_MASK)
}
pub fn verify(id: i32) -> Result<()> {
    check(id > 0)?;
    permissions(id, MASK)
}
pub fn invalidate(id: i32) -> Result<()> {
    // SAFETY: INVALIDATE only takes a serial.
    unsafe {
        keyctl(21, id, 0, 0)?;
    }
    Ok(())
}
pub fn install(name: &std::ffi::CStr, secret: &[u8], ttl: u32) -> Result<i32> {
    check(ttl > 0)?;
    // SAFETY: live NUL-terminated strings and readable slice. Timeout and mask are scalar.
    let id = syscall_result(unsafe {
        syscall(
            SYS_add_key,
            c"user".as_ptr(),
            name.as_ptr(),
            secret.as_ptr(),
            secret.len(),
            SESSION,
        )
    })? as i32;
    // SAFETY: SET_TIMEOUT and SETPERM take scalar values.
    let result = unsafe { keyctl(15, id, ttl as _, 0).and_then(|_| keyctl(5, id, MASK, 0)) }
        .and_then(|_| verify(id));
    if let Err(e) = result {
        let _ = invalidate(id);
        return Err(e);
    }
    Ok(id)
}
pub fn retrieve(id: i32, buf: &mut [u8]) -> Result<()> {
    verify(id)?;
    // SAFETY: writable slice of stated size.
    check(unsafe { keyctl(11, id, buf.as_mut_ptr() as _, buf.len())? } as usize == buf.len())
}
pub const MAX: usize = 65536;
pub fn armor(data: &[u8]) -> bool {
    data.len() <= MAX
        && data
            .trim_ascii_end()
            .strip_prefix(b"-----BEGIN AGE ENCRYPTED FILE-----")
            .and_then(|d| d.strip_suffix(b"-----END AGE ENCRYPTED FILE-----"))
            .is_some_and(|body| {
                body.ends_with(b"\n")
                    && body
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/=\r\n".contains(b))
            })
}
pub fn audit(event: &'static str) {
    eprintln!("event={event}")
}

pub enum Domain {
    Front,
    Import,
    Read(i32),
    Crypto,
}
/// Classic BPF on Linux x86-64. Unknown architectures and syscalls fail closed.
#[cfg(target_arch = "x86_64")]
pub fn sandbox(domain: Domain) -> Result<()> {
    let ins = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    let load = |offset| ins(0x20, 0, 0, offset);
    let eq = |n, yes, no| ins(0x15, yes, no, n);
    let allow = ins(6, 0, 0, SECCOMP_RET_ALLOW);
    let deny = ins(6, 0, 0, SECCOMP_RET_ERRNO | EPERM as u32);
    let mut code = vec![
        load(4),
        eq(0xc000003e, 1, 0),
        ins(6, 0, 0, SECCOMP_RET_KILL_PROCESS),
        load(0),
    ];
    let mut calls = vec![
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_close,
        SYS_exit,
        SYS_exit_group,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_rt_sigprocmask,
        SYS_futex,
        SYS_clock_gettime,
        SYS_brk,
        SYS_mmap,
        SYS_munmap,
        SYS_mprotect,
        SYS_mremap,
        SYS_madvise,
        SYS_getrandom,
        SYS_sched_yield,
    ];
    match domain {
        Domain::Front => {
            calls.extend([
                SYS_accept4,
                SYS_epoll_wait,
                SYS_epoll_pwait,
                SYS_epoll_ctl,
                SYS_recvfrom,
                SYS_getsockopt,
                SYS_getsockname,
                SYS_getpeername,
                SYS_shutdown,
                SYS_getuid,
                SYS_geteuid,
            ]);
            // Only connected sends, no arbitrary Unix datagram destinations.
            code.extend([
                eq(SYS_sendto as _, 0, 6),
                load(48),
                eq(0, 0, 2),
                load(52),
                eq(0, 1, 0),
                deny,
                allow,
            ]);
        }
        Domain::Import => {
            calls.push(SYS_add_key);
            // SETPERM, DESCRIBE, SET_TIMEOUT, INVALIDATE. Never READ.
            code.extend([
                eq(SYS_keyctl as _, 0, 7),
                load(16),
                eq(5, 4, 0),
                eq(6, 3, 0),
                eq(15, 2, 0),
                eq(21, 1, 0),
                deny,
                allow,
            ]);
        }
        Domain::Read(id) => {
            calls.push(SYS_seccomp);
            // keyctl(DESCRIBE|READ, assigned_serial, ...)
            code.extend([
                eq(SYS_keyctl as _, 0, 7),
                load(16),
                eq(6, 1, 0),
                eq(11, 0, 2),
                load(24),
                eq(id as _, 1, 0),
                deny,
                allow,
            ]);
        }
        Domain::Crypto => {}
    }
    for call in calls {
        code.extend([eq(call as _, 0, 1), allow]);
    }
    code.push(deny);
    let prog = sock_fprog {
        len: code.len() as _,
        filter: code.as_mut_ptr(),
    };
    // SAFETY: kernel copies the program and its live instruction array during seccomp.
    syscall_result(unsafe { syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) } as _)?;
    Ok(())
}
pub fn discard_import(name: &str) {
    if let Ok(name) = std::ffi::CString::new(name) {
        // SAFETY: SEARCH borrows both NUL-terminated strings through the syscall.
        if let Ok(id) = unsafe { keyctl(10, SESSION, c"user".as_ptr() as _, name.as_ptr() as _) } {
            let _ = invalidate(id);
        }
    }
}

/// Private locked scratch space for the identity. Only constructed after mlockall.
pub struct Scratch(std::ptr::NonNull<u8>);
impl Scratch {
    const SIZE: usize = 8193;
    pub fn new() -> Result<Self> {
        // SAFETY: new anonymous pages with no file backing or alias, owned until Drop.
        let p = unsafe {
            mmap(
                std::ptr::null_mut(),
                Self::SIZE,
                PROT_READ | PROT_WRITE,
                MAP_ANONYMOUS | MAP_PRIVATE,
                -1,
                0,
            )
        };
        if p == MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let pages = Self(std::ptr::NonNull::new(p.cast()).ok_or(io::ErrorKind::OutOfMemory)?);
        for advice in [MADV_DONTDUMP, MADV_WIPEONFORK] {
            // SAFETY: mapping is live, private, anonymous and page aligned.
            syscall_result(unsafe { madvise(p, Self::SIZE, advice) } as _)?;
        }
        Ok(pages)
    }
    pub fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: exclusive borrow for the lifetime of this initialized mapping.
        unsafe { std::slice::from_raw_parts_mut(self.0.as_ptr(), Self::SIZE) }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes().zeroize();
        // SAFETY: sole owner, no live references remain.
        unsafe {
            munmap(self.0.as_ptr().cast(), Self::SIZE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_single_bounded_armor() {
        let one = b"-----BEGIN AGE ENCRYPTED FILE-----\nYQ==\n-----END AGE ENCRYPTED FILE-----\n";
        assert!(armor(one));
        assert!(!armor(&one.repeat(2)));
        assert!(!armor(b"age-encryption.org/v1"));
        assert!(!armor(&vec![b'A'; MAX + 1]));
    }
}
