mod broker;
mod front;
// SOPS interoperability requires classic X25519 recipients.
#[allow(deprecated)]
type Recipient = age::x25519::Recipient;
use agent_linux::*;
use nix::sys::socket::*;
use std::{
    env,
    fs::{self, Permissions},
    io::{IoSlice, IoSliceMut, Read},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
};

fn private(dir: &Path) -> Result<()> {
    let m = fs::symlink_metadata(dir)?;
    check(
        dir.is_absolute()
            && m.is_dir()
            && m.uid() == nix::unistd::geteuid().as_raw()
            && m.mode() & 0o777 == 0o700,
    )
}
fn directory(base: &Path) -> Result<PathBuf> {
    let dir = base.join("sops-age-agent");
    if !dir.exists() {
        fs::create_dir(&dir)?
    }
    private(&dir)?;
    Ok(dir)
}
fn runtime() -> Result<PathBuf> {
    let base = PathBuf::from(env::var_os("XDG_RUNTIME_DIR").ok_or(std::io::ErrorKind::NotFound)?);
    private(&base)?;
    directory(&base)
}
fn peer(s: &UnixStream) -> Result<()> {
    check(getsockopt(s, sockopt::PeerCredentials)?.uid() == nix::unistd::geteuid().as_raw())
}
fn receive(s: &UnixStream) -> Result<(String, Option<OwnedFd>)> {
    let mut buf = [0; 256];
    let mut iov = [IoSliceMut::new(&mut buf)];
    // Linux limits one SCM_RIGHTS message to 253 fds. Own all delivered fds even on rejection.
    let mut space = nix::cmsg_space!([i32; 253]);
    let msg = recvmsg::<()>(
        s.as_raw_fd(),
        &mut iov,
        Some(&mut space),
        MsgFlags::MSG_CMSG_CLOEXEC | MsgFlags::MSG_DONTWAIT,
    )?;
    let mut fds = vec![];
    for c in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(raw) = c {
            // SAFETY: SCM_RIGHTS installs new descriptors owned by this process.
            fds.extend(
                raw.into_iter()
                    .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
            );
        }
    }
    let n = msg.bytes;
    check(n > 0 && n < 256 && fds.len() <= 1)?;
    let line = std::str::from_utf8(&buf[..n]).map_err(|_| std::io::ErrorKind::InvalidData)?;
    check(line.ends_with('\n') && !line[..n - 1].contains('\n'))?;
    Ok((line.trim_end().into(), fds.pop()))
}
fn ttl(s: &str) -> Option<u32> {
    let (s, m) = if let Some(s) = s.strip_suffix('m') {
        (s, 60)
    } else if let Some(s) = s.strip_suffix('h') {
        (s, 3600)
    } else {
        (s.strip_suffix('s').unwrap_or(s), 1)
    };
    s.parse::<u32>()
        .ok()?
        .checked_mul(m)
        .filter(|n| (1..=86400).contains(n))
}
fn client(args: &[&str]) -> Result<()> {
    let s = UnixStream::connect(runtime()?.join("control.sock"))?;
    peer(&s)?;
    check(
        args.iter()
            .all(|a| !a.is_empty() && !a.contains(char::is_whitespace)),
    )?;
    let msg = format!("{}\n", args.join(" "));
    let fds = [0];
    let rights = [ControlMessage::ScmRights(&fds)];
    let control = if args.first() == Some(&"unlock") {
        check(nix::sys::stat::fstat(std::io::stdin())?.st_mode & libc::S_IFMT == libc::S_IFIFO)?;
        &rights[..]
    } else {
        &[]
    };
    check(
        sendmsg::<()>(
            s.as_raw_fd(),
            &[IoSlice::new(msg.as_bytes())],
            control,
            MsgFlags::empty(),
            None,
        )? == msg.len(),
    )?;
    let mut reply = String::new();
    s.take(8193).read_to_string(&mut reply)?;
    check(reply.starts_with("OK\n"))?;
    print!("{}", &reply[3..]);
    Ok(())
}
fn run() -> Result<()> {
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
    protect()?;
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["serve"] => broker::run(),
        ["--frontend"] => front::run(),
        [] | ["--help"] => {
            println!(
                "sops-age-agent serve | register ALIAS RECIPIENT | unregister ALIAS | list | status | unlock ALIAS [--ttl 15m] <pipe> | lock ALIAS | lock --all"
            );
            Ok(())
        }
        args => client(args),
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| audit("fatal")));
    if let Err(e) = run() {
        eprintln!("sops-age-agent: operation failed ({})", e.kind());
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_ttl_is_bounded() {
        for (value, seconds) in [("1", 1), ("30s", 30), ("15m", 900), ("24h", 86400)] {
            assert_eq!(ttl(value), Some(seconds));
        }
        for value in ["", "0", "-1", "1.5m", "1d", "86401", "4294967295h", "25h"] {
            assert_eq!(ttl(value), None);
        }
    }
}
