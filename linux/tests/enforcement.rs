//! Run in a separate single-threaded executable. Never use a real identity.
use agent_linux::*;
use std::{
    io::{Read, Write},
    process::Command,
    time::Duration,
};

fn direct_read(id: i32) -> libc::c_long {
    let mut buf = [0u8; 5];
    // SAFETY: KEYCTL_READ receives a live writable buffer of exactly five bytes.
    unsafe { libc::syscall(libc::SYS_keyctl, 11, id, buf.as_mut_ptr(), buf.len(), 0) }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("unrelated") | Some("frontend") => {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            let id = line.trim().parse().unwrap();
            assert!(retrieve(id, &mut [0; 5]).is_err());
            assert_eq!(direct_read(id), -1);
            if std::env::args().nth(1).unwrap() == "frontend" {
                protect().unwrap();
                let pid = std::process::id() as i32;
                sandbox(Domain::Front).unwrap();
                assert_eq!(direct_read(id), -1);
                assert!(join().is_err());
                assert!(std::fs::File::open("/etc/passwd").is_err());
                assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
                // SAFETY: signal zero checks permission without delivering a signal.
                assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
            }
            return;
        }
        Some("worker") => {
            protect().unwrap();
            lock_memory().unwrap();
            let mut status = String::new();
            std::fs::File::open("/proc/self/status")
                .unwrap()
                .read_to_string(&mut status)
                .unwrap();
            assert!(
                status
                    .lines()
                    .any(|l| l.starts_with("VmLck:") && l.split_whitespace().nth(1) != Some("0"))
            );
            // SAFETY: no pointer arguments.
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
            join().unwrap();
            let a = install(c"a", b"dummy", 5).unwrap();
            let b = install(c"b", b"dummy", 5).unwrap();
            sandbox(Domain::Read(a)).unwrap();
            retrieve(a, &mut [0; 5]).unwrap();
            assert!(retrieve(b, &mut [0; 5]).is_err());
            assert_eq!(direct_read(b), -1);
            sandbox(Domain::Crypto).unwrap();
            assert_eq!(direct_read(a), -1);
            assert!(retrieve(a, &mut [0; 5]).is_err());
            assert!(Command::new("/bin/true").status().is_err());
            assert!(std::fs::File::open("/etc/passwd").is_err());
            assert!(std::os::unix::net::UnixStream::pair().is_err());
            return;
        }
        _ => {}
    }
    let exe = std::env::current_exe().unwrap();
    assert!(Command::new(&exe).arg("worker").status().unwrap().success());
    let mut others = ["unrelated", "frontend"].map(|arg| {
        Command::new(&exe)
            .arg(arg)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    });
    join().unwrap();
    let id = install(c"test", b"dummy", 10).unwrap();
    let mut data = [0; 5];
    retrieve(id, &mut data).unwrap();
    assert_eq!(&data, b"dummy");
    assert_eq!(direct_read(id), 5);
    for child in &mut others {
        writeln!(child.stdin.take().unwrap(), "{id}").unwrap();
        assert!(child.wait().unwrap().success());
    }
    // SAFETY: valid scalar keyctl arguments and static byte slice for UPDATE.
    unsafe {
        for (op, arg, len) in [
            (15, 60usize, 0),
            (8, -2i32 as usize, 0),
            (2, b"other".as_ptr() as usize, 5),
            (5, 0x3f000000, 0),
        ] {
            assert_eq!(libc::syscall(libc::SYS_keyctl, op, id, arg, len, 0), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EACCES)
            );
        }
    }
    invalidate(id).unwrap();
    assert!(retrieve(id, &mut data).is_err());
    assert_eq!(direct_read(id), -1);
    let id = install(c"expiry", b"dummy", 1).unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    assert!(retrieve(id, &mut data).is_err());
    assert_eq!(direct_read(id), -1);
}
