"""Disposable Linux integration test. No production keys or existing SSH daemon."""
import concurrent.futures
import contextlib
import json
import os
import pwd
from pathlib import Path
import resource
import shutil
import signal
import socket
import stat
import subprocess as sp
import sys
import tempfile
import time

import grpc

BIN = Path(os.getenv("BIN", "target/debug")).resolve()
SOPS = os.getenv("SOPS", "sops")
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def wait_for(condition, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if condition():
            return
        time.sleep(.01)
    raise RuntimeError("timed out waiting for " + repr(condition))


@contextlib.contextmanager
def running(cmd, **kwargs):
    p = sp.Popen(cmd, **kwargs)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=5)


@contextlib.contextmanager
def forwarded(directory, local):
    # Real OpenSSH in inetd mode via a pipe. No network listener or host config.
    remote = directory / "forwarded"
    key = directory / "ssh"
    host = directory / "host"
    for path in (key, host):
        sp.check_call(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path])
    known = directory / "known"
    known.write_text("testhost " + host.with_suffix(".pub").read_text())
    config = directory / "sshd_config"
    config.write_text(f"""HostKey {host}
AuthorizedKeysFile {key}.pub
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowStreamLocalForwarding yes
AllowTcpForwarding yes
MaxSessions 0
AllowUsers {pwd.getpwuid(os.getuid()).pw_name}
""")
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    with running(["ssh", "-F", "/dev/null", "-N", "-i", key,
                  "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                  "-o", "ExitOnForwardFailure=yes", "-o", "StrictHostKeyChecking=yes",
                  "-o", f"UserKnownHostsFile={known}",
                  "-o", f"ProxyCommand={sshd} -i -e -f {config}",
                  "-R", f"{remote}:{local}", "testhost"]) as ssh:
        wait_for(lambda: remote.exists() or ssh.poll() is not None)
        assert ssh.poll() is None
        yield remote


def fixture():
    private = sp.check_output(["age-keygen"], stderr=sp.DEVNULL)
    public = sp.check_output(["age-keygen", "-y"], input=private).decode().strip()
    doc = sp.check_output([SOPS, "encrypt", "--age", public, "--filename-override",
                           "test.json", "--input-type", "json", "--output-type", "json"],
                          input=b'{"demo":"works"}')
    return private, public, doc


def gpg_unlock(directory, agent, private):
    home = directory / "gpg"
    home.mkdir(mode=0o700)
    gpg = ["gpg", "--homedir", home, "--batch", "--quiet"]
    try:
        sp.run([*gpg, "--generate-key"], input=b"""Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign
Subkey-Type: ecdh
Subkey-Curve: cv25519
Subkey-Usage: encrypt
Name-Real: Disposable
Name-Email: test@example.invalid
%no-protection
%commit
""", check=True)
        encrypted = sp.check_output([*gpg, "--encrypt", "-r", "test@example.invalid"], input=private)
        with running([*gpg, "--decrypt"], stdin=sp.PIPE, stdout=sp.PIPE) as decryptor:
            decryptor.stdin.write(encrypted)
            decryptor.stdin.close()
            sp.run([agent, "unlock", "low"], stdin=decryptor.stdout, check=True, timeout=6)
            assert decryptor.wait(timeout=3) == 0
    finally:
        sp.run(["gpgconf", "--homedir", home, "--kill", "all"], check=True)


def decrypt(path, doc, success):
    p = sp.run([SOPS, "decrypt", "--keyservice", f"unix://{path}",
                "--enable-local-keyservice=false", "--filename-override", "test.json",
                "--input-type", "json", "--output-type", "json"],
               input=doc, capture_output=True, timeout=10)
    if success:
        assert p.returncode == 0, p.stderr
        assert json.loads(p.stdout) == {"demo": "works"}
    else:
        assert p.returncode and not p.stdout and b"PermissionDenied" in p.stderr, p.stderr


def children(pid):
    return {int(x) for x in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()}


def gone(pid):
    path = Path(f"/proc/{pid}/stat")
    return not path.exists() or path.read_text().split()[2] == "Z"


def denied(call, data):
    try:
        call(data, timeout=4)
    except grpc.RpcError as e:
        assert e.code() in (grpc.StatusCode.PERMISSION_DENIED, grpc.StatusCode.RESOURCE_EXHAUSTED,
                            grpc.StatusCode.OUT_OF_RANGE, grpc.StatusCode.INTERNAL), e
        return
    raise AssertionError("unexpected gRPC success")


def test(d):
    os.environ.update(XDG_RUNTIME_DIR=str(d), XDG_CONFIG_HOME=str(d / "config"))
    sp.check_call(["protoc", f"--python_out={d}", "keyservice.proto"])
    sys.path.insert(0, str(d))
    import keyservice_pb2 as proto
    local = d / "sops-age-agent/agent.sock"
    control = local.with_name("control.sock")
    # A test-only launcher lets us stop jobs deterministically before exec.
    agent = d / "sops-age-agent-bin"
    shutil.copy(BIN / "sops-age-agent", agent)
    wrapper = d / "sops-age-worker"
    shutil.copy(BIN / "sops-age-worker", wrapper)
    launcher = (f'''#!/bin/sh
if test "$1" = decrypt && test -f "{d}/stall"; then kill -STOP $$; fi
exec "{BIN}/sops-age-worker" "$@"
''')

    stall = d / "stall"

    def cli(*args, data=None, ok=True):
        result = sp.run([agent, *args], input=data, capture_output=True, timeout=6)
        assert (result.returncode == 0) == ok, (args, result.stderr)
        return result.stdout.decode()

    a, pub, doc = fixture()
    b, other, doc2 = fixture()
    with running([agent, "serve"], stderr=sp.PIPE) as daemon:
        wait_for(control.exists)
        for path in (control, local):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(local.parent.stat().st_mode) == 0o700
        cli("serve", ok=False)
        cli("unlock", "low", data=a, ok=False)
        cli("register", "low", pub)
        cli("register", "high", other)
        cli("register", "low", other, ok=False)
        cli("register", "dup", pub, ok=False)
        cli("register", "bad", "age1broken", ok=False)
        decrypt(local, doc, False)
        for data in [a+b, b, b"", b"x"*8193]:
            cli("unlock", "low", data=data, ok=False)
        for ttl in ["0", "25h", "invalid"]:
            cli("unlock", "low", "--ttl", ttl, data=a, ok=False)
        gpg_unlock(d, agent, a)
        cli("unlock", "high", "--ttl", "15m", data=b)
        cli("unlock", "low", data=b, ok=False)
        assert cli("status").count("unlocked") == 2
        decrypt(local, doc, True)
        with forwarded(d, local) as remote:
            decrypt(remote, doc, True)
            decrypt(remote, doc2, True)
            cli("lock", "high")
            decrypt(remote, doc2, False)
            decrypt(remote, doc, True)

        with grpc.insecure_channel(f"unix://{local}") as channel:
            call = channel.unary_unary("/KeyService/Decrypt")
            enc = channel.unary_unary("/KeyService/Encrypt")
            def request(ct, recipient=pub):
                return proto.DecryptRequest(key=proto.Key(age_key=proto.AgeKey(recipient=recipient)),
                                            ciphertext=ct).SerializeToString()
            def armor(n):
                return sp.check_output(["age", "-a", "-r", pub], input=b"x"*n)
            good = request(armor(32))
            def valid():
                return proto.DecryptResponse.FromString(call(good, timeout=4)).plaintext == b"x"*32
            assert valid()
            denied(enc, b"")
            denied(call, request(armor(32) + armor(32)))
            denied(call, request(b"-----BEGIN AGE ENCRYPTED FILE-----\nYQ==\n-----END AGE ENCRYPTED FILE-----\n"))
            for size in (0, 31, 33, 1024):
                denied(call, request(armor(size)))
            for malformed in (b"", b"\xff", request(b"x"*65537), b"x"*140000,
                              request(armor(32), other), request(armor(32), ""),
                              request(b"-----BEGIN AGE ENCRYPTED FILE-----\n!\n-----END AGE ENCRYPTED FILE-----"),
                              proto.DecryptRequest(key=proto.Key(pgp_key=proto.PgpKey())).SerializeToString()):
                denied(call, malformed)
            for _ in range(40):
                denied(call, os.urandom(48))
            for _ in range(40):
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(control))
                    client.sendall(os.urandom(64))
            time.sleep(1)
            front, = children(daemon.pid)
            wrapper.write_text(launcher)
            wrapper.chmod(0o700)
            stall.touch()
            jobs = [call.future(good, timeout=8) for _ in range(4)]
            wait_for(lambda: len(children(daemon.pid)) == 5)
            with grpc.insecure_channel(f"unix://{local}", options=[("grpc.use_local_subchannel_pool", 1)]) as extra:
                denied(extra.unary_unary("/KeyService/Decrypt"), good)
            jobs[0].cancel()
            wait_for(lambda: len(children(daemon.pid)) == 4)
            cli("lock", "--all")
            wait_for(lambda: children(daemon.pid) == {front})
            for job in jobs[1:]:
                assert job.code() == grpc.StatusCode.PERMISSION_DENIED
            cli("unlock", "low", "--ttl", "2s", data=a)
            jobs = [call.future(good, timeout=6) for _ in range(4)]
            wait_for(lambda: len(children(daemon.pid)) == 5)
            assert all(job.code() == grpc.StatusCode.PERMISSION_DENIED for job in jobs)
            assert children(daemon.pid) == {front}
            stall.unlink()
            denied(call, good)
            cli("unlock", "low", "--ttl", "2s", data=a)
            cli("unlock", "low", "--ttl", "4s", data=a)
            for _ in range(6):
                time.sleep(.4)
                assert valid()
            # Issue overlapping requests on the same connection across expiry.
            until = time.monotonic() + 1.8
            saw_denial = False
            while time.monotonic() < until:
                batch = [call.future(good, timeout=4) for _ in range(4)]
                outcomes = [job.code() for job in batch]
                if saw_denial:
                    assert all(code == grpc.StatusCode.PERMISSION_DENIED for code in outcomes)
                saw_denial |= all(code == grpc.StatusCode.PERMISSION_DENIED for code in outcomes)
                time.sleep(.18)
            assert saw_denial
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                list(pool.map(lambda _: denied(call, good), range(12)))
            assert "unlocked" not in cli("list")
            cli("unlock", "low", data=a)
            stall.touch()
            job = call.future(good, timeout=6)
            wait_for(lambda: len(children(daemon.pid)) == 2)
            worker, = children(daemon.pid) - {front}
            os.kill(front, signal.SIGKILL)
            daemon.wait(timeout=3)
            wait_for(lambda: gone(worker))
        log = daemon.stderr.read()
        for data in (a, b):
            assert data.splitlines()[-1] not in log
        assert b"expiration" in log and b"worker_killed" in log
        assert b"x"*32 not in log and b"AGE-SECRET-KEY-" not in log
    shutil.copy(BIN / "sops-age-worker", wrapper)
    control.unlink()
    def no_memlock():
        resource.setrlimit(resource.RLIMIT_MEMLOCK, (0, 0))

    with running([agent, "serve"], preexec_fn=no_memlock) as daemon:
        wait_for(control.exists)
        cli("unlock", "low", data=a, ok=False)
        assert "unlocked" not in cli("list")
    control.unlink()
    with running([agent, "serve"]) as daemon:
        wait_for(control.exists)
        assert "unlocked" not in cli("status")
        cli("unregister", "high")
        assert other not in cli("list")
        decrypt(local, doc, False)
        front, = children(daemon.pid)
        with running([agent, "unlock", "low"], stdin=sp.PIPE, stderr=sp.DEVNULL) as client:
            wait_for(lambda: len(children(daemon.pid)) == 2)
            worker, = children(daemon.pid) - {front}
            wait_for(lambda: "Seccomp:\t2" in Path(f"/proc/{worker}/status").read_text())
            client.stdin.write(a[:16])
            client.stdin.flush()
            for pid in (daemon.pid, worker, front):
                assert a.splitlines()[-1] not in Path(f"/proc/{pid}/cmdline").read_bytes()
                try:
                    assert a.splitlines()[-1] not in Path(f"/proc/{pid}/environ").read_bytes()
                except PermissionError:
                    pass
            client.stdin.write(a[16:])
            client.stdin.flush()
            # Keep the pipe open with a real partial import in locked memory.
            time.sleep(.05)
            assert not gone(worker)
            daemon.kill()
            daemon.wait(timeout=3)
            wait_for(lambda: gone(worker) and gone(front))
            assert client.wait(timeout=3) != 0


with tempfile.TemporaryDirectory() as tmp:
    test(Path(tmp))
print("SOPS, SSH, gRPC, authorization and lifecycle checks passed")
