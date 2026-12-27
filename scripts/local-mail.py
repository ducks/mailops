"""Run doctor against disposable, loopback-only SMTP and DNS servers."""

import contextlib
import http.client
import json
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

OWNER = "s1._domainkey.alerts.example.org"
REPLACEMENT = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
KEY = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
OLD, NEW = "fixture-original", "fixture-updated"


def binary(name):
    path = shutil.which(name)
    if not path:
        raise SystemExit(f"make e2e requires {name} on PATH")
    return str(Path(path).absolute())


def build(command, *options):
    output = subprocess.check_output(
        [
            "cargo",
            command,
            "--locked",
            "--offline",
            "-p",
            "mailops",
            "--bin",
            "mailops",
            *options,
            "--message-format=json-render-diagnostics",
        ],
        text=True,
    )
    return next(
        msg["executable"]
        for msg in map(json.loads, output.splitlines())
        if msg.get("executable") and msg["target"]["name"] == "mailops"
    )


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def server(directory, args, listen):
    proc = subprocess.Popen(args, cwd=directory, env={"HOME": str(directory)})
    try:
        deadline = time.monotonic() + 5
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f"{args[0]} exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", listen), timeout=0.2):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"{args[0]} did not start")
                time.sleep(0.05)
        yield
        assert proc.poll() is None, f"{args[0]} exited unexpectedly"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def exercise(directory, cli, probe, mailpit, dnsmasq, dig):
    smtp = port()
    config = directory / "mailops.toml"
    config.write_text(f"""version = 1
[providers.local]
type = "postmark"
[health.domains."alerts.example.org"]
account = "local"
selectors = ["s1"]
[health.domains."alerts.example.org".smtp]
host = "127.0.0.1"
port = {smtp}
authenticate = true
username_env = "TEST_USER"
password_env = "TEST_PASSWORD"
""")

    @contextlib.contextmanager
    def start_mail(password):
        http_port = port()
        (directory / "users").write_text(f"fixture:{password}\n")
        with server(
            directory,
            [
                mailpit,
                "--quiet",
                "--disable-version-check",
                "--smtp-disable-rdns",
                "--listen",
                f"127.0.0.1:{http_port}",
                "--smtp",
                f"127.0.0.1:{smtp}",
                "--smtp-require-tls",
                "--smtp-tls-cert",
                "smtp.pem",
                "--smtp-tls-key",
                "smtp.key",
                "--smtp-auth-file",
                "users",
            ],
            smtp,
        ):
            yield
            with contextlib.closing(
                http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
            ) as client:
                client.request("GET", "/api/v1/messages")
                response = client.getresponse()
                assert response.status == 200 and json.load(response)["total"] == 0

    def start_dns(target, key):
        dns = port()
        # Keep MailOps's actual dig arguments. Only redirect the resolver.
        wrapper = directory / "dig"
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.quote(dig)} -r @127.0.0.1 -p {dns} "$@"\n')
        wrapper.chmod(0o700)
        return server(
            directory,
            [
                dnsmasq,
                "--keep-in-foreground",
                "--conf-file=/dev/null",
                "--no-hosts",
                "--no-resolv",
                "--bind-interfaces",
                "--listen-address=127.0.0.1",
                "--pid-file=",
                f"--port={dns}",
                "--local=/example.org/",
                f"--cname={OWNER},{target}",
                f"--host-record={target},127.0.0.1",
                f"--txt-record={target},v=DKIM1; k=ed25519; p={key}",
            ],
            dns,
        )

    env = {"PATH": str(directory), "HOME": str(directory), "TEST_USER": "fixture"}

    def check_public_cli():
        # The actual release code must reject our test certificate.
        result = subprocess.run(
            [cli, "doctor", "--check", "dns.dkim,tls.smtp", "--json", "--timeout", "4"],
            cwd=directory,
            check=False,
            env=env,
            capture_output=True,
            timeout=15,
        )
        assert result.returncode == 5, result
        results = {item["id"]: item for item in json.loads(result.stdout)["results"]}
        assert results["dns.dkim"]["status"] == "pass"
        assert results["tls.smtp"]["status"] == "fail"
        assert "Certificate verification failed" in results["tls.smtp"]["evidence"]
        assert not (directory / ".mailops").exists()
        print("public CLI rejected the private certificate and left no history", flush=True)

    def check(label, password, code, auth="pass", change=None):
        report_file = directory / "report.json"
        report_file.unlink(missing_ok=True)
        result = subprocess.run(
            [probe, "--ignored", "--exact", "doctor::local_mail_probe"],
            cwd=directory,
            check=False,
            stdout=subprocess.PIPE,
            text=True,
            timeout=20,
            env={**env, "TEST_PASSWORD": password, "MAILOPS_E2E": "mailpit"},
        )
        if result.returncode:
            raise RuntimeError(result.stdout)
        report = json.loads(report_file.read_text())
        status = {r["id"]: r["status"] for r in report["results"]}
        events = report["history"]["events"]
        tls = "unknown" if auth == "unknown" else "pass"
        print(
            f"{label}: exit {report['exit_code']}, SMTP {auth}, {change or 'no change'}", flush=True
        )
        assert report["exit_code"] == code, report
        assert status == {"tls.smtp": tls, "dns.dkim": "pass", "auth.smtp": auth}, report
        if change is None:
            assert not events, events
        elif change in ("offline", "restarted", "password"):
            previous = {
                "offline": "pass",
                "restarted": "unknown",
                "password": "pass" if auth == "fail" else "fail",
            }[change]
            checks = ["auth.smtp"] if change == "password" else ["tls.smtp", "auth.smtp"]
            assert sorted(e["id"] for e in events) == sorted(checks), events
            for event in events:
                assert not event["dns_changed"]
                assert (event["previous"], event["status"]) == (previous, auth)
        else:
            (event,) = events
            assert event["id"] == "dns.dkim" and event["dns_changed"]
            selector = event["selectors"]["s1"]
            assert selector["changes"] == [change]
            same = "key" if change == "delegation_changed" else "delegation"
            assert selector[same] == "unchanged"
        (history,) = (directory / ".mailops/health").glob("*/history.json")
        saved = history.read_text() + report_file.read_text()
        for value in (OLD, NEW, KEY, REPLACEMENT, "old.example.org", "new.example.org"):
            assert value not in saved

    with start_dns("old.example.org", KEY):
        with start_mail(OLD):
            check_public_cli()
            check("baseline", OLD, 0)
        with start_mail(NEW):
            check("server password rotated", OLD, 5, "fail", "password")
            check("same rejection", OLD, 5, "fail")
            check("client updated", NEW, 0, change="password")
        check("server stopped", NEW, 3, "unknown", "offline")
        with start_mail(NEW):
            check("server restarted", NEW, 0, change="restarted")
    with start_mail(NEW):
        with start_dns("new.example.org", KEY):
            check("delegation moved", NEW, 4, change="delegation_changed")
            check("unchanged", NEW, 0)
        with start_dns("new.example.org", REPLACEMENT):
            check("key replaced", NEW, 4, change="key_changed")
            check("converged", NEW, 0)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python optimization to enable assertions")
    tools = [binary(name) for name in ("mailpit", "dnsmasq", "dig")]
    cli = build("build")
    probe = build("test", "--no-run")
    with tempfile.TemporaryDirectory(prefix="mailops-e2e-") as tmp:
        subprocess.run(
            [
                binary("openssl"),
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "60",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-keyout",
                "smtp.key",
                "-out",
                "smtp.pem",
            ],
            cwd=tmp,
            check=True,
        )
        exercise(Path(tmp), cli, probe, *tools)
