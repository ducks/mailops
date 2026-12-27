"""Opt-in public DKIM exercise. All mutations are confined to a fresh lab subtree."""

import base64
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

CLI = Path.home() / "dev/namecom-cli"
# Use the sibling CLI's credential handling and suppress responses on errors.
NU = """
use lib/api.nu [api-read-safe api-post-safe]
use commands/delete-record.nu
let request = ($env.MAILOPS_REQUEST | from json)
let path = $"/core/v1/domains/($request.zone)/records"
match $request.action {
    list => { api-read-safe $"($path)?perPage=100" | to json --raw }
    create => { api-post-safe $path $request.body | to json --raw }
    delete => { delete-record $request.zone $request.id | ignore; "null" }
}
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def api(zone, action, **fields):
    request = json.dumps(dict(zone=zone, action=action, **fields))
    result = subprocess.run(
        ["nu", "--no-config-file", "-c", NU],
        cwd=CLI,
        env={**os.environ, "MAILOPS_REQUEST": request},
        capture_output=True,
        check=False,
        timeout=40,
    )
    require(result.returncode == 0, f"Name.com {action} failed (details suppressed)")
    return json.loads(result.stdout)


def inventory(zone):
    page = api(zone, "list")
    rows = page.get("records", [])
    records = {row["id"]: row for row in rows}
    require(len(records) == len(rows) == page.get("totalCount"), "Incomplete Name.com inventory")
    for row in rows:
        require(row["domainName"] == zone and type(row["id"]) is int, "Unexpected record identity")
    return records


def in_lab(host):
    host = host.lower().rstrip(".")
    return host == "mailops-lab" or host.endswith(".mailops-lab")


def matches(row, body):
    return all(row.get(field) == value for field, value in body.items())


class Lab:
    def __init__(self, zone, directory):
        self.zone = zone
        self.receipt = directory / "records.json"
        self.root = f"run-{secrets.token_hex(6)}.mailops-lab"
        self.selector = f"s1._domainkey.{self.root}"
        self.targets = [f"{prefix}.{self.root}" for prefix in ("old", "new")]
        self.owned = {}
        self.pending = {}
        self.before = inventory(zone)
        # The API page must also fit both TXT targets and the selector.
        require(len(self.before) + 3 <= 100, "Insufficient room in the DNS inventory page")
        require(
            not any(in_lab(r["host"]) or r["host"] == "*" for r in self.before.values()),
            "Lab or wildcard record already exists. No changes made.",
        )
        self.save()

    def save(self):
        data = {"zone": self.zone, "root": self.root, "owned": self.owned, "pending": self.pending}
        tmp = self.receipt.with_suffix(".tmp")
        with tmp.open("w") as stream:
            json.dump(data, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        tmp.replace(self.receipt)

    def create(self, host, answer):
        if host == self.selector:
            kind = "CNAME"
            require(answer in [f"{t}.{self.zone}" for t in self.targets], "Unexpected target")
        else:
            kind = "TXT"
            require(host in self.targets, "Unexpected TXT owner")
        body = {"host": host, "type": kind, "answer": answer, "ttl": 300}
        current = inventory(self.zone)
        require(
            not any(r["host"].lower().rstrip(".") == host for r in current.values()),
            "Occupied name",
        )
        self.pending[host] = {"create": body}
        self.save()
        row = api(self.zone, "create", body=body)
        ident = row["id"]
        require(
            type(ident) is int
            and ident not in current
            and ident not in self.before
            and row.get("domainName") == self.zone
            and matches(row, body),
            "Unconfirmed create. Inspect the private receipt.",
        )
        self.owned[host] = dict(id=ident, **body)
        del self.pending[host]
        self.save()
        require(
            matches(inventory(self.zone).get(ident, {}), self.owned[host]),
            "Create read-back failed",
        )

    def remove(self, host):
        record = self.owned[host]
        ident = record["id"]
        found = inventory(self.zone).get(ident)
        if found is None and self.pending.get(host) == {"delete": ident}:
            del self.owned[host]
            del self.pending[host]
            self.save()
            return
        require(
            found and matches(found, record),
            f"Refusing to delete changed or missing record at {host}",
        )
        require(host not in self.pending, "Uncertain mutation. Review the private receipt.")
        self.pending[host] = {"delete": ident}
        self.save()
        api(self.zone, "delete", id=ident)
        require(ident not in inventory(self.zone), "Delete read-back failed")
        del self.owned[host]
        del self.pending[host]
        self.save()

    def cleanup(self):
        errors = []
        for host in [self.selector, *self.targets]:
            if host in self.owned:
                try:
                    self.remove(host)
                except (
                    RuntimeError,
                    OSError,
                    ValueError,
                    KeyError,
                    subprocess.SubprocessError,
                ) as error:
                    errors.append(str(error))
        require(not errors, f"Cleanup needs review: {errors}")
        require(
            inventory(self.zone) == self.before,
            "Zone differs from preflight. Inspect before retrying.",
        )
        print(
            f"Name.com cleanup verified, all {len(self.before)} original records intact", flush=True
        )


def public_record():
    # Never publish a fixture whose signing key is publicly known. Pass a
    # disposable key through a pipe and retain only the public SPKI payload.
    with subprocess.Popen(
        ["openssl", "genpkey", "-algorithm", "ED25519"], stdout=subprocess.PIPE
    ) as generate:
        der = subprocess.check_output(
            ["openssl", "pkey", "-pubout", "-outform", "DER"], stdin=generate.stdout
        )
    require(generate.returncode == 0 and len(der) == 44, "Public key generation failed")
    return "v=DKIM1; k=ed25519; p=" + base64.b64encode(der[-32:]).decode()


RESOLVERS = ["dns.google", "cloudflare-dns.com", "dns.quad9.net", "dns.adguard-dns.com"]


def dig(server):
    return [
        shutil.which("dig"),
        "-r",
        "-4",
        "+https",
        "+tls-ca",
        f"+tls-hostname={server}",
        f"@{server}",
    ]


def lookup(server, owner, kind):
    result = subprocess.run(
        [
            *dig(server),
            "+time=4",
            "+tries=1",
            "+noall",
            "+comments",
            "+answer",
            "-q",
            owner + ".",
            "-t",
            kind,
        ],
        capture_output=True,
        check=False,
        text=True,
        timeout=12,
    )
    if result.returncode:
        return None
    lines = [line.split(None, 4) for line in result.stdout.splitlines() if line and line[0] != ";"]
    if "status: NXDOMAIN," in result.stdout and not lines:
        return set()
    if "status: NOERROR," not in result.stdout or any(len(row) != 5 for row in lines):
        return None
    return {
        (name.lower().rstrip("."), rr, data.strip('"').removesuffix("."))
        for name, _, _, rr, data in lines
    }


def wait_for(owner, expected, order):
    # Wait outside doctor so stale answers never advance its baseline.
    deadline = time.monotonic() + 720
    while True:
        for server in order:
            if lookup(server, owner, "TXT") == expected:
                order.append(order.pop(order.index(server)))
                return server
        require(time.monotonic() < deadline, f"DNS propagation timeout for {owner}")
        print("Waiting for public DNS caches to expire", flush=True)
        time.sleep(15)


def exercise(lab, directory, binary, order):
    domain = f"{lab.root}.{lab.zone}"
    owner = f"s1._domainkey.{domain}"
    print(f"Testing {domain}", flush=True)
    (directory / "mailops.toml").write_text(f"""version = 1
[providers.local]
type = "postmark"
[health.domains."{domain}"]
account = "local"
selectors = ["s1"]
""")
    wrapper = directory / "dig"
    command = [
        binary,
        "doctor",
        "--domain",
        domain,
        "--check",
        "dns.dkim",
        "--history",
        "--json",
        "--details",
    ]

    def observe(label, target, record, code, validation, change=None):
        expected = set()
        if target:
            fqdn = f"{target}.{lab.zone}"
            expected = {(owner, "CNAME", fqdn), (fqdn, "TXT", record)}
        server = wait_for(owner, expected, order if label != "repeat" else order[-1:])
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.join(dig(server))} "$@"\n')
        wrapper.chmod(0o700)
        result = subprocess.run(
            command,
            cwd=directory,
            capture_output=True,
            check=False,
            timeout=30,
            env={"PATH": str(directory), "HOME": str(directory)},
        )
        report = json.loads(result.stdout)
        (item,) = report["results"]
        events = report["history"]["events"]
        require(result.returncode == code == report["exit_code"], f"{label}: wrong exit code")
        require(item["selectors"]["s1"]["validation"] == validation, f"{label}: wrong validation")
        if target:
            require(item["selectors"]["s1"]["target"] == fqdn, "Unexpected delegated target")
        if change:
            (event,) = events
            transition = event["selectors"]["s1"]
            require(event["dns_changed"] and transition["changes"] == [change], "Unexpected drift")
            if change in ("delegation_changed", "key_changed"):
                same = "key" if change == "delegation_changed" else "delegation"
                require(transition[same] == "unchanged", f"{same} changed unexpectedly")
        else:
            require(not events, "Unexpected repeated event")
        print(f"{label}  {server}  exit={code}  {validation}  {change or 'quiet'}", flush=True)

    old, new = lab.targets
    first, second = public_record(), public_record()
    revoked = "v=DKIM1; k=ed25519; p="
    lab.create(old, first)
    lab.create(new, first)
    lab.create(lab.selector, f"{old}.{lab.zone}")
    time.sleep(15)
    observe("baseline", old, first, 0, "valid")
    lab.remove(lab.selector)
    lab.create(lab.selector, f"{new}.{lab.zone}")
    time.sleep(15)
    observe("move", new, first, 4, "valid", "delegation_changed")
    observe("repeat", new, first, 0, "valid")
    for answer, code, state, change in [
        (second, 4, "valid", "key_changed"),
        (revoked, 5, "revoked", "record_changed"),
    ]:
        lab.remove(new)
        lab.create(new, answer)
        time.sleep(15)
        observe(state, new, answer, code, state, change)
    lab.remove(lab.selector)
    time.sleep(15)
    observe("remove", None, None, 5, "missing", "selector_missing")
    lab.remove(new)
    lab.create(new, second)
    lab.create(lab.selector, f"{new}.{lab.zone}")
    time.sleep(15)
    observe("restore", new, second, 4, "valid", "selector_restored")
    observe("repeat", new, second, 0, "valid")


def main():
    lab_name = os.environ.get("LAB", "")
    require(
        re.fullmatch(r"mailops-lab\.[a-z0-9-]+(?:\.[a-z0-9-]+)+", lab_name),
        "Specify LAB=mailops-lab.YOUR-ZONE to authorize live DNS changes",
    )
    zone = lab_name.split(".", 1)[1]
    require(os.environ.get("NAMECOM_SANDBOX", "") in ("", "0"), "Expected production Name.com")
    for tool in ("dig", "nu", "openssl"):
        require(shutil.which(tool), f"Missing {tool}")
    order = []
    for server in RESOLVERS:
        records = lookup(server, zone, "NS")
        if records and all(rr == "NS" and value.endswith(".name.com") for _, rr, value in records):
            order.append(server)
    require(len(order) >= 2, "Cannot verify Name.com delegation via independent resolvers")
    binary = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug/mailops"
    require(binary.is_file(), "Build mailops first")
    directory = Path(tempfile.mkdtemp(prefix="mailops-live-", dir="/tmp"))
    print(f"Private recovery directory: {directory}", flush=True)
    lab = Lab(zone, directory)
    signal.signal(signal.SIGTERM, raise_interrupt)
    try:
        exercise(lab, directory, binary, order)
    finally:
        lab.cleanup()
    shutil.rmtree(directory)


def raise_interrupt(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    main()
