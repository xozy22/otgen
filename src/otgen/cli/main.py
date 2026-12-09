"""`otgen` CLI: log in, manage scenarios and runs, for scripting and CI.

Config (controller URL + API token) is stored in ~/.otgen/cli.json. Use `otgen login` once.
"""

from __future__ import annotations

import http.client
import json
import ssl
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import typer
from rich.console import Console
from rich.table import Table

from otgen.core.trust import UntrustedController, check_controller, der_fingerprint, issued_by, pem_fingerprint, pretty

app = typer.Typer(no_args_is_help=True, add_completion=False, help="otgen command-line interface.")
console = Console()
CONFIG = Path.home() / ".otgen" / "cli.json"


def _load() -> dict[str, Any]:
    return json.loads(CONFIG.read_text()) if CONFIG.exists() else {}


def _save(cfg: dict[str, Any]) -> None:
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.write_text(json.dumps(cfg))
    try:
        CONFIG.chmod(0o600)
    except OSError:
        pass


def probe(url: str, pinned: str | None = None) -> tuple[bytes, str | None]:
    """The controller's certificate (DER) and its CA (PEM, None for older controllers), both over ONE connection.
    With ``pinned`` the CA is only asked for if the certificate has that fingerprint."""
    parsed = urlparse(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # trust is decided by the caller from what is returned
    conn = http.client.HTTPSConnection(parsed.hostname or "", parsed.port or 443, context=ctx, timeout=10)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)  # type: ignore[union-attr]
        if pinned and der_fingerprint(der) != pinned.replace(":", "").lower():
            return der, None
        conn.request("GET", "/api/v1/tls/ca.crt")
        resp = conn.getresponse()
        body = resp.read().decode(errors="replace")
        ca = body if resp.status == 200 and "BEGIN CERTIFICATE" in body else None
        if ca:
            pem_fingerprint(ca)  # must parse
        return der, ca
    finally:
        conn.close()


def fingerprint(url: str) -> str | None:
    """SHA-256 fingerprint of the controller's TLS certificate (None for plain http)."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return None
    pem = ssl.get_server_certificate((parsed.hostname or "", parsed.port or 443), timeout=10)
    return pretty(der_fingerprint(ssl.PEM_cert_to_DER_cert(pem)))


class TrustError(Exception):
    pass


def controller_trust(cfg: dict[str, Any]) -> ssl.SSLContext | bool:
    """Check the controller before the API token is sent; returns httpx's ``verify``.

    Trusts the controller's own CA (stored at login) or, for older controllers, the certificate pinned at login. While
    only the pinned certificate is known, the CA is learned over a connection that presents exactly that certificate.
    Raises TrustError when neither matches.
    """
    url = cfg["url"]
    if urlparse(url).scheme != "https":
        return False
    if cfg.get("verify"):  # `otgen login --ca-verify`: certificate from a CA in the system trust store
        return True
    der = ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate((urlparse(url).hostname or "", urlparse(url).port or 443),
                                                              timeout=10))
    try:
        how = check_controller(der, cfg.get("ca"), cfg.get("fingerprint"))
    except UntrustedController:
        raise TrustError("The controller certificate is neither from the controller's CA nor the one confirmed at "
                         "login - the API token is not sent. Run 'otgen login' again if the change is expected.") from None
    if how == "first_contact":
        raise TrustError("No controller certificate was confirmed at login. Run 'otgen login' again.")
    if how == "pinned" and not cfg.get("ca"):
        try:
            _, ca = probe(url, pinned=cfg["fingerprint"])
        except (OSError, http.client.HTTPException, ValueError):
            ca = None
        if ca:
            cfg["ca"] = ca
            _save(cfg)
    if how == "ca":
        if cfg.get("fingerprint"):  # the controller now serves its CA-issued certificate: drop the old pin
            cfg["fingerprint"] = None
            _save(cfg)
        ctx = ssl.create_default_context(cadata=cfg["ca"])
        ctx.check_hostname = False  # the CA belongs to this controller alone; its address may change
        return ctx
    return False


def _client() -> httpx.Client:
    cfg = _load()
    if not cfg.get("url") or not cfg.get("token"):
        console.print("[red]Not logged in. Run 'otgen login <url>' first.[/]")
        raise typer.Exit(1)
    try:
        verify = controller_trust(cfg)
    except TrustError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2) from None
    return httpx.Client(base_url=cfg["url"].rstrip("/") + "/api/v1",
                        headers={"Authorization": f"Bearer {cfg['token']}"}, verify=verify, timeout=30)


def _die(resp: httpx.Response) -> None:
    if resp.is_error:
        detail = resp.json().get("detail", resp.text) if "json" in resp.headers.get("content-type", "") else resp.text
        console.print(f"[red]Error {resp.status_code}: {detail}[/]")
        raise typer.Exit(1)


@app.command()
def login(url: str, token: str = typer.Option(None, help="API token (prompted, hidden, if omitted)"),
          ca_verify: bool = typer.Option(False, "--ca-verify", help="Verify the certificate against trusted CAs "
                                         "instead of pinning it (use with a CA-signed controller certificate)")) -> None:
    """Store the controller URL and an API token (create one under Settings > Account & tokens)."""
    cfg: dict[str, Any] = {"url": url, "verify": ca_verify, "fingerprint": None, "ca": None}
    if urlparse(url).scheme == "https" and not ca_verify:
        der, ca = probe(url)
        if ca and issued_by(der, ca):
            cfg["ca"] = ca
            console.print("Controller CA SHA-256:")
            console.print(f"  [bold]{pretty(pem_fingerprint(ca))}[/]")
            console.print("[dim]Compare it with Settings - Certificate in the web UI or the controller's console.[/]")
        else:  # older controller, or one still serving its old self-signed certificate
            cfg["fingerprint"] = pretty(der_fingerprint(der))
            cfg["ca"] = ca
            console.print("Controller certificate SHA-256:")
            console.print(f"  [bold]{cfg['fingerprint']}[/]")
            console.print("[dim]Compare it with the served certificate in Settings - Certificate (older versions: "
                          "the controller's console or setup page).[/]")
        if not typer.confirm("Does it match?", default=False):
            console.print("[red]Aborted - no token was sent.[/]")
            raise typer.Exit(1)
    if not token:
        token = typer.prompt("API token", hide_input=True)
    cfg["token"] = token
    verify: ssl.SSLContext | bool = ca_verify
    if cfg["ca"] and not cfg["fingerprint"]:
        verify = ssl.create_default_context(cadata=cfg["ca"])
        verify.check_hostname = False
    client = httpx.Client(base_url=url.rstrip("/") + "/api/v1", headers={"Authorization": f"Bearer {token}"},
                          verify=verify, timeout=15)
    resp = client.get("/auth/me")
    _die(resp)
    _save(cfg)
    trusted = "the controller's CA is trusted" if cfg["ca"] and not cfg["fingerprint"] else "certificate pinned"
    console.print(f"[green]Logged in as {resp.json()['username']} ({resp.json()['role']}); {trusted}.[/]"
                  if urlparse(url).scheme == "https" and not ca_verify
                  else f"[green]Logged in as {resp.json()['username']}.[/]")


nodes_app = typer.Typer(help="Nodes.")
app.add_typer(nodes_app, name="nodes")


@nodes_app.command("list")
def nodes_list() -> None:
    with _client() as c:
        data = c.get("/nodes").json()
    table = Table("Name", "Status", "Address", "Devices", "Version")
    for n in data:
        status = "online" if n["online"] else n["status"]
        table.add_row(n["name"], status, n.get("mgmt_ip") or "-", str(n["stats"].get("endpoints", 0)), n["agent_version"])
    console.print(table)


scenario_app = typer.Typer(help="Scenarios.")
app.add_typer(scenario_app, name="scenario")


@scenario_app.command("list")
def scenario_list() -> None:
    with _client() as c:
        for s in c.get("/scenarios").json():
            console.print(f"{s['id']}  {s['name']}  ({s['devices']} devices, {s['connections']} connections)")


@scenario_app.command("apply")
def scenario_apply(file: Path) -> None:
    """Create or update a scenario from an exported JSON file."""
    doc = json.loads(file.read_text())
    with _client() as c:
        resp = c.post("/scenarios/import", json=doc)
        _die(resp)
        console.print(f"[green]Imported scenario {resp.json()['id']}.[/]")


run_app = typer.Typer(help="Runs.")
app.add_typer(run_app, name="run")


@run_app.command("start")
def run_start(scenario_id: str, duration: int = typer.Option(None, help="Duration in seconds"),
              wait: bool = typer.Option(False, help="Wait for completion"),
              junit: Path = typer.Option(None, help="Write a JUnit XML report on completion")) -> None:
    with _client() as c:
        body: dict[str, Any] = {"scenario_id": scenario_id}
        if duration:
            body["duration_s"] = duration
        resp = c.post("/runs", json=body)
        _die(resp)
        run = resp.json()
        console.print(f"[green]Run {run['id']} started.[/]")
        if not wait:
            return
        while True:
            time.sleep(3)
            run = c.get(f"/runs/{run['id']}").json()
            if run["status"] in ("completed", "failed", "aborted"):
                break
        counts = run.get("verdicts", {}).get("counts", {})
        console.print(f"Run {run['status']}: {counts}")
        if junit:
            junit.write_text(c.get(f"/runs/{run['id']}/report.xml").text)
            console.print(f"[green]Wrote {junit}.[/]")
        if run["status"] != "completed" or counts.get("fail"):
            raise typer.Exit(1)


@run_app.command("list")
def run_list(limit: int = 20) -> None:
    with _client() as c:
        data = c.get(f"/runs?limit={limit}").json()
    table = Table("ID", "Name", "Status", "Result", "Success")
    for r in data:
        totals = r.get("summary", {}).get("totals") or {}
        sr = totals.get("success_rate")
        table.add_row(r["id"], r["name"], r["status"], r.get("summary", {}).get("result", "-"),
                      f"{sr * 100:.1f}%" if sr is not None else "-")
    console.print(table)


@run_app.command("stop")
def run_stop(run_id: str) -> None:
    with _client() as c:
        _die(c.post(f"/runs/{run_id}/stop"))
    console.print("[green]Stopping.[/]")


@app.command("emergency-stop")
def emergency_stop() -> None:
    """Stop all traffic on all nodes immediately."""
    with _client() as c:
        resp = c.post("/emergency-stop")
        _die(resp)
    console.print(f"[yellow]Emergency stop sent to {resp.json()['nodes']} node(s).[/]")


def run() -> None:
    try:
        app()
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    run()
