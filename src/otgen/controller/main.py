"""Controller entry point: ``otgen-controller``."""

from __future__ import annotations

import argparse

import uvicorn

from otgen.controller.app import create_app
from otgen.controller.config import BootstrapConfig
from otgen.controller.tls import TlsManager, pretty_fingerprint
from otgen.core.logging import get_logger, setup_logging


def run() -> None:
    parser = argparse.ArgumentParser(prog="otgen-controller", description="otgen controller")
    parser.add_argument("--port", type=int)
    parser.add_argument("--host")
    parser.add_argument("--no-tls", action="store_true", help="Serve plain HTTP (development only)")
    args = parser.parse_args()
    setup_logging("controller")
    config = BootstrapConfig()
    if args.port:
        config.port = args.port
    if args.host:
        config.host = args.host
    if args.no_tls:
        config.tls = False
    config.data_dir.mkdir(parents=True, exist_ok=True)
    ssl_kwargs: dict[str, str] = {}
    tls = None
    if config.tls:
        tls = TlsManager(config.data_dir)
        tls.prepare()  # the address from Settings is added once the database is open (app lifespan)
        ssl_kwargs = {"ssl_certfile": str(tls.served_cert_path), "ssl_keyfile": str(tls.key_path)}
        get_logger("otgen.controller").info("controller.tls", ca_fingerprint=pretty_fingerprint(tls.ca_fingerprint()),
                                            legacy_certificate=tls.legacy)
    app = create_app(config, tls=tls)
    server_config = uvicorn.Config(app, host=config.host, port=config.port, log_level="warning", proxy_headers=True,
                                   ws_max_size=32 * 1024 * 1024, **ssl_kwargs)  # type: ignore[arg-type]
    if tls:
        tls.reload_hook = lambda: reload_certificate(server_config, tls)
    uvicorn.Server(server_config).run()


def reload_certificate(server_config: uvicorn.Config, tls: TlsManager) -> None:
    """Serve the current certificate to new connections, without a restart."""
    if server_config.ssl is not None:
        server_config.ssl.load_cert_chain(str(tls.served_cert_path), str(tls.key_path))


if __name__ == "__main__":
    run()
