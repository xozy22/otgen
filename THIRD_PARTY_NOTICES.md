# Third-party software

otgen itself is licensed under the [MIT License](LICENSE). It uses the open-source packages below. They are **not
copied into this repository**: Python packages are installed from PyPI (`uv sync`), web packages from npm
(`pnpm install`). Their licenses apply to them as published by their authors.

## Licenses that come with conditions

| Package | License | Used for | What it means |
|---------|---------|----------|---------------|
| [scapy](https://scapy.net) | GPL-2.0-only | PCAP replay import, VLAN/LLDP/DHCP discovery on nodes | otgen's MIT code may be combined with it. Anyone who **distributes** otgen together with scapy (e.g. a VM image or container image) must do so under the terms of the GPL-2.0 for the combined work and offer scapy's source. Using otgen does not trigger anything. |
| [asyncua](https://github.com/FreeOpcUa/opcua-asyncio) | LGPL-3.0-or-later | OPC UA client and server | Used unmodified as a separate Python package; may be replaced by the user. Ship its license text with images. |
| [zeroconf](https://github.com/python-zeroconf/python-zeroconf) | LGPL-2.1-or-later | mDNS discovery of the controller | As above. |
| [certifi](https://github.com/certifi/python-certifi) | MPL-2.0 | CA bundle of HTTP clients | File-level copyleft; unmodified use is fine. |
| [Apache ECharts](https://echarts.apache.org) | Apache-2.0 | Charts in the web UI (part of the built web bundle) | Keep its license and NOTICE when distributing the built web UI. |

When otgen is distributed as an appliance (qcow2/VMDK) or container image, the image also contains the Debian or
Python base system with its own licenses; include the license texts of all packages (e.g. `/usr/share/doc/*/copyright`
and `pip-licenses --with-license-file`) and a written offer for the GPL sources.

## Python runtime dependencies (permissive)

aiosqlite (MIT), alembic (MIT), annotated-types (MIT), anyio (MIT), attrs (MIT), cffi (MIT-0), click (BSD-3-Clause),
croniter (MIT), cryptography (Apache-2.0 OR BSD-3-Clause), fastapi (MIT), h11 (MIT), httpcore / httpcore2
(BSD-3-Clause), httpx / httpx2 (BSD-3-Clause), idna (BSD-3-Clause), ifaddr (MIT), jinja2 (BSD-3-Clause), jsonschema
(MIT), mako (MIT), markdown-it-py (MIT), markupsafe (BSD-3-Clause), mcp / mcp-types (MIT), opentelemetry-api
(Apache-2.0), psutil (BSD-3-Clause), pycparser (BSD-3-Clause), pydantic / pydantic-core (MIT), pygments (BSD-2-Clause),
pyjwt (MIT), python-dateutil (BSD-3-Clause), python-multipart (Apache-2.0), pytz (MIT), rich (MIT), referencing (MIT),
rpds-py (MIT), shellingham (ISC), sortedcontainers (Apache-2.0), sqlalchemy (MIT), sse-starlette (BSD-3-Clause),
starlette (BSD-3-Clause), structlog (MIT OR Apache-2.0), truststore (MIT), typer (MIT), typing-extensions (PSF-2.0),
tzdata (Apache-2.0), uvicorn (BSD-3-Clause), websockets (BSD-3-Clause). Optional: asyncpg (Apache-2.0).

## Web UI dependencies

All production dependencies of `web/` are under permissive licenses: 96 MIT, 9 ISC (d3 modules, lucide-react),
2 BSD-3-Clause (d3-ease, zrender), 1 Apache-2.0 (echarts), 1 0BSD (tslib). List them with
`cd web && pnpm licenses list --prod`.

## Trademarks

Product and company names (Fortinet, FortiGate, FortiOS, Siemens, SIMATIC, Rockwell, Allen-Bradley, Schneider
Electric, ABB, SEL, Emerson, Endress+Hauser, Gira, Omron, Mitsubishi Electric, GE, Phoenix Contact, Beckhoff, WAGO, Moxa,
Tridium, KNX, OPC UA, Modbus, BACnet and others) are trademarks of their respective owners. They are used only to
describe interoperability. otgen is an independent project and **not a Fortinet product**; it is not affiliated with,
endorsed, supported or certified by Fortinet, Inc. or any other of these companies.
