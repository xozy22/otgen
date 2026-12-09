# ADR 0006 — Own lightweight protocol implementations

**Status:** Accepted (2026-12-07)

## Context
PLAN.md §8 listed third-party stacks (pymodbus, python-snap7, cpppo/pycomm3, opendnp3, lib60870, bacpypes3, p-net,
libiec61850, Mosquitto).

## Decision
Implement Modbus TCP, S7comm, EtherNet/IP, DNP3, IEC 104, BACnet/IP, MQTT, SNMP, HTTP, PROFINET DCP and GOOSE in plain
Python (asyncio), each in one file under `otgen/plugins`. Keep **asyncua** for OPC UA (security policies, subscriptions
and the binary encoding are too large to reimplement well).

## Rationale
- **Observability:** the verdict engine needs every received request reported with operation name and source address.
  Third-party servers rarely expose that hook.
- **Control:** malformed frames, specific function codes and timing behaviour are needed for firewall/DPI/IDS tests.
- **Portability and licensing:** no native libraries, no GPL stacks, works identically on Windows (dev) and the Linux
  appliance; fewer API breaks (pymodbus renamed core classes between minor versions).
- **Footprint:** the implementations cover what OT traffic in a lab realistically contains, not every corner of each spec.

## Consequences
+ Every plugin has a client ↔ server loopback test (`tests/test_plugins.py`).
− Not conformance-tested against every vendor device. Interoperability with real devices (e.g. S7-PLCSIM Advanced via
  PUT/GET, Modbus devices) should be checked when such devices are added as external targets. PROFINET RT cyclic I/O is
  not implemented (needs a real-time stack such as p-net); DCP discovery/configuration is.
