# QVPN OpenVPN on Windows

Run on 2026-12-01 on Windows 11 with OpenVPN 2.7.9 (the official `OpenVPN-2.7.9-I002-amd64.msi`, signed by OpenVPN Inc.,
built with OpenSSL 3.6.5). The gateway was QVPN's OpenVPN gateway in WSL (Ubuntu 26.04, OpenVPN 2.7.0, OpenSSL 3.5.5,
`interface = "null"`, as there is no root there). The certificates came from QVPN's CA: an ML-DSA-87 root, gateway and
computers.

| Check | Result |
|---|---|
| Key exchange and certificates | ML-KEM-1024 and ML-DSA-87; the client reported the connection as CNSA 2.0 |
| Without administrator rights (`--dev null`) | protected, address 10.8.0.2/24, route 10.20.0.0/16 received |
| A revoked computer | cut off; the client showed "this computer's certificate has been revoked" |
| Real tunnel, as administrator | the "OpenVPN Data Channel Offload" adapter got 10.8.0.2/24 and Windows routed 10.20.0.0/16 through it |
| Disconnect | 0 routes and 0 addresses left behind |

The first runs found two bugs that the Linux tests had missed. Both now have tests.

1. The gateway did not push `topology subnet` or `route-gateway`. A real adapter on Windows read
   `ifconfig 10.8.0.2 255.255.255.0` as a point-to-point pair and OpenVPN stopped. This affected any client with a real
   tunnel. Test: `test_openvpn.py::test_computers_are_told_the_subnet_topology_and_the_tunnel_gateway`.
2. Disconnecting killed OpenVPN outright, which on Windows left its route and address behind. The client now asks OpenVPN
   to stop through its password-protected management interface and kills it only if that fails. Test:
   `test_openvpn.py::test_disconnecting_asks_openvpn_to_stop_so_it_removes_its_routes`.

Not tested: macOS (Tunnelblick or Homebrew OpenVPN), a full tunnel with the Windows kill switch, which QVPN does not
provide on Windows (OpenVPN's own `block-outside-dns` is not set), and traffic through a gateway with a real `tun`
device. That last one needs root on the gateway machine.
