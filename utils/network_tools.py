import ipaddress
import socket


def get_default_interface_ipv4(addr="8.8.8.8") -> str:
    """Local IPv4 the OS would use to reach *addr* (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((addr, 53))
    except OSError:
        return ""
    else:
        return s.getsockname()[0]
    finally:
        s.close()


def get_default_interface_ipv6(addr="2001:4860:4860::8888") -> str:
    """IPv6 counterpart of :func:`get_default_interface_ipv4`."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s.connect((addr, 53))
    except OSError:
        return ""
    else:
        return s.getsockname()[0]
    finally:
        s.close()


def resolve_ipv4(host: str) -> str:
    """Return *host* as a literal IPv4 address, resolving it via DNS if needed.

    The WinDivert filter is built from raw addresses, so a hostname in
    ``CONNECT_IP`` has to be pinned to a single IPv4 up front. Returns an empty
    string when the name cannot be resolved to IPv4.
    """
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return ""
    return infos[0][4][0] if infos else ""
