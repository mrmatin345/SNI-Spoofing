import socket
import threading


class MonitorConnection:
    """Handshake state for one outgoing connection the injector is watching.

    Shared between the asyncio side (which creates and retires it) and the
    WinDivert thread (which fills in the sequence numbers); ``thread_lock``
    guards every packet-driven mutation.
    """

    def __init__(self, sock: socket.socket, src_ip: str, dst_ip: str,
                 src_port: int, dst_port: int):
        # While True the injector owns this flow's packets; once False every
        # matching packet is passed straight through untouched.
        self.monitor = True
        self.syn_seq = -1
        self.syn_ack_seq = -1
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.id = (self.src_ip, self.src_port, self.dst_ip, self.dst_port)
        self.thread_lock = threading.Lock()
        self.sock = sock
