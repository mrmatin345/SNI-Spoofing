"""Byte-level builders for the decoy TLS records.

The templates are captured from a real TLS 1.3 handshake and sliced into fixed
"static" chunks. Only the fields the bypass actually needs to vary (randoms,
session id, key share and — crucially — the SNI) are substituted back in, which
keeps the decoy indistinguishable from an ordinary ClientHello while staying
allocation-cheap: building one is a handful of slice concatenations, no parsing.

Nothing in this module touches sockets or WinDivert, so it is importable (and
testable) on any platform.
"""

import struct

# The ClientHello is kept at a constant size: the SNI and the trailing padding
# extension share one budget, so growing the SNI shrinks the padding by the same
# number of bytes. A fixed-size record is what lets the injector compute the
# deliberately-wrong sequence number without re-measuring the packet.
CLIENT_HELLO_LEN = 517
MAX_SNI_LEN = 219


class ClientHelloMaker:
    tls_ch_template_str = "1603010200010001fc030341d5b549d9cd1adfa7296c8418d157dc7b624c842824ff493b9375bb48d34f2b20bf018bcc90a7c89a230094815ad0c15b736e38c01209d72d282cb5e2105328150024130213031301c02cc030c02bc02fcca9cca8c024c028c023c027009f009e006b006700ff0100018f0000000b00090000066d63692e6972000b000403000102000a00160014001d0017001e0019001801000101010201030104002300000010000e000c02683208687474702f312e310016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003300260024001d0020435bacc4d05f9d41fef44ab3ad55616c36e0613473e2338770efdaa98693d217001500d5000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    tls_ch_template = bytes.fromhex(tls_ch_template_str)
    template_sni = b"mci.ir"
    static1 = tls_ch_template[:11]
    static2 = b"\x20"
    static3 = tls_ch_template[76:120]
    static4 = tls_ch_template[127 + len(template_sni):262 + len(template_sni)]
    static5 = b"\x00\x15"
    ##############
    tls_change_cipher = b"\x14\x03\x03\x00\x01\x01"
    tls_app_data_header = b"\x17\x03\x03"
    # change_cipher (6) + app_data_header (3) + 2-byte length field.
    client_response_header_len = len(tls_change_cipher) + len(tls_app_data_header) + 2

    @classmethod
    def get_client_hello_with(cls, rnd: bytes, sess_id: bytes, target_sni: bytes,
                              key_share: bytes) -> bytes:  # rnd,sess_id,key_share: 32 bytes
        if len(target_sni) > MAX_SNI_LEN:
            raise ValueError(
                "target_sni too long (max %d bytes): %d" % (MAX_SNI_LEN, len(target_sni))
            )
        sni_len = len(target_sni)
        server_name_ext = (
            struct.pack("!HHxH", sni_len + 5, sni_len + 3, sni_len) + target_sni
        )
        pad_len = MAX_SNI_LEN - sni_len
        padding_ext = struct.pack("!H", pad_len) + bytes(pad_len)
        return b"".join((
            cls.static1, rnd, cls.static2, sess_id, cls.static3,
            server_name_ext, cls.static4, key_share, cls.static5, padding_ext,
        ))
        # rnd-> [11:43)  sess_id-> [44:76) key_share-> [262+len(target_sni):294+len(target_sni))

    @classmethod
    def parse_client_hello(cls, client_hello_bytes: bytes):
        """Inverse of :meth:`get_client_hello_with` (used by the tests)."""
        if len(client_hello_bytes) != CLIENT_HELLO_LEN:
            raise ValueError(
                "client hello must be %d bytes, got %d" % (CLIENT_HELLO_LEN, len(client_hello_bytes))
            )
        rnd = client_hello_bytes[11:43]
        sess_id = client_hello_bytes[44:76]
        sni_len = struct.unpack_from("!H", client_hello_bytes, 125)[0]
        tls_sni = client_hello_bytes[127:127 + sni_len]  # keep as bytes for the round-trip check
        ks_ind = 262 + len(tls_sni)
        key_share = client_hello_bytes[ks_ind:ks_ind + 32]
        if cls.get_client_hello_with(rnd, sess_id, tls_sni, key_share) != client_hello_bytes:
            raise ValueError("client hello does not match the template layout")
        return rnd, sess_id, tls_sni.decode(), key_share

    @classmethod
    def get_client_response_with(cls, app_data1: bytes) -> bytes:
        return cls.tls_change_cipher + cls.tls_app_data_header + struct.pack("!H", len(app_data1)) + app_data1

    @classmethod
    def parse_client_response(cls, client_response_bytes: bytes) -> bytes:
        if len(client_response_bytes) < cls.client_response_header_len:
            raise ValueError(
                "client response must be at least %d bytes, got %d"
                % (cls.client_response_header_len, len(client_response_bytes))
            )
        app_data1 = client_response_bytes[cls.client_response_header_len:]
        if cls.get_client_response_with(app_data1) != client_response_bytes:
            raise ValueError("client response does not match the template layout")
        return app_data1


class ServerHelloMaker:
    tls_sh_template_str = "160303007a0200007603035e39ed63ad58140fbd12af1c6a37c879299a39461b308d63cb1dae291c5b69702057d2a640c5ca53fed0f24491baaf96347f12db603fd1babe6bc3ad0b6fbde406130200002e002b0002030400330024001d0020d934ed49a1619be820856c4986e865c5b0e4eb188ebd30193271e8171152eb4e"
    tls_sh_template = bytes.fromhex(tls_sh_template_str)
    static1 = tls_sh_template[:11]
    static2 = b"\x20"
    static3 = tls_sh_template[76:95]
    tls_change_cipher = b"\x14\x03\x03\x00\x01\x01"
    tls_app_data_header = b"\x17\x03\x03"
    # static1 (11) + rnd (32) + static2 (1) + sess_id (32) + static3 (19)
    # + key_share (32) + change_cipher (6) + app_data_header (3) + length (2)
    header_len = 138

    @classmethod
    def get_server_hello_with(cls, rnd: bytes, sess_id: bytes, key_share: bytes, app_data1: bytes) -> bytes:
        return b"".join((
            cls.static1, rnd, cls.static2, sess_id, cls.static3, key_share,
            cls.tls_change_cipher, cls.tls_app_data_header,
            struct.pack("!H", len(app_data1)), app_data1,
        ))

    @classmethod
    def parse_server_hello(cls, server_hello_bytes: bytes):
        if len(server_hello_bytes) < cls.header_len:
            raise ValueError(
                "server hello must be at least %d bytes, got %d"
                % (cls.header_len, len(server_hello_bytes))
            )
        rnd = server_hello_bytes[11:43]
        sess_id = server_hello_bytes[44:76]
        key_share = server_hello_bytes[95:127]
        app_data1 = server_hello_bytes[cls.header_len:]
        if cls.get_server_hello_with(rnd, sess_id, key_share, app_data1) != server_hello_bytes:
            raise ValueError("server hello does not match the template layout")
        return rnd, sess_id, key_share, app_data1
