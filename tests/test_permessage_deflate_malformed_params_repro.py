"""
Regression test: Malformed permessage-deflate extension parameters in either
an untrusted client's Sec-WebSocket-Extensions offer or an untrusted server's
101 Switching Protocols response must not crash with uncaught ValueError /
IndexError.
"""
import base64
import hashlib

import pytest

from wsproto import ConnectionType, WSConnection
from wsproto.events import AcceptConnection, Request
from wsproto.extensions import PerMessageDeflate
from wsproto.utilities import RemoteProtocolError


@pytest.mark.parametrize(
    "offer",
    [
        b"permessage-deflate; client_max_window_bits=abc",
        b"permessage-deflate; server_max_window_bits=xyz",
        b"permessage-deflate; client_max_window_bits=",
    ],
)
def test_server_declines_malformed_deflate_offer_without_crashing(offer: bytes) -> None:
    server = WSConnection(ConnectionType.SERVER)
    server.receive_data(
        b"GET /ws HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        b"Sec-WebSocket-Version: 13\r\n"
        b"Sec-WebSocket-Extensions: " + offer + b"\r\n\r\n"
    )
    assert isinstance(list(server.events())[0], Request)
    ext = PerMessageDeflate()
    response = server.send(AcceptConnection(extensions=[ext]))
    assert not ext.enabled()
    assert b"Sec-WebSocket-Extensions" not in response


@pytest.mark.parametrize(
    "accepted_ext",
    [
        b"permessage-deflate; client_max_window_bits",
        b"permessage-deflate; client_max_window_bits=abc",
        b"permessage-deflate; server_max_window_bits",
        b"permessage-deflate; server_max_window_bits=99",
    ],
)
def test_client_raises_remote_protocol_error_on_malformed_deflate_response(
    accepted_ext: bytes,
) -> None:
    client = WSConnection(ConnectionType.CLIENT)
    req = client.send(
        Request(host="example.com", target="/ws", extensions=[PerMessageDeflate()])
    )
    key = b""
    for line in req.split(b"\r\n"):
        if line.lower().startswith(b"sec-websocket-key:"):
            key = line.split(b":", 1)[1].strip()
    accept_token = base64.b64encode(
        hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
    )
    response = (
        b"HTTP/1.1 101 Switching Protocols\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Accept: " + accept_token + b"\r\n"
        b"Sec-WebSocket-Extensions: " + accepted_ext + b"\r\n\r\n"
    )
    with pytest.raises(RemoteProtocolError):
        client.receive_data(response)
