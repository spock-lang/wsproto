"""
Regression test: RFC 6455 Section 5.4 allows control frames (e.g. Ping/Pong)
to be interleaved in the middle of a fragmented message. With permessage-deflate
(RFC 7692), an interleaved control frame must not clobber the ongoing message's
compression state (_inbound_compressed), otherwise subsequent continuation
frames are delivered uncompressed (silent binary corruption) or fail UTF-8
decoding / corrupt the zlib context.
"""
from wsproto import ConnectionType, WSConnection
from wsproto.events import (
    AcceptConnection,
    BytesMessage,
    Ping,
    Pong,
    Request,
    TextMessage,
)
from wsproto.extensions import PerMessageDeflate


def _handshake(
    client_no_context_takeover: bool = False,
    server_no_context_takeover: bool = False,
) -> tuple[WSConnection, WSConnection]:
    client = WSConnection(ConnectionType.CLIENT)
    server = WSConnection(ConnectionType.SERVER)
    c_ext = PerMessageDeflate(
        client_no_context_takeover=client_no_context_takeover,
        server_no_context_takeover=server_no_context_takeover,
    )
    s_ext = PerMessageDeflate(
        client_no_context_takeover=client_no_context_takeover,
        server_no_context_takeover=server_no_context_takeover,
    )
    server.receive_data(
        client.send(Request(host="example.com", target="/ws", extensions=[c_ext]))
    )
    assert isinstance(list(server.events())[0], Request)
    client.receive_data(server.send(AcceptConnection(extensions=[s_ext])))
    assert isinstance(list(client.events())[0], AcceptConnection)
    return client, server


def test_interleaved_ping_during_fragmented_compressed_binary_message() -> None:
    client, server = _handshake()
    wire = b""
    wire += client.send(BytesMessage(data=b"hello ", message_finished=False))
    wire += client.send(Ping(payload=b"hb"))
    wire += client.send(BytesMessage(data=b"world", message_finished=True))

    server.receive_data(wire)
    events = list(server.events())
    received_bytes = b"".join(e.data for e in events if isinstance(e, BytesMessage))
    pings = [e for e in events if isinstance(e, Ping)]
    assert pings == [Ping(payload=b"hb")]
    assert received_bytes == b"hello world"


def test_interleaved_pong_during_fragmented_compressed_text_message_and_followup() -> None:
    client, server = _handshake()
    wire = b""
    # Control frame before any message must also not poison compression state
    wire += client.send(Pong(payload=b"pre"))
    wire += client.send(TextMessage(data="héllo ", message_finished=False))
    wire += client.send(Ping(payload=b"mid"))
    wire += client.send(TextMessage(data="wörld", message_finished=True))
    # Subsequent message must also decompress cleanly (context takeover intact)
    wire += client.send(TextMessage(data="after", message_finished=True))

    server.receive_data(wire)
    events = list(server.events())
    msgs = []
    buf = []
    for e in events:
        if isinstance(e, TextMessage):
            buf.append(e.data)
            if e.message_finished:
                msgs.append("".join(buf))
                buf = []
    assert msgs == ["héllo wörld", "after"]
