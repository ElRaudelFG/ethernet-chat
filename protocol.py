"""EtherChat protocol definition (owner: Person A).

Frame layout (all numbers big-endian / network byte order):

    Ethernet II header (14 bytes): dst MAC, src MAC, EtherType 0x88B5
    EtherChat header   (22 bytes):
        Version   1 byte   always 1
        Type      1 byte   1 CHAT, 2 ACK, 3 HELLO, 4 BYE
        Sequence  2 bytes  message number; an ACK repeats it
        Nickname 16 bytes  UTF-8, zero-padded
        Length    2 bytes  number of message bytes that follow
    Message      0-1400 bytes, UTF-8

Length matters because Ethernet pads short frames to 60 bytes; the receiver
uses it to cut the padding off.
"""

from scapy.all import Ether, Packet, bind_layers
from scapy.fields import ByteEnumField, ByteField, ShortField, StrFixedLenField, FieldLenField, StrLenField

ETHERTYPE_ETHERCHAT = 0x88B5      # IEEE Local Experimental EtherType 1
PROTOCOL_VERSION = 1
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
NICK_LEN = 16
MAX_MSG_LEN = 1400

CHAT, ACK, HELLO, BYE = 1, 2, 3, 4
MSG_TYPES = {CHAT: "CHAT", ACK: "ACK", HELLO: "HELLO", BYE: "BYE"}


class EtherChat(Packet):
    name = "EtherChat"
    fields_desc = [
        ByteField("version", PROTOCOL_VERSION),
        ByteEnumField("type", CHAT, MSG_TYPES),
        ShortField("seq", 0),
        StrFixedLenField("nick", b"", length=NICK_LEN),   # Scapy zero-pads to 16
        FieldLenField("length", None, length_of="msg", fmt="!H"),
        StrLenField("msg", b"", length_from=lambda pkt: pkt.length),
    ]

    def extract_padding(self, s):
        # Anything after the message is Ethernet padding, not ours.
        return b"", s


# One line that teaches Scapy to build and auto-decode our frames.
bind_layers(Ether, EtherChat, type=ETHERTYPE_ETHERCHAT)


def nick_bytes(nick: str) -> bytes:
    """Encode a nickname to at most 16 UTF-8 bytes."""
    return nick.encode("utf-8")[:NICK_LEN]


def nick_str(raw: bytes) -> str:
    """Decode a zero-padded nickname field back to text."""
    return raw.rstrip(b"\x00").decode("utf-8", errors="replace")


def build_frame(src_mac: str, dst_mac: str, msg_type: int, seq: int,
                nick: str, text: str = "") -> Ether:
    """Build a complete EtherChat frame ready for sendp()."""
    payload = text.encode("utf-8")
    if len(payload) > MAX_MSG_LEN:
        raise ValueError(f"message is {len(payload)} bytes, max is {MAX_MSG_LEN}")
    return (Ether(src=src_mac, dst=dst_mac, type=ETHERTYPE_ETHERCHAT) /
            EtherChat(type=msg_type, seq=seq & 0xFFFF, nick=nick_bytes(nick), msg=payload))


if __name__ == "__main__":
    # Quick self-test: python3 protocol.py (no sudo needed)
    f = build_frame("08:00:27:00:00:01", BROADCAST_MAC, CHAT, 7, "Alice", "hello")
    raw = bytes(f)
    assert len(raw) == 14 + 22 + 5, len(raw)
    back = Ether(raw + b"\x00" * 20)   # simulate Ethernet padding
    ec = back[EtherChat]
    assert ec.seq == 7 and nick_str(ec.nick) == "Alice" and ec.msg == b"hello"
    back.show()
    print("protocol.py self-test passed")
