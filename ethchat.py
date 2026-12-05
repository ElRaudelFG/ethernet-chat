#!/usr/bin/env python3
"""EtherChat: text chat over raw Ethernet frames (EtherType 0x88B5).

Usage:
    sudo python3 ethchat.py -i enp0s8 -n Alice [--to 08:00:27:xx:xx:xx]

Ownership:
    Person A: sending side (input loop, commands, HELLO/CHAT/BYE, RTT on ACK)
    Person B: receiving side (AsyncSniffer, decoding, replies, peer list)
"""

import argparse
import re
import threading
import time

from scapy.all import AsyncSniffer, Ether, get_if_hwaddr, sendp

from protocol import (ACK, BROADCAST_MAC, BYE, CHAT, HELLO, MAX_MSG_LEN,
                      ETHERTYPE_ETHERCHAT, EtherChat, build_frame, nick_str)

HELP = """Commands:
  /to <MAC>   send to one host (unicast, gets an ACK)
  /all        send to everyone (broadcast)
  /peers      list hosts we have heard from
  /help       show this help
  /quit       say BYE and exit"""

# Six pairs of hex digits separated by ":" (e.g. 08:00:27:ab:cd:ef).
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def is_valid_mac(mac: str) -> bool:
    """True if mac looks like aa:bb:cc:dd:ee:ff (case-insensitive)."""
    return bool(MAC_RE.match(mac.lower()))


class ChatState:
    """Shared state between the sniffer thread and the input loop."""

    def __init__(self, iface, nick, dest):
        self.iface = iface
        self.nick = nick
        self.my_mac = get_if_hwaddr(iface).lower()
        self.dest = dest or BROADCAST_MAC
        self.seq = 0
        self.peers = {}        # mac -> nickname
        self.pending = {}      # seq -> send time, for RTT on ACK
        self.lock = threading.Lock()

    def next_seq(self):
        with self.lock:
            self.seq = (self.seq + 1) & 0xFFFF
            return self.seq

    def send(self, dst, msg_type, seq, text=""):
        sendp(build_frame(self.my_mac, dst, msg_type, seq, self.nick, text),
              iface=self.iface, verbose=False)


# --------------------------------------------------------------------------
# Receiving side (Person B)
# --------------------------------------------------------------------------

def handle_frame(state: ChatState, pkt):
    """Called by AsyncSniffer for every EtherChat frame."""
    if EtherChat not in pkt:
        return
    src = pkt[Ether].src.lower()
    if src == state.my_mac:
        return  # ignore our own frames
    ec = pkt[EtherChat]
    nick = nick_str(ec.nick)

    # TODO(Person B): check ec.version == 1, otherwise ignore the frame.
    # TODO(Person B): HELLO -> print "<nick> joined", add to state.peers,
    #                 and reply with a unicast HELLO (but don't reply to a reply
    #                 forever: only answer if the peer was new).
    # TODO(Person B): CHAT  -> print "[nick] text" (decode ec.msg as UTF-8).
    #                 If pkt[Ether].dst == state.my_mac (unicast), send an ACK
    #                 back to src with the same ec.seq.
    # TODO(Person B): ACK   -> look up state.pending[ec.seq], print a delivered
    #                 mark and the round-trip time in ms, then remove it.
    # TODO(Person B): BYE   -> print "<nick> left" and remove from state.peers.
    print(f"\n[debug] {ec.sprintf('%type%')} seq={ec.seq} from {nick} ({src})")


def start_sniffer(state: ChatState) -> AsyncSniffer:
    # TODO(Person B): confirm the BPF filter works on the VMs; if not, drop the
    #                 filter and rely on the EtherChat check in handle_frame.
    sniffer = AsyncSniffer(
        iface=state.iface,
        filter=f"ether proto {ETHERTYPE_ETHERCHAT:#06x}",
        prn=lambda p: handle_frame(state, p),
        store=False,
    )
    sniffer.start()
    return sniffer


# --------------------------------------------------------------------------
# Sending side (Person A)
# --------------------------------------------------------------------------

def input_loop(state: ChatState):
    print(HELP)
    while True:
        try:
            line = input(f"{state.nick} -> {state.dest}> ").strip()
        except (EOFError, KeyboardInterrupt):
            line = "/quit"
        if not line:
            continue

        if line.startswith("/"):
            cmd, _, arg = line.partition(" ")
            if cmd == "/quit":
                return
            elif cmd == "/help":
                print(HELP)
            elif cmd == "/to":
                mac = arg.strip().lower()
                if not is_valid_mac(mac):
                    print("Usage: /to <MAC>, e.g. /to 08:00:27:ab:cd:ef")
                elif mac == state.my_mac:
                    print("That's your own MAC, pick another host (see /peers)")
                else:
                    state.dest = mac
                    print(f"Now sending unicast to {mac}")
            elif cmd == "/all":
                state.dest = BROADCAST_MAC
                print(f"Now sending broadcast to {BROADCAST_MAC}")
            elif cmd == "/peers":
                with state.lock:
                    peers = dict(state.peers)   # copy: the sniffer thread edits it
                if not peers:
                    print("No peers yet (they show up when they send HELLO)")
                else:
                    print("Peers:")
                    for mac, nick in sorted(peers.items()):
                        print(f"  {mac}  {nick}")
            else:
                print("Unknown command, try /help")
            continue

        size = len(line.encode("utf-8"))   # count bytes, not characters
        if size > MAX_MSG_LEN:
            print(f"Message too long: {size} bytes, max is {MAX_MSG_LEN}. Not sent.")
            continue
        seq = state.next_seq()
        if state.dest != BROADCAST_MAC:
            state.pending[seq] = time.time()   # ACK handler uses this for RTT
        state.send(state.dest, CHAT, seq, line)


def main():
    ap = argparse.ArgumentParser(description="EtherChat: Layer 2 chat over raw Ethernet")
    ap.add_argument("-i", "--iface", required=True, help="chat interface, e.g. enp0s8")
    ap.add_argument("-n", "--nick", required=True, help="your nickname (max 16 bytes)")
    ap.add_argument("--to", help="start in unicast mode to this MAC")
    args = ap.parse_args()
    if args.to and not is_valid_mac(args.to):
        ap.error(f"--to {args.to!r} is not a MAC like 08:00:27:ab:cd:ef")
    if args.to:
        args.to = args.to.lower()

    state = ChatState(args.iface, args.nick, args.to)
    print(f"EtherChat on {state.iface} as {state.nick} ({state.my_mac})")

    sniffer = start_sniffer(state)
    time.sleep(0.2)  # let the sniffer start before we say HELLO
    state.send(BROADCAST_MAC, HELLO, state.next_seq())   # announce ourselves
    try:
        input_loop(state)
    finally:
        try:
            state.send(BROADCAST_MAC, BYE, state.next_seq())   # tell peers we left
        except Exception as e:
            print(f"Could not send BYE: {e}")
        sniffer.stop()
        print("Bye!")


if __name__ == "__main__":
    main()
