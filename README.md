# EtherChat

A tiny text chat that runs directly on **raw Ethernet frames** (Layer 2): no IP,
no TCP/UDP, no ports. Hosts are identified only by MAC address. Built with
Python 3 and [Scapy](https://scapy.net/), using the IEEE local experimental
EtherType **0x88B5**.

See [`docs/report.pdf`](docs/report.pdf) for the full write-up.

## Repository layout

| Path | What it is | Owner |
|------|------------|-------|
| `protocol.py` | EtherChat header as a Scapy `Packet` + `build_frame()` | Person A |
| `ethchat.py` | The chat program (sniffer thread + input loop) | A: sending, B: receiving |
| `wireshark/ethchat.lua` | Optional Wireshark dissector | Person B |
| `captures/` | `sample.pcap` from the demo | Person B |
| `docs/` | Report and screenshots | Both |

## Frame format

After the 14-byte Ethernet II header (dst MAC, src MAC, EtherType `0x88B5`):

| Field | Bytes | Notes |
|-------|-------|-------|
| Version | 1 | Always `1` |
| Type | 1 | `1` CHAT, `2` ACK, `3` HELLO, `4` BYE |
| Sequence | 2 | ACK repeats the CHAT's sequence |
| Nickname | 16 | UTF-8, zero-padded |
| Length | 2 | Number of message bytes |
| Message | 0 to 1400 | UTF-8 text |

All numbers are big-endian. `Length` lets the receiver ignore Ethernet's
minimum-frame padding.

## Lab setup (two Ubuntu VMs in VirtualBox)

1. On both VMs: **Settings > Network > Adapter 2** > Enable, *Attached to:
   Internal Network*, name `chatnet`, *Promiscuous Mode: Allow VMs*. Keep Adapter 1
   on NAT for downloading packages.
2. Inside each VM, bring the chat interface up with **no IP**:
   ```bash
   sudo ip link set enp0s8 up
   ip -br link        # note your MAC address
   ```
3. Install Scapy:
   ```bash
   sudo apt install python3-scapy     # or: pip install -r requirements.txt
   ```

## Running

```bash
python3 protocol.py                         # self-test, no sudo needed
sudo python3 ethchat.py -i enp0s8 -n Alice   # broadcast mode
sudo python3 ethchat.py -i enp0s8 -n Bob --to 08:00:27:xx:xx:xx   # unicast mode
```

`sudo` is needed because sending and sniffing raw frames uses raw sockets.

### Commands

| Command | Action |
|---------|--------|
| `/to <MAC>` | Send to one host (unicast, receiver replies with an ACK and you see the RTT) |
| `/all` | Send to everyone (broadcast `ff:ff:ff:ff:ff:ff`) |
| `/peers` | List hosts you have heard from |
| `/help` | Show help |
| `/quit` | Broadcast BYE and exit |

## Protocol flow

1. On start, each peer broadcasts **HELLO**; peers print "joined" and reply with a unicast HELLO.
2. A broadcast **CHAT** reaches every VM on `chatnet`.
3. A unicast **CHAT** is answered with an **ACK** carrying the same sequence number; the sender prints the round-trip time.
4. On `/quit`, the peer broadcasts **BYE** and others drop it from their peer list.

## Wireshark

Filter with `eth.type == 0x88b5`. For named fields, copy
`wireshark/ethchat.lua` into your personal Lua plugins folder
(Help > About Wireshark > Folders), restart, and filter with `etherchat`.

## Status / TODO

- [x] Protocol header (`protocol.py`)
- [x] Sending side: commands, HELLO, BYE (Person A)
- [ ] Receiving side: decode, ACK, peer list, RTT print (Person B)
- [ ] VM setup and screenshots (Person A)
- [ ] Wireshark dissector message field (Person B)
- [ ] `captures/sample.pcap` from the demo
