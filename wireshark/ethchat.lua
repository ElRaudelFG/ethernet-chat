-- EtherChat dissector for Wireshark (owner: Person B)
-- Install: copy to ~/.local/lib/wireshark/plugins/ (or Help > About > Folders >
-- Personal Lua Plugins), restart Wireshark, filter with: etherchat

local p = Proto("etherchat", "EtherChat")

local types = { [1] = "CHAT", [2] = "ACK", [3] = "HELLO", [4] = "BYE" }

local f_version = ProtoField.uint8("etherchat.version", "Version", base.DEC)
local f_type    = ProtoField.uint8("etherchat.type", "Type", base.DEC, types)
local f_seq     = ProtoField.uint16("etherchat.seq", "Sequence", base.DEC)
local f_nick    = ProtoField.string("etherchat.nick", "Nickname")
local f_len     = ProtoField.uint16("etherchat.length", "Length", base.DEC)
local f_msg     = ProtoField.string("etherchat.msg", "Message")

p.fields = { f_version, f_type, f_seq, f_nick, f_len, f_msg }

function p.dissector(buf, pinfo, tree)
    if buf:len() < 22 then return end
    pinfo.cols.protocol = "EtherChat"
    local t = tree:add(p, buf(0, 22))
    t:add(f_version, buf(0, 1))
    t:add(f_type, buf(1, 1))
    t:add(f_seq, buf(2, 2))
    t:add(f_nick, buf(4, 16))
    t:add(f_len, buf(20, 2))
    -- TODO(Person B): add the message using the Length field so the Ethernet
    --                 padding is not shown as text, e.g.
    --   local n = buf(20, 2):uint()
    --   t:add(f_msg, buf(22, n))
    -- TODO(Person B): set pinfo.cols.info to something like "CHAT seq=3 Alice: hi"
end

DissectorTable.get("ethertype"):add(0x88B5, p)
