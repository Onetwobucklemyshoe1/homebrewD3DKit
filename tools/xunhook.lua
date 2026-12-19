-- xunhook.lua -- put the queue table back the way it was.
--
-- The counter module only ever patched two slots of the shared class table, and both originals are
-- known by RVA (0x22060 ExecuteCommandLists, 0x6c3d0 PresentX). Restoring them is the same operation
-- the module's own stop path would do, and it leaves the title exactly as it started.
local ffi = require("ffi")
pcall(ffi.cdef, "void* GetModuleHandleA(const char*);")
pcall(ffi.cdef, "void* GetProcAddress(void*,const char*);")
pcall(ffi.cdef, "int VirtualProtect(void*, uintptr_t, uint32_t, uint32_t*);")
local k32 = ffi.load("kernel32")

local function ws_fn(name, sig)
	local h = k32.GetModuleHandleA("ws2_32.dll")
	return ffi.cast(sig, k32.GetProcAddress(h, name))
end

local ws = ws_fn("WSAStartup", "int(*)(uint16_t,void*)")
local wb = ffi.new("uint8_t[400]")
ws(0x0202, wb)
local sk = ws_fn("socket", "uintptr_t(*)(int,int,int)")
local cn = ws_fn("connect", "int(*)(uintptr_t,const void*,int)")
local sd = ws_fn("send", "uintptr_t(*)(uintptr_t,const char*,int,int)")
local cl = ws_fn("closesocket", "int(*)(uintptr_t)")

local function push(name, text)
	local sa = ffi.new("uint8_t[16]")
	sa[0], sa[2], sa[3] = 2, 35, 49
	sa[4], sa[5], sa[6], sa[7] = 10, 168, 168, 15
	local s = sk(2, 1, 0)
	if cn(s, sa, 16) ~= 0 then
		return false
	end
	local hdr = "PUSH " .. name .. "\n"
	sd(s, hdr, #hdr, 0)
	if text and #text > 0 then
		sd(s, text, #text, 0)
	end
	cl(s)
	return true
end

local NL = string.char(10)
local out = {}
local function note(fmt, ...)
	out[#out + 1] = string.format(fmt, ...)
end

local base = tonumber(ffi.cast("uintptr_t", k32.GetModuleHandleA("xgs12.dll")))
note("xgs12 base=0x%x", base)
local tbl = base + 0x95990

local function restore(slot, rva)
	local addr = tbl + slot * 8
	local old = ffi.new("uint32_t[1]")
	if k32.VirtualProtect(ffi.cast("void*", addr), 8, 4, old) == 0 then
		note("slot %d: VirtualProtect failed", slot)
		return
	end
	local before = tonumber(ffi.cast("uint64_t*", addr)[0])
	ffi.cast("uint64_t*", addr)[0] = ffi.cast("uint64_t", base + rva)
	k32.VirtualProtect(ffi.cast("void*", addr), 8, old[0], ffi.new("uint32_t[1]"))
	note("slot %d: 0x%x -> 0x%x", slot, before, base + rva)
end

restore(10, 0x22060)
restore(30, 0x6c3d0)

local text = table.concat(out, NL) .. NL
push("unhook.txt", text)
return text
