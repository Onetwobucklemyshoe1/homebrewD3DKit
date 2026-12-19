-- xframe.lua -- is the title drawing at all?
--
-- The hook counters on the queue table stayed at execute=1, so before concluding anything about the
-- render path, measure the frame rate the engine itself delivers. Wrapping love.draw costs nothing
-- and cannot crash anything; every 120 draws it pushes a line over TCP.
local ffi = require("ffi")
pcall(ffi.cdef, "void* GetModuleHandleA(const char*);")
pcall(ffi.cdef, "void* GetProcAddress(void*,const char*);")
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

if _G.__xtframe_wrapped then
	push("frame.txt", "already wrapped; draws=" .. tostring(_G.__xtframe_count) .. "\n")
	return "already"
end

_G.__xtframe_wrapped = true
_G.__xtframe_count = 0
_G.__xtframe_last_tick = tonumber(k32.GetTickCount())
_G.__xtframe_last_count = 0

local prev = love.draw
love.draw = function()
	_G.__xtframe_count = _G.__xtframe_count + 1
	if prev then
		prev()
	end
	if _G.__xtframe_count % 120 == 0 then
		local now = tonumber(k32.GetTickCount())
		local dt = now - _G.__xtframe_last_tick
		local dc = _G.__xtframe_count - _G.__xtframe_last_count
		_G.__xtframe_last_tick = now
		_G.__xtframe_last_count = _G.__xtframe_count
		local fps = dt > 0 and (dc * 1000.0 / dt) or 0
		push("frame.txt", string.format("draws=%d dt=%d fps=%.2f state=%s\n",
			_G.__xtframe_count, dt, fps, tostring(_G.G and _G.G.STATE)))
	end
end

push("frame.txt", "wrapped; waiting for 120 draws\n")
return "wrapped"
