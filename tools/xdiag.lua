-- xdiag.lua -- why is nothing drawing?
--
-- love.draw was wrapped and never called, while love.update (which polls the shell) runs. In LÖVE's
-- run loop the draw+present block is gated on love.graphics.isActive(), so that is the first thing to
-- read. Everything is a read: no state is changed here.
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

local NL = string.char(10)
local out = {}
local function note(fmt, ...)
	out[#out + 1] = string.format(fmt, ...)
end

local ok, err = pcall(function()
	note("os=%s", tostring(love._os))
	note("graphics.isActive=%s", tostring(love.graphics.isActive and love.graphics.isActive()))
	note("window.isVisible=%s", tostring(love.window and love.window.isVisible and love.window.isVisible()))
	note("window.isActive=%s", tostring(love.window and love.window.isActive and love.window.isActive()))
	note("window.hasFocus=%s", tostring(love.window and love.window.hasFocus and love.window.hasFocus()))
	note("timer.getFPS=%s", tostring(love.timer and love.timer.getFPS and love.timer.getFPS()))
	note("draw_wrapped=%s draws=%s", tostring(_G.__xtframe_wrapped), tostring(_G.__xtframe_count))
	note("G.STATE=%s", tostring(_G.G and _G.G.STATE))

	local pe = _G.PELOADER
	if pe and _G.__xhook_handle then
		local e, p = ffi.new("uint64_t[1]"), ffi.new("uint64_t[1]")
		local rc = pe.call(_G.__xhook_handle, "XHookCounters", "int", {"uint64_t*", "uint64_t*"}, e, p)
		note("XHookCounters rc=%s execute=%s present=%s", tostring(rc), tostring(e[0]), tostring(p[0]))
	end
end)

if not ok then
	note("ERROR: " .. tostring(err))
end

local text = table.concat(out, NL) .. NL
push("diag.txt", text)
return text
