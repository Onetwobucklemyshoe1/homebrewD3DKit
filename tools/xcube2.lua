-- xload2.lua -- pull xcube2.dll, map it, start its watcher thread.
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
local rv = ws_fn("recv", "int(*)(uintptr_t,char*,int,int)")
local cl = ws_fn("closesocket", "int(*)(uintptr_t)")

local function dial()
	local sa = ffi.new("uint8_t[16]")
	sa[0], sa[2], sa[3] = 2, 35, 49
	sa[4], sa[5], sa[6], sa[7] = 10, 168, 168, 15
	local s = sk(2, 1, 0)
	if cn(s, sa, 16) ~= 0 then
		return nil
	end
	return s
end

local function push(name, text)
	local s = dial()
	if not s then
		return false
	end
	local hdr = "PUSH " .. name .. "\n"
	sd(s, hdr, #hdr, 0)
	sd(s, text, #text, 0)
	cl(s)
	return true
end

local function pull(name, path, limit)
	local s = dial()
	if not s then
		return nil, "connect failed"
	end
	local msg = "PULL " .. name .. "\n"
	sd(s, msg, #msg, 0)
	local parts, cb, total = {}, ffi.new("char[65536]"), 0
	limit = limit or 1048576
	while total < limit do
		local n = rv(s, cb, 65536, 0)
		if n <= 0 then
			break
		end
		parts[#parts + 1] = ffi.string(cb, n)
		total = total + n
	end
	local f = io.open(path, "wb")
	if f then
		f:write(table.concat(parts))
		f:close()
	else
		cl(s)
		return nil, "cannot open " .. path
	end
	local st = "PULLOK " .. total .. "\n"
	sd(s, st, #st, 0)
	cl(s)
	return total
end

local NL = string.char(10)
local out = {}
local function note(fmt, ...)
	out[#out + 1] = string.format(fmt, ...)
end

local ok, err = pcall(function()
	local n, why = pull("xcube2.dll", "R:\\xcube2.dll")
	note("pull -> %s %s", tostring(n), tostring(why))
	local pe = _G.PELOADER or loadfile("T:\\hb\\kyty\\pehost.lua")()
	_G.PELOADER = pe
	if not pe then
		note("no peloader")
		return
	end
	local h, herr = pe.load("R:\\xcube2.dll", { log = "R:\\xcube2_map.log" })
	note("load -> %s err=%s", tostring(h), tostring(herr))
	if h then
		local rc, cerr = pe.call(h, "XCubeStart", "int", {})
		note("XCubeStart -> rc=%s err=%s", tostring(rc), tostring(cerr))
	end
end)

if not ok then
	note("ERROR: " .. tostring(err))
end
push("cube2.txt", table.concat(out, NL) .. NL)
return "ok"
