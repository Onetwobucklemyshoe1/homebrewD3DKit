-- xrun.lua -- console-side action script, pulled over TCP and run by the shell.
--
-- v5: pull xhook.dll, map it, start its counting thread. Nothing is drawn and nothing is presented;
-- the module only watches the title's own queue table, so the counters say whether the frame path
-- this design depends on is real.
local ffi = require("ffi")
pcall(ffi.cdef, "void* GetModuleHandleA(const char*);")
pcall(ffi.cdef, "void* GetProcAddress(void*,const char*);")

local k32 = ffi.load("kernel32")

local function fn(name, sig)
	local h = k32.GetModuleHandleA("ws2_32.dll")
	return ffi.cast(sig, k32.GetProcAddress(h, name))
end

local ws = fn("WSAStartup", "int(*)(uint16_t,void*)")
local wb = ffi.new("uint8_t[400]")
ws(0x0202, wb)

local sk = fn("socket", "uintptr_t(*)(int,int,int)")
local cn = fn("connect", "int(*)(uintptr_t,const void*,int)")
local sd = fn("send", "uintptr_t(*)(uintptr_t,const char*,int,int)")
local rv = fn("recv", "int(*)(uintptr_t,char*,int,int)")
local cl = fn("closesocket", "int(*)(uintptr_t)")

local HOST = {10, 168, 168, 15}
local PORT = 9009

local function dial()
	local sa = ffi.new("uint8_t[16]")
	sa[0] = 2
	sa[2] = math.floor(PORT / 256)
	sa[3] = PORT % 256
	for i = 1, 4 do sa[3 + i] = HOST[i] end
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
	if text and #text > 0 then
		sd(s, text, #text, 0)
	end
	cl(s)
	return true
end

local function pull(name, local_path, limit)
	local s = dial()
	if not s then
		return nil, "connect failed"
	end
	local msg = "PULL " .. name .. "\n"
	sd(s, msg, #msg, 0)
	local parts = {}
	local cb = ffi.new("char[65536]")
	local total = 0
	limit = limit or (8 * 1024 * 1024)
	while total < limit do
		local n = rv(s, cb, 65536, 0)
		if n <= 0 then
			break
		end
		parts[#parts + 1] = ffi.string(cb, n)
		total = total + n
	end
	local f = io.open(local_path, "wb")
	if not f then
		cl(s)
		return nil, "cannot open " .. local_path
	end
	f:write(table.concat(parts))
	f:close()
	local st = "PULLOK " .. total .. "\n"
	sd(s, st, #st, 0)
	cl(s)
	return total
end

local out = {}
local function note(fmt, ...)
	out[#out + 1] = string.format(fmt, ...)
end

local NL = string.char(10)

local ok, err = xpcall(function()
	push("xrun_start.txt", "xrun v5 tick=" .. tostring(k32.GetTickCount()) .. NL)

	local n, why = pull("xhook.dll", "R:\\xhook.dll")
	note("pull xhook.dll -> %s %s", tostring(n), tostring(why))

	local pe = _G.PELOADER
	if pe == nil then
		local loader = loadfile("T:\\hb\\kyty\\pehost.lua")
		note("loadfile pehost -> %s", tostring(loader))
		if loader then
			local ok2, mod = pcall(loader)
			if ok2 then
				pe = mod
				_G.PELOADER = mod
			else
				note("pehost() failed: %s", tostring(mod))
			end
		end
	end

	if not pe then
		note("no peloader")
		return
	end

	local h, herr = pe.load("R:\\xhook.dll", { log = "R:\\xhook_map.log" })
	note("load -> %s err=%s", tostring(h), tostring(herr))
	if h then
		local rc, cerr = pe.call(h, "XHookStart", "int", {})
		note("XHookStart -> rc=%s err=%s", tostring(rc), tostring(cerr))
	end
end, function(e)
	return tostring(e) .. NL .. debug.traceback("", 2)
end)

if not ok then
	note("ERROR: " .. tostring(err))
end

local text = table.concat(out, NL) .. NL
push("xrun.txt", text)
return ok and "xrun done" or "xrun error"
