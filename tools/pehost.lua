-- pehost.lua -- a hand PE32+ mapper for the GameOS title.
--
-- Maps a PE32+ image (EXE or DLL) without the Windows loader: headers, sections, base relocations,
-- import binding, then an optional thread at the entry point. Nothing here touches the PEB -- on
-- GameOS a PEB walk resets the VM (measured, twice), so every module lookup goes through
-- GetModuleHandleA/LoadLibraryA instead.
--
--   local pe = dofile("R:\\pehost.lua")
--   local h, err = pe.load("R:\\xcube.exe", { log = "R:\\xcube_map.log", run = true })
--   pe.call(h, "XCubeStop", "int", {})
--
-- The image is allocated PAGE_EXECUTE_READWRITE and left that way: an injected module patches
-- tables in its own .data at run time, and per-section protection would only get in the way.

local M = {}

local ffi = require("ffi")

local function cdef(s) pcall(ffi.cdef, s) end
cdef [[
typedef unsigned long       DWORD;
typedef int                 BOOL;
typedef void*               HANDLE;
typedef unsigned long long  SIZE_T;
void*  VirtualAlloc(void* addr, SIZE_T size, DWORD type, DWORD protect);
BOOL   VirtualFree(void* addr, SIZE_T size, DWORD type);
BOOL   VirtualProtect(void* addr, SIZE_T size, DWORD newprot, DWORD* oldprot);
void*  LoadLibraryA(const char* name);
void*  GetModuleHandleA(const char* name);
void*  GetProcAddress(void* module, const char* name);
BOOL   FlushInstructionCache(HANDLE process, const void* addr, SIZE_T size);
HANDLE GetCurrentProcess(void);
HANDLE CreateThread(void* attrs, SIZE_T stack, void* start, void* param, DWORD flags, DWORD* id);
DWORD  WaitForSingleObject(HANDLE handle, DWORD ms);
BOOL   CloseHandle(HANDLE handle);
void   Sleep(DWORD ms);
]]

local k32 = ffi.load("kernel32")

local MEM_COMMIT  = 0x1000
local MEM_RESERVE = 0x2000
local PAGE_EXECUTE_READWRITE = 0x40

-- little-endian readers over a byte pointer ------------------------------------------------

local function rd16(b, o) return b[o] + b[o + 1] * 256 end
local function rd32(b, o)
	return b[o] + b[o + 1] * 256 + b[o + 2] * 65536 + b[o + 3] * 16777216
end
local function rd64(b, o) return rd32(b, o) + rd32(b, o + 4) * 4294967296 end

local function wr64(b, o, v)
	b[o]     = v % 256;            v = math.floor(v / 256)
	b[o + 1] = v % 256;            v = math.floor(v / 256)
	b[o + 2] = v % 256;            v = math.floor(v / 256)
	b[o + 3] = v % 256;            v = math.floor(v / 256)
	b[o + 4] = v % 256;            v = math.floor(v / 256)
	b[o + 5] = v % 256;            v = math.floor(v / 256)
	b[o + 6] = v % 256;            v = math.floor(v / 256)
	b[o + 7] = v % 256
end

local function cstr(b, o, hi)
	local out = {}
	local limit = (hi ~= nil and hi < o + 512) and hi or (o + 512)
	local i = o
	while i < limit and b[i] ~= 0 do
		out[#out + 1] = string.char(b[i])
		i = i + 1
	end
	return table.concat(out)
end

-- bookkeeping ------------------------------------------------------------------------------

local function newlog(path)
	if not path then return function() end end
	local f = io.open(path, "wb")
	if not f then return function() end end
	return function(fmt, ...)
		local line = string.format(fmt, ...)
		f:write(line .. "\n")
		f:flush()
	end
end

-- the mapper -------------------------------------------------------------------------------

function M.load(path, opts)
	opts = opts or {}
	local log = newlog(opts.log)
	log("pehost: %s", path)

	local f, ferr = io.open(path, "rb")
	if not f then return nil, "open failed: " .. tostring(ferr) end
	local data = f:read("*a")
	f:close()
	if not data or #data < 0x100 then return nil, "image too small" end

	local src = ffi.cast("const uint8_t*", data)

	if src[0] ~= 0x4D or src[1] ~= 0x5A then return nil, "no MZ" end
	local lfanew = rd32(src, 0x3C)
	if rd32(src, lfanew) ~= 0x00004550 then return nil, "no PE signature" end

	local coff          = lfanew + 4
	local nsections     = rd16(src, coff + 2)
	local optsize       = rd16(src, coff + 16)
	local opt           = coff + 20
	local magic         = rd16(src, opt)
	if magic ~= 0x20B then return nil, string.format("not PE32+ (magic 0x%x)", magic) end

	local entry_rva     = rd32(src, opt + 16)
	local image_base    = rd64(src, opt + 24)
	local size_image    = rd32(src, opt + 56)
	local size_headers  = rd32(src, opt + 60)
	local dir           = opt + 112
	local dir_export    = rd32(src, dir + 0)
	local dir_import    = rd32(src, dir + 8)
	local dir_reloc     = rd32(src, dir + 40)

	log("image base=0x%X size=0x%X entry=0x%X sections=%d", image_base, size_image, entry_rva, nsections)

	-- allocate ----------------------------------------------------------------------------
	local base = k32.VirtualAlloc(ffi.cast("void*", image_base), size_image,
	                              MEM_COMMIT + MEM_RESERVE, PAGE_EXECUTE_READWRITE)
	if base == nil then
		log("preferred base busy, allocating anywhere")
		base = k32.VirtualAlloc(nil, size_image, MEM_COMMIT + MEM_RESERVE, PAGE_EXECUTE_READWRITE)
	end
	if base == nil then return nil, "VirtualAlloc failed" end

	local addr    = tonumber(ffi.cast("uintptr_t", base))
	local delta   = addr - image_base
	local img     = ffi.cast("uint8_t*", base)
	log("mapped at 0x%X delta=0x%X", addr, delta)

	ffi.copy(img, data, math.min(size_headers, #data))

	-- sections ----------------------------------------------------------------------------
	local sec = opt + optsize
	local secs = {}
	for i = 0, nsections - 1 do
		local o = sec + i * 40
		local name = cstr(src, o, #data)
		local vsize = rd32(src, o + 8)
		local vaddr = rd32(src, o + 12)
		local rsize = rd32(src, o + 16)
		local raddr = rd32(src, o + 20)
		secs[#secs + 1] = { name = name, va = vaddr, vs = vsize, rs = rsize, ra = raddr }
		if rsize > 0 then
			ffi.copy(img + vaddr, src + raddr, rsize)
		end
		log("  section %-8s va=0x%X vs=0x%X raw=0x%X", name, vaddr, vsize, rsize)
	end

	-- base relocations --------------------------------------------------------------------
	local relocs = 0
	if dir_reloc ~= 0 and delta ~= 0 then
		local o = dir_reloc
		while true do
			local page = rd32(img, o)
			local size = rd32(img, o + 4)
			if page == 0 or size == 0 then break end
			local n = math.floor((size - 8) / 2)
			for i = 0, n - 1 do
				local e = rd16(img, o + 8 + i * 2)
				local t = math.floor(e / 4096)
				local off = e % 4096
				if t == 10 then
					wr64(img, page + off, rd64(img, page + off) + delta)
					relocs = relocs + 1
				elseif t == 3 then
					local v = rd32(img, page + off) + delta
					img[page + off] = v % 256
					img[page + off + 1] = math.floor(v / 256) % 256
					img[page + off + 2] = math.floor(v / 65536) % 256
					img[page + off + 3] = math.floor(v / 16777216) % 256
					relocs = relocs + 1
				end
			end
			o = o + size
		end
	end
	log("relocations applied: %d", relocs)

	-- imports -----------------------------------------------------------------------------
	-- Every read here is bounds-checked against the image we allocated. A bogus RVA in a
	-- hand-mapped image is an access violation, not an exception, so it has to be caught by
	-- arithmetic rather than by pcall.
	local imports = 0
	if dir_import ~= 0 then
		local o = dir_import
		local guard = 0
		while true do
			guard = guard + 1
			if guard > 64 then log("  import walk runaway, stopping"); break end
			if o + 20 > size_image then log("  descriptor past end of image, stopping"); break end
			local oft      = rd32(img, o + 0)
			local name_rva = rd32(img, o + 12)
			local ft       = rd32(img, o + 16)
			if name_rva == 0 then break end
			if name_rva >= size_image then log("  bad module name rva 0x%X", name_rva); break end
			local dll = cstr(img, name_rva, size_image)
			log("  module %s (oft=0x%X ft=0x%X)", dll, oft, ft)

			local mod = k32.GetModuleHandleA(dll)
			if mod == nil then mod = k32.LoadLibraryA(dll) end
			if mod == nil then
				log("  MISSING module %s", dll)
			else
				local thunk = oft ~= 0 and oft or ft
				local i = 0
				while true do
					local at = thunk + i * 8
					if at + 8 > size_image then log("  thunk past end, stopping"); break end
					local lo = rd32(img, at)
					local hi = rd32(img, at + 4)
					if lo == 0 and hi == 0 then break end
					local fn, label
					if hi == 0x80000000 then
						-- ordinal import: high word is the flag, low word is the ordinal
						local ord = lo % 65536
						label = "#" .. ord
						fn = k32.GetProcAddress(mod, ffi.cast("const char*", ord))
					else
						-- The thunk value is the RVA of an IMAGE_IMPORT_BY_NAME record:
						-- hint (2 bytes) followed by the NUL-terminated name. It is a pointer to
						-- that record, not a pointer to a pointer -- dereferencing it twice is
						-- what produced a wild GetProcAddress and took the title down.
						local hn = lo
						if hn + 2 >= size_image then
							log("  bad name rva 0x%X at thunk %d", hn, i)
							break
						end
						label = cstr(img, hn + 2, size_image)
						fn = k32.GetProcAddress(mod, ffi.cast("const char*", img + hn + 2))
					end
					if fn == nil then
						log("  UNRESOLVED %s!%s", dll, label)
					else
						wr64(img, ft + i * 8, tonumber(ffi.cast("uintptr_t", fn)))
						imports = imports + 1
					end
					i = i + 1
					if i > 4096 then log("  thunk walk runaway"); break end
				end
				log("  import %s -> %d thunks", dll, i)
			end
			o = o + 20
		end
	end
	log("imports bound: %d", imports)

	k32.FlushInstructionCache(k32.GetCurrentProcess(), base, size_image)

	local handle = {
		base      = addr,
		image_base = image_base,
		entry     = entry_rva,
		dir_export = dir_export,
		size      = size_image,
		log       = log,
		thread    = nil,
	}

	if opts.run then
		M.run(handle)
	end
	return handle
end

-- start the image's entry point on its own thread -------------------------------------------

function M.run(handle)
	local entry = handle.base + handle.entry
	handle.log("starting entry 0x%X on a new thread", entry)
	local tid = ffi.new("DWORD[1]")
	local th = k32.CreateThread(nil, 0, ffi.cast("void*", entry), nil, 0, tid)
	if th == nil then
		handle.log("CreateThread FAILED")
		return nil, "CreateThread failed"
	end
	handle.thread = tonumber(ffi.cast("uintptr_t", th))
	handle.log("thread 0x%X started", handle.thread)
	return handle.thread
end

-- exported symbols ---------------------------------------------------------------------------

function M.symbol(handle, name)
	if handle.dir_export == 0 then return nil end
	local img = ffi.cast("const uint8_t*", handle.base)
	local e = handle.dir_export
	local nnames = rd32(img, e + 24)
	local funcs  = rd32(img, e + 28)
	local names  = rd32(img, e + 32)
	local ords   = rd32(img, e + 36)
	for i = 0, nnames - 1 do
		local nrva = rd32(img, names + i * 4)
		if cstr(img, nrva, handle.size) == name then
			local oi = rd16(img, ords + i * 2)
			local frva = rd32(img, funcs + oi * 4)
			if frva == 0 then return nil end
			if frva >= handle.dir_export and frva < handle.dir_export + 0x1000 then
				return nil -- forwarder, not supported
			end
			return handle.base + frva
		end
	end
	return nil
end

function M.call(handle, name, rettype, args)
	local fn = M.symbol(handle, name)
	if not fn then return nil, "no export " .. name end

	-- Build the signature from the argument count actually supplied. Casting every call to a fixed
	-- eight-argument prototype makes LuaJIT reject the call outright ("wrong number of arguments")
	-- the moment the callee takes fewer.
	local a = args or {}
	local n = #a
	if n > 8 then n = 8 end
	local parts = {}
	for i = 1, n do parts[i] = "void*" end
	local fp = ffi.cast((rettype or "int") .. "(*)(" .. table.concat(parts, ",") .. ")", fn)

	local c = {}
	for i = 1, n do c[i] = ffi.cast("void*", a[i] or 0) end
	return fp(unpack(c, 1, n))
end

function M.unmap(handle)
	if handle and handle.base then
		k32.VirtualFree(ffi.cast("void*", handle.base), 0, 0x8000)
		handle.base = nil
	end
end

return M
