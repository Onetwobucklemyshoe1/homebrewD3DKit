-- run_xcube.lua -- one command: map R:\xcube.exe and hand it the D3D12.x renderer.
--
--   dofile("R:\\run_xcube.lua")
--
-- Nothing else is needed. The image's entry point installs the present detour itself, so there is
-- no export to call and no Lua in the render path afterwards. The title keeps running underneath;
-- its own picture is replaced by the cube for as long as the detour is installed.
--
-- Logs go to R:\ (T:\ is wiped on every VM restart).

local pe = _G.XCUBE and _G.XCUBE.pe or dofile("R:\\pehost.lua")
if not pe then
	return "FAILED: R:\\pehost.lua not readable"
end

if _G.XCUBE and _G.XCUBE.h then
	return "already running (base 0x" .. string.format("%X", _G.XCUBE.h.base) .. ")"
end

local h, err = pe.load("R:\\xcube.exe", { log = "R:\\xcube_map.log", run = true })
if not h then
	return "FAILED: " .. tostring(err)
end

_G.XCUBE = { pe = pe, h = h }
return string.format("xcube.exe mapped at 0x%X, entry 0x%X -- renderer taken over",
                     h.base, h.base + h.entry)
