-- stop_xcube.lua -- hand the renderer back to the title.
--
--   dofile("R:\\stop_xcube.lua")
--
-- XCubeStop restores both present-table slots and stops the worker. The image stays mapped (there
-- is no way to unmap it from inside), but it is inert from that point on: the title presents its
-- own frame again.

if not (_G.XCUBE and _G.XCUBE.h) then
	return "not running"
end

local rc = _G.XCUBE.pe.call(_G.XCUBE.h, "XCubeStop", "int", {})
_G.XCUBE = nil
return "XCubeStop -> " .. tostring(rc)
