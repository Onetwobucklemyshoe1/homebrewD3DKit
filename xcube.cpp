// xcube.cpp -- a native GDK image that renders a 3D cube through the title's own D3D12 stack.
//
// The wall this works around, measured on this console (see KytyPS5/src/gdk/docs/GAMEOS_PRESENT.md):
//
//   * a present from injected code is not legal -- PresentX on our own queue takes the VM down,
//     because the display context is per device index and belongs to the app that owns the display;
//   * the title's own present is legal by construction: same queue, same device, same frame token.
//
// So this image never presents. It draws into the back buffer the title is about to present, and
// leaves the present itself entirely alone. If the swap chain cannot be found or the draw fails,
// the title keeps rendering exactly as before -- every step is guarded and every step is logged
// before it is attempted, so a fault leaves a trail that names the call.
//
// Stages are separate exports so each one can be run on its own and its log read before the next:
//
//   XCubeS0(log)  modules, vtable census, queue objects          (read-only)
//   XCubeS1(log)  our own device: allocator, list, clear, readback, BMP
//   XCubeS2(log)  the title's swap chain: identify, GetDevice, GetBuffer, clear it
//   XCubeS3(log)  the cube pipeline on the title's device, drawn offscreen, readback, BMP
//   XCubeS4(log)  hook the swap chain's Present and draw the cube into every frame
//   XCubeStop()   restore the Present slot
//
// Build: build_xcube.cmd  ->  xcube.exe (also usable as a DLL-style host: all stages are exports)
#include <windows.h>
#include <d3d12.h>

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "shaders.h"

// ---------------------------------------------------------------------------------------------
// logging
// ---------------------------------------------------------------------------------------------

namespace {

FILE* g_log = nullptr;

void LogOpen(const char* path) {
	// R:\ root, deliberately: it is the title's persistent volume, so a log written here is still
	// readable after the VM comes back up. Nothing is created first -- a missing directory would
	// turn the open into a silent no-op, and this log is the only thing that outlives a fault.
	if (g_log != nullptr) {
		fclose(g_log);
	}
	g_log = fopen(path, "wb");
}

void LogClose() {
	if (g_log != nullptr) {
		fclose(g_log);
		g_log = nullptr;
	}
}

// Reopen without truncating: the periodic status line must not erase the trail that explains how
// the run started, which is the part that matters after a fault.
void LogAppend(const char* path) {
	if (g_log != nullptr) {
		fclose(g_log);
	}
	g_log = fopen(path, "ab");
}

void Log(const char* fmt, ...) {
	if (g_log == nullptr) {
		return;
	}
	char    line[1024];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	fputs(line, g_log);
	fputc('\n', g_log);
	fflush(g_log);
}

const char* HrName(long hr) {
	switch (static_cast<unsigned long>(hr)) {
		case 0x00000000: return "S_OK";
		case 0x80004001: return "E_NOTIMPL";
		case 0x80004002: return "E_NOINTERFACE";
		case 0x80004005: return "E_FAIL";
		case 0x80070005: return "E_ACCESSDENIED";
		case 0x8007000E: return "E_OUTOFMEMORY";
		case 0x80070057: return "E_INVALIDARG";
		case 0x887A0001: return "DXGI_ERROR_INVALID_CALL";
		case 0x887A0002: return "DXGI_ERROR_NOT_FOUND";
		case 0x887A0004: return "DXGI_ERROR_UNSUPPORTED";
		case 0x887A0005: return "DXGI_ERROR_DEVICE_REMOVED";
		case 0x887A0006: return "DXGI_ERROR_DEVICE_HUNG";
		case 0x887A0020: return "DXGI_ERROR_DRIVER_INTERNAL_ERROR";
		default: return "";
	}
}

void LogHr(const char* what, long hr) {
	Log("%-40s hr=0x%08lx %s", what, static_cast<unsigned long>(hr), HrName(hr));
}

} // namespace

// ---------------------------------------------------------------------------------------------
// interfaces the GDK does not declare in the stock header
//
// Every D3D12 object on this platform starts with m_pFunction: a pointer to a static class table
// inside the user mode driver (xgs12.dll). The tables follow COM order for the standard methods --
// the ABI is identical to a vtable call, with `this` in rcx -- so the stock header's interfaces work
// for everything it declares. These are the two the stock header does not have.
// ---------------------------------------------------------------------------------------------

namespace {

const GUID kIID_ID3D12Device   = {0x189819f1, 0x1db6, 0x4b57, {0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7}};
const GUID kIID_ID3D12Resource = {0x696442be, 0xa72e, 0x4059, {0xbc, 0x79, 0x5b, 0x5c, 0xac, 0x98, 0x0b, 0xdd}};
const GUID kIID_IDXGISwapChain = {0x310d36a0, 0xd2e7, 0x4a0a, {0xaa, 0x04, 0x6a, 0x9d, 0x23, 0xb8, 0x88, 0x6a}};

// IDXGISwapChain, in COM order. Slot numbers are the only thing that matters: the object's table
// is the UMD's, and these are the entries the title itself calls.
constexpr int kScQueryInterface = 0;
constexpr int kScAddRef         = 1;
constexpr int kScRelease        = 2;
constexpr int kScGetDevice      = 7;
constexpr int kScPresent        = 8;
constexpr int kScGetBuffer      = 9;
constexpr int kScGetDesc        = 12;

using QueryInterfaceFn = long(__stdcall*)(void* self, const GUID* iid, void** out);
using PresentFn        = long(__stdcall*)(void* self, unsigned sync, unsigned flags);
using GetBufferFn      = long(__stdcall*)(void* self, unsigned index, const GUID* iid, void** out);

void* TableSlot(void* object, int slot) {
	return reinterpret_cast<void**>(*reinterpret_cast<void**>(object))[slot];
}

long QI(void* object, const GUID* iid, void** out) {
	*out = nullptr;
	return reinterpret_cast<QueryInterfaceFn>(TableSlot(object, kScQueryInterface))(object, iid, out);
}

} // namespace

// ---------------------------------------------------------------------------------------------
// modules, sections, and the vtable census
// ---------------------------------------------------------------------------------------------

namespace {

constexpr int kMaxModules = 256;

struct Module {
	uintptr_t base;
	size_t    size;
	char      name[64];
	uintptr_t data_lo;  // .rdata + .data: where a class table can live
	uintptr_t data_hi;
	uintptr_t text_lo;  // .text: where the entries of that table point
	uintptr_t text_hi;
};

Module g_modules[kMaxModules];
int    g_module_count = 0;

struct Range {
	uintptr_t lo, hi;
	int       module;
};

Range g_ranges[kMaxModules * 3];
int   g_range_count = 0;

// Walk the PEB's module list: no imports, works from a hand-mapped image, and gives the real load
// base and image size of every module in the process.
void EnumerateModules() {
	const auto* peb = reinterpret_cast<const unsigned char*>(__readgsqword(0x60));
	const auto* ldr = *reinterpret_cast<const unsigned char* const*>(peb + 0x18);
	if (ldr == nullptr) {
		Log("peb->Ldr is null");
		return;
	}
	// LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks at +0x10.
	const auto* head = ldr + 0x10;
	const auto* it   = *reinterpret_cast<const unsigned char* const*>(head);
	int         guard = 0;
	while (it != head && guard++ < kMaxModules) {
		const auto* entry = it - 0x10;
		const auto  base  = *reinterpret_cast<const uintptr_t*>(entry + 0x30);
		const auto  size  = *reinterpret_cast<const uintptr_t*>(entry + 0x40);
		const auto* name  = reinterpret_cast<const wchar_t*>(*reinterpret_cast<const uintptr_t*>(entry + 0x58));
		const auto  nlen  = *reinterpret_cast<const unsigned short*>(entry + 0x60);
		if (base != 0 && size != 0 && g_module_count < kMaxModules) {
			Module& m = g_modules[g_module_count];
			m.base   = base;
			m.size   = size;
			int i = 0;
			for (; i < 63 && i * 2 < static_cast<int>(nlen) && name != nullptr && name[i] != 0; ++i) {
				m.name[i] = static_cast<char>(name[i] < 128 ? name[i] : '?');
			}
			m.name[i] = 0;
			// Sections, from the mapped image's own headers.
			m.data_lo = m.text_lo = ~static_cast<uintptr_t>(0);
			m.data_hi = m.text_hi = 0;
			const auto* dos = reinterpret_cast<const unsigned char*>(base);
			const auto  nt  = *reinterpret_cast<const uint32_t*>(dos + 0x3C);
			const auto* fh  = dos + nt;
			const auto  nsec = *reinterpret_cast<const unsigned short*>(fh + 6);
			const auto  opt  = *reinterpret_cast<const unsigned short*>(fh + 20);
			const auto* sec  = fh + 24 + opt;
			for (int s = 0; s < static_cast<int>(nsec); ++s, sec += 40) {
				const auto vsize = *reinterpret_cast<const uint32_t*>(sec + 8);
				const auto rva   = *reinterpret_cast<const uint32_t*>(sec + 12);
				const auto chars = *reinterpret_cast<const uint32_t*>(sec + 36);
				const uintptr_t lo = base + rva;
				const uintptr_t hi = lo + vsize;
				const bool exec  = (chars & 0x20000000u) != 0;
				const bool write = (chars & 0x80000000u) != 0;
				if (exec) {
					if (lo < m.text_lo) m.text_lo = lo;
					if (hi > m.text_hi) m.text_hi = hi;
				}
				// Tables live in read-only data (or data); .pdata/.reloc are also read-only but
				// cannot hold pointers into .text, so including them only costs a little scanning.
				if (!exec && !write) {
					if (lo < m.data_lo) m.data_lo = lo;
					if (hi > m.data_hi) m.data_hi = hi;
				}
				if (write) {
					if (lo < m.data_lo) m.data_lo = lo;
					if (hi > m.data_hi) m.data_hi = hi;
				}
			}
			if (m.data_hi > m.data_lo && m.text_hi > m.text_lo) {
				++g_module_count;
			}
		}
		it = *reinterpret_cast<const unsigned char* const*>(it);
	}
}

void BuildRanges() {
	g_range_count = 0;
	for (int i = 0; i < g_module_count; ++i) {
		const Module& m = g_modules[i];
		g_ranges[g_range_count++] = {m.data_lo, m.data_hi, i};
		g_ranges[g_range_count++] = {m.text_lo, m.text_hi, i};
	}
}

// Which module owns this address, and is it in that module's data range?
int DataRangeOf(uintptr_t p) {
	for (int i = 0; i < g_range_count; ++i) {
		if (p >= g_ranges[i].lo && p < g_ranges[i].hi) {
			return g_ranges[i].module;
		}
	}
	return -1;
}

bool InText(uintptr_t p) {
	for (int i = 0; i < g_module_count; ++i) {
		if (p >= g_modules[i].text_lo && p < g_modules[i].text_hi) {
			return true;
		}
	}
	return false;
}

int ModuleIndexByName(const char* name) {
	for (int i = 0; i < g_module_count; ++i) {
		if (lstrcmpiA(g_modules[i].name, name) == 0) {
			return i;
		}
	}
	return -1;
}

// --- census ---------------------------------------------------------------------------------
//
// Every live D3D12/DXGI object's first qword is its class table. Scanning committed memory for
// qwords that point into a module's data section therefore enumerates the objects that exist in
// this process, grouped by class -- read-only, no calls, nothing to fault on.

constexpr int kMaxHits = 512;

struct Hit {
	uintptr_t table;
	uintptr_t sample;   // an object with this table
	int       count;
};

Hit g_hits[kMaxHits];
int g_hit_count = 0;

Hit* FindHit(uintptr_t table) {
	uint32_t h = static_cast<uint32_t>((table >> 4) % kMaxHits);
	for (int i = 0; i < kMaxHits; ++i) {
		const int idx = static_cast<int>((h + i) % kMaxHits);
		if (g_hits[idx].table == table) {
			return &g_hits[idx];
		}
		if (g_hits[idx].table == 0) {
			g_hits[idx].table  = table;
			g_hits[idx].sample = 0;
			g_hits[idx].count  = 0;
			++g_hit_count;
			return &g_hits[idx];
		}
	}
	return nullptr;
}

size_t CensusScan() {
	uintptr_t addr  = 0x10000;
	size_t    bytes = 0;
	while (addr < 0x7FFFFFFE0000ull) {
		MEMORY_BASIC_INFORMATION info {};
		if (VirtualQuery(reinterpret_cast<void*>(addr), &info, sizeof(info)) != sizeof(info)) {
			break;
		}
		const uintptr_t next = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
		if (next <= addr) {
			break;
		}
		const bool readable = info.State == MEM_COMMIT && (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0 &&
		                      info.RegionSize >= 8;
		if (readable) {
			const uintptr_t start = reinterpret_cast<uintptr_t>(info.BaseAddress);
			const uintptr_t end   = start + info.RegionSize;
			bytes += info.RegionSize;
			for (uintptr_t p = (start + 7) & ~static_cast<uintptr_t>(7); p + 8 <= end; p += 8) {
				const uintptr_t v = *reinterpret_cast<const uintptr_t*>(p);
				if (v < 0x10000 || v > 0x7FFFFFFE0000ull) {
					continue;
				}
				if (DataRangeOf(v) < 0) {
					continue;
				}
				Hit* hit = FindHit(v);
				if (hit == nullptr) {
					continue;
				}
				++hit->count;
				if (hit->sample == 0) {
					hit->sample = p;
				}
			}
		}
		addr = next;
	}
	return bytes;
}

void LogTable(const Hit& hit) {
	const int mod = DataRangeOf(hit.table);
	if (mod < 0) {
		return;
	}
	const Module& m = g_modules[mod];
	Log("table %-14s rva=0x%-6llx count=%-4d sample=0x%llx", m.name,
	    static_cast<unsigned long long>(hit.table - m.base), hit.count,
	    static_cast<unsigned long long>(hit.sample));
	char slots[512];
	int  n = 0;
	const auto* e = reinterpret_cast<const uintptr_t*>(hit.table);
	for (int s = 0; s < 12 && n < 480; ++s) {
		const uintptr_t fn = e[s];
		if (InText(fn)) {
			int owner = -1;
			for (int i = 0; i < g_module_count; ++i) {
				if (fn >= g_modules[i].text_lo && fn < g_modules[i].text_hi) {
					owner = i;
					break;
				}
			}
			n += snprintf(slots + n, sizeof(slots) - n, "%d:%.6llx ", s,
			              static_cast<unsigned long long>(fn - g_modules[owner].base));
		} else {
			n += snprintf(slots + n, sizeof(slots) - n, "%d:? ", s);
		}
	}
	Log("   %s", slots);
}

void SortHits() {
	for (int i = 1; i < kMaxHits; ++i) {
		Hit key = g_hits[i];
		if (key.table == 0) {
			continue;
		}
		int j = i - 1;
		while (j >= 0 && (g_hits[j].table == 0 || g_hits[j].count < key.count)) {
			g_hits[j + 1] = g_hits[j];
			--j;
		}
		g_hits[j + 1] = key;
	}
}

} // namespace

// ---------------------------------------------------------------------------------------------
// shared state
// ---------------------------------------------------------------------------------------------

namespace {

ID3D12Device*              g_device   = nullptr;   // ours, or the title's once adopted
ID3D12CommandQueue*        g_queue    = nullptr;
ID3D12CommandAllocator*    g_alloc    = nullptr;
ID3D12GraphicsCommandList* g_list     = nullptr;
ID3D12Fence*               g_fence    = nullptr;
HANDLE                     g_event    = nullptr;
uint64_t                   g_fence_value = 0;

void*  g_swap_chain      = nullptr;
void** g_present_slot    = nullptr;
void*  g_present_original = nullptr;
ID3D12Resource* g_backbuffer = nullptr;
int    g_backbuffer_index = 0;

volatile long g_frames   = 0;
volatile long g_on       = 0;

bool WaitGpu() {
	if (g_queue == nullptr || g_fence == nullptr) {
		return false;
	}
	const uint64_t value = ++g_fence_value;
	if (FAILED(g_queue->Signal(g_fence, value))) {
		return false;
	}
	if (g_fence->GetCompletedValue() < value) {
		if (FAILED(g_fence->SetEventOnCompletion(value, g_event))) {
			return false;
		}
		return WaitForSingleObject(g_event, 4000) == WAIT_OBJECT_0;
	}
	return true;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// S0: modules, census, queues  (read-only)
// ---------------------------------------------------------------------------------------------

extern "C" __declspec(dllexport) int XCubeS0(const char* log_path) {
	LogOpen(log_path);
	Log("xcube S0: modules + vtable census, pid=%lu", GetCurrentProcessId());

	EnumerateModules();
	Log("modules: %d", g_module_count);
	for (int i = 0; i < g_module_count; ++i) {
		const Module& m = g_modules[i];
		Log("  %-28s base=0x%llx size=0x%llx text=0x%llx data=0x%llx", m.name,
		    static_cast<unsigned long long>(m.base), static_cast<unsigned long long>(m.size),
		    static_cast<unsigned long long>(m.text_lo), static_cast<unsigned long long>(m.data_lo));
	}
	BuildRanges();

	const int xgs = ModuleIndexByName("xgs12.dll");
	const int d12 = ModuleIndexByName("d3d12_x.dll");
	Log("xgs12.dll index=%d  d3d12_x.dll index=%d", xgs, d12);

	if (xgs >= 0) {
		const auto  base   = g_modules[xgs].base;
		const auto* qtable = reinterpret_cast<const uintptr_t*>(base + 0x95990);
		Log("queue table @rva 0x95990: slot0=0x%llx slot30=0x%llx (expect 0x%llx)",
		    static_cast<unsigned long long>(qtable[0] - base),
		    static_cast<unsigned long long>(qtable[30] - base),
		    static_cast<unsigned long long>(0x6c3d0ull));
	}

	Log("scanning committed memory...");
	const size_t bytes = CensusScan();
	Log("scanned %llu MB, %d distinct tables", static_cast<unsigned long long>(bytes >> 20), g_hit_count);
	SortHits();
	int shown = 0;
	for (int i = 0; i < kMaxHits && shown < 28; ++i) {
		if (g_hits[i].table == 0) {
			break;
		}
		LogTable(g_hits[i]);
		++shown;
	}

	// The queue class table is known: xgs12 + 0x95990. Every object pointing at it is a queue.
	if (xgs >= 0) {
		const uintptr_t qtable = g_modules[xgs].base + 0x95990;
		int n = 0;
		for (int i = 0; i < kMaxHits; ++i) {
			if (g_hits[i].table == qtable) {
				Log("QUEUE table hit: count=%d sample=0x%llx", g_hits[i].count,
				    static_cast<unsigned long long>(g_hits[i].sample));
				n = g_hits[i].count;
			}
		}
		if (n == 0) {
			Log("no queue object found with that table");
		}
	}

	Log("xcube S0: done");
	LogClose();
	return 0;
}

// ---------------------------------------------------------------------------------------------
// S1: our own device -- allocator, list, clear, readback, BMP
//
// The one question here is whether a command list can be created and executed from injected code
// at all. Everything after this depends on the answer, and the answer is written to the log
// before each call so a fault names the step.
// ---------------------------------------------------------------------------------------------

namespace {

bool WriteBmp(const char* path, const unsigned char* bgra, int w, int h, int stride) {
	FILE* f = fopen(path, "wb");
	if (f == nullptr) {
		return false;
	}
	const int img_size = w * h * 4;
	unsigned char header[54] = {0};
	header[0] = 'B';
	header[1] = 'M';
	*reinterpret_cast<uint32_t*>(header + 2)  = 54 + img_size;
	*reinterpret_cast<uint32_t*>(header + 10) = 54;
	*reinterpret_cast<uint32_t*>(header + 14) = 40;
	*reinterpret_cast<int32_t*>(header + 18)  = w;
	*reinterpret_cast<int32_t*>(header + 22)  = -h;  // top-down
	*reinterpret_cast<uint16_t*>(header + 26) = 1;
	*reinterpret_cast<uint16_t*>(header + 28) = 32;
	*reinterpret_cast<uint32_t*>(header + 34) = img_size;
	fwrite(header, 1, 54, f);
	for (int y = 0; y < h; ++y) {
		fwrite(bgra + y * stride, 1, w * 4, f);
	}
	fclose(f);
	return true;
}

// Read a texture back to CPU memory (BGRA8 or the closest 32-bit layout) and save it as a BMP.
bool ReadbackToBmp(ID3D12Device* device, ID3D12CommandQueue* queue, ID3D12Resource* texture,
                   const char* path, int* out_w, int* out_h) {
	const D3D12_RESOURCE_DESC desc = texture->GetDesc();
	const UINT w = static_cast<UINT>(desc.Width);
	const UINT h = desc.Height;

	D3D12_PLACED_SUBRESOURCE_FOOTPRINT fp = {};
	UINT   rows = 0;
	UINT64 row_bytes = 0;
	UINT64 total = 0;
	device->GetCopyableFootprints(&desc, 0, 1, 0, &fp, &rows, &row_bytes, &total);

	D3D12_HEAP_PROPERTIES heap = {};
	heap.Type            = D3D12_HEAP_TYPE_READBACK;
	heap.CreationNodeMask = 1;
	heap.VisibleNodeMask  = 1;

	D3D12_RESOURCE_DESC buf_desc = {};
	buf_desc.Dimension        = D3D12_RESOURCE_DIMENSION_BUFFER;
	buf_desc.Width            = total;
	buf_desc.Height           = 1;
	buf_desc.DepthOrArraySize = 1;
	buf_desc.MipLevels        = 1;
	buf_desc.Format           = DXGI_FORMAT_UNKNOWN;
	buf_desc.SampleDesc.Count = 1;
	buf_desc.Layout           = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;

	ID3D12Resource* readback = nullptr;
	long hr = device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &buf_desc,
	                                          D3D12_RESOURCE_STATE_COPY_DEST, nullptr,
	                                          __uuidof(ID3D12Resource),
	                                          reinterpret_cast<void**>(&readback));
	LogHr("readback: CreateCommittedResource", hr);
	if (FAILED(hr) || readback == nullptr) {
		return false;
	}

	ID3D12CommandAllocator* alloc = nullptr;
	hr = device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, __uuidof(ID3D12CommandAllocator),
	                                    reinterpret_cast<void**>(&alloc));
	LogHr("readback: CreateCommandAllocator", hr);
	if (FAILED(hr)) {
		readback->Release();
		return false;
	}
	ID3D12GraphicsCommandList* list = nullptr;
	hr = device->CreateCommandList(1, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc, nullptr,
	                               __uuidof(ID3D12GraphicsCommandList), reinterpret_cast<void**>(&list));
	LogHr("readback: CreateCommandList", hr);
	if (FAILED(hr)) {
		alloc->Release();
		readback->Release();
		return false;
	}

	D3D12_RESOURCE_BARRIER barrier = {};
	barrier.Type                   = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
	barrier.Transition.pResource   = texture;
	barrier.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
	barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
	barrier.Transition.StateAfter  = D3D12_RESOURCE_STATE_COPY_SOURCE;
	list->ResourceBarrier(1, &barrier);

	D3D12_TEXTURE_COPY_LOCATION src = {};
	src.pResource        = texture;
	src.Type             = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
	src.SubresourceIndex = 0;
	D3D12_TEXTURE_COPY_LOCATION dst = {};
	dst.pResource       = readback;
	dst.Type            = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
	dst.PlacedFootprint = fp;
	list->CopyTextureRegion(&dst, 0, 0, 0, &src, nullptr);

	barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
	barrier.Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
	list->ResourceBarrier(1, &barrier);

	hr = list->Close();
	LogHr("readback: Close", hr);
	ID3D12CommandList* lists[] = {list};
	queue->ExecuteCommandLists(1, lists);
	if (!WaitGpu()) {
		Log("readback: fence wait failed");
	}

	void* mapped = nullptr;
	const D3D12_RANGE range = {0, static_cast<SIZE_T>(total)};
	hr = readback->Map(0, &range, &mapped);
	LogHr("readback: Map", hr);
	bool ok = false;
	if (SUCCEEDED(hr) && mapped != nullptr) {
		const auto* src_bytes = static_cast<const unsigned char*>(mapped);
		ok = WriteBmp(path, src_bytes + fp.Offset, static_cast<int>(w), static_cast<int>(h),
		              static_cast<int>(fp.Footprint.RowPitch));
		Log("readback: %s %ux%u pitch=%u -> %s", ok ? "wrote" : "failed", w, h,
		    fp.Footprint.RowPitch, path);
		// first pixel, as a cheap sanity check on what the clear actually produced
		if (w > 0 && h > 0) {
			const unsigned char* p = src_bytes + fp.Offset;
			Log("readback: pixel(0,0) = B%u G%u R%u A%u", p[0], p[1], p[2], p[3]);
		}
		readback->Unmap(0, nullptr);
	}
	if (out_w != nullptr) *out_w = static_cast<int>(w);
	if (out_h != nullptr) *out_h = static_cast<int>(h);
	list->Release();
	alloc->Release();
	readback->Release();
	return ok;
}

} // namespace

extern "C" __declspec(dllexport) int XCubeS1(const char* log_path) {
	LogOpen(log_path);
	Log("xcube S1: our own device, list, clear, readback");

	EnumerateModules();
	BuildRanges();

	long hr = D3D12CreateDevice(nullptr, D3D_FEATURE_LEVEL_11_0, __uuidof(ID3D12Device),
	                            reinterpret_cast<void**>(&g_device));
	LogHr("D3D12CreateDevice", hr);
	if (FAILED(hr) || g_device == nullptr) {
		Log("abort"); LogClose(); return 1;
	}
	{
		D3D12_COMMAND_QUEUE_DESC qd = {};
		qd.Type     = D3D12_COMMAND_LIST_TYPE_DIRECT;
		qd.NodeMask = 1;
		hr = g_device->CreateCommandQueue(&qd, __uuidof(ID3D12CommandQueue),
		                                  reinterpret_cast<void**>(&g_queue));
		LogHr("CreateCommandQueue", hr);
		if (FAILED(hr)) { Log("abort"); LogClose(); return 1; }
	}
	hr = g_device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, __uuidof(ID3D12CommandAllocator),
	                                      reinterpret_cast<void**>(&g_alloc));
	LogHr("CreateCommandAllocator", hr);
	if (FAILED(hr)) { Log("abort"); LogClose(); return 1; }

	Log("about to call CreateCommandList -- the call that killed the VM in the Kyty presenter");
	hr = g_device->CreateCommandList(1, D3D12_COMMAND_LIST_TYPE_DIRECT, g_alloc, nullptr,
	                                 __uuidof(ID3D12GraphicsCommandList),
	                                 reinterpret_cast<void**>(&g_list));
	LogHr("CreateCommandList", hr);
	if (FAILED(hr)) { Log("abort"); LogClose(); return 1; }

	hr = g_device->CreateFence(0, D3D12_FENCE_FLAG_NONE, __uuidof(ID3D12Fence),
	                           reinterpret_cast<void**>(&g_fence));
	LogHr("CreateFence", hr);
	g_event = CreateEventA(nullptr, FALSE, FALSE, nullptr);

	// A 512x288 BGRA target, cleared to a known colour.
	const UINT w = 512, h = 288;
	D3D12_HEAP_PROPERTIES heap = {};
	heap.Type = D3D12_HEAP_TYPE_DEFAULT;
	heap.CreationNodeMask = 1;
	heap.VisibleNodeMask  = 1;

	D3D12_RESOURCE_DESC desc = {};
	desc.Dimension        = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
	desc.Width            = w;
	desc.Height           = h;
	desc.DepthOrArraySize = 1;
	desc.MipLevels        = 1;
	desc.Format           = DXGI_FORMAT_B8G8R8A8_UNORM;
	desc.SampleDesc.Count = 1;
	desc.Layout           = D3D12_TEXTURE_LAYOUT_UNKNOWN;
	desc.Flags            = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;

	D3D12_CLEAR_VALUE clear = {};
	clear.Format     = DXGI_FORMAT_B8G8R8A8_UNORM;
	clear.Color[0]   = 0.1f;
	clear.Color[1]   = 0.6f;
	clear.Color[2]   = 0.2f;
	clear.Color[3]   = 1.0f;

	ID3D12Resource* target = nullptr;
	hr = g_device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &desc,
	                                       D3D12_RESOURCE_STATE_RENDER_TARGET, &clear,
	                                       __uuidof(ID3D12Resource), reinterpret_cast<void**>(&target));
	LogHr("CreateCommittedResource(RT 512x288)", hr);
	if (FAILED(hr)) { Log("abort"); LogClose(); return 1; }

	D3D12_DESCRIPTOR_HEAP_DESC hd = {};
	hd.Type           = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
	hd.NumDescriptors = 1;
	ID3D12DescriptorHeap* heap_rtv = nullptr;
	hr = g_device->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap),
	                                    reinterpret_cast<void**>(&heap_rtv));
	LogHr("CreateDescriptorHeap(RTV)", hr);
	if (FAILED(hr)) { Log("abort"); LogClose(); return 1; }
	g_device->CreateRenderTargetView(target, nullptr, heap_rtv->GetCPUDescriptorHandleForHeapStart());

	g_alloc->Reset();
	g_list->Reset(g_alloc, nullptr);
	const FLOAT colour[4] = {0.1f, 0.6f, 0.2f, 1.0f};
	g_list->ClearRenderTargetView(heap_rtv->GetCPUDescriptorHandleForHeapStart(), colour, 0, nullptr);
	hr = g_list->Close();
	LogHr("list->Close", hr);
	ID3D12CommandList* lists[] = {g_list};
	g_queue->ExecuteCommandLists(1, lists);
	Log("ExecuteCommandLists: submitted");
	Log("fence wait: %s", WaitGpu() ? "ok" : "FAILED");

	int ow = 0, oh = 0;
	ReadbackToBmp(g_device, g_queue, target, "R:\\xcube_s1_clear.bmp", &ow, &oh);

	Log("xcube S1: done");
	LogClose();
	return 0;
}

// ---------------------------------------------------------------------------------------------
// S2: the title's swap chain
//
// Identification is by QueryInterface, not by guessing a table: QI(IID_IDXGISwapChain) on a live
// object either answers with a swap chain or returns E_NOINTERFACE, and nothing else happens.
// Only objects whose table the census found are touched, and only their slot 0.
// ---------------------------------------------------------------------------------------------

extern "C" __declspec(dllexport) int XCubeS2(const char* log_path) {
	LogOpen(log_path);
	Log("xcube S2: find the title's swap chain");

	EnumerateModules();
	BuildRanges();
	CensusScan();
	SortHits();

	int candidates = 0;
	for (int i = 0; i < kMaxHits; ++i) {
		Hit& hit = g_hits[i];
		if (hit.table == 0 || hit.sample == 0) {
			break;
		}
		// Skip our own device's tables: they were created by S1, not by the title.
		const unsigned refcount = *reinterpret_cast<const unsigned*>(hit.sample + 12);
		Log("candidate table rva=0x%llx count=%d sample=0x%llx refcount=%u",
		    static_cast<unsigned long long>(hit.table - g_modules[DataRangeOf(hit.table)].base),
		    hit.count, static_cast<unsigned long long>(hit.sample), refcount);

		void* object = reinterpret_cast<void*>(hit.sample);
		void* sc     = nullptr;
		const long hr = QI(object, &kIID_IDXGISwapChain, &sc);
		if (SUCCEEDED(hr) && sc != nullptr) {
			Log("  QI(IDXGISwapChain) = S_OK -> swap chain at 0x%llx",
			    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(sc)));
			g_swap_chain = sc;
			++candidates;
			break;
		}
		Log("  QI(IDXGISwapChain) = 0x%08lx %s", static_cast<unsigned long>(hr), HrName(hr));
		if (++candidates >= 12) {
			Log("  (stopping after 12 candidates)");
			break;
		}
	}
	if (g_swap_chain == nullptr) {
		Log("no swap chain found");
		LogClose();
		return 2;
	}

	// GetDevice gives us the device the swap chain's buffers belong to. Everything we render has
	// to be created on it, or it cannot be presented by this chain.
	void* device = nullptr;
	long  hr = reinterpret_cast<long(__stdcall*)(void*, const GUID*, void**)>(
	              TableSlot(g_swap_chain, kScGetDevice))(g_swap_chain, &kIID_ID3D12Device, &device);
	LogHr("swapchain->GetDevice(ID3D12Device)", hr);
	if (FAILED(hr) || device == nullptr) {
		Log("no device from the swap chain");
		LogClose();
		return 3;
	}
	Log("title device = 0x%llx", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(device)));

	// Its table, so we can tell it apart from one we create ourselves.
	const uintptr_t table = *reinterpret_cast<uintptr_t*>(device);
	const int       owner = DataRangeOf(table);
	Log("device table = 0x%llx (%s rva 0x%llx)", static_cast<unsigned long long>(table),
	    owner >= 0 ? g_modules[owner].name : "?",
	    owner >= 0 ? static_cast<unsigned long long>(table - g_modules[owner].base) : 0ull);

	LogClose();
	return 0;
}

// ---------------------------------------------------------------------------------------------
// the cube: geometry, matrices, pipeline
// ---------------------------------------------------------------------------------------------

namespace {

struct Vec3 { float x, y, z; };

struct Vertex {
	float pos[3];
	float nrm[3];
	float col[4];
};

// 24 vertices: four per face, so each face carries its own normal and colour.
Vertex g_vertices[24];
uint16_t g_indices[36];

const float kHalf = 0.7f;  // cube is 1.4 units across

void BuildCubeGeometry() {
	const float h = kHalf;
	const Vec3 corners[8] = {{-h, -h, -h}, {h, -h, -h}, {h, h, -h}, {-h, h, -h},
	                         {-h, -h, h},  {h, -h, h},  {h, h, h},  {-h, h, h}};
	struct Face { int a, b, c, d; Vec3 n; float col[3]; };
	const Face faces[6] = {
	    {0, 1, 2, 3, {0, 0, -1}, {0.95f, 0.30f, 0.25f}},  // back   red
	    {4, 5, 6, 7, {0, 0, 1}, {0.25f, 0.55f, 0.95f}},    // front  blue
	    {0, 4, 7, 3, {-1, 0, 0}, {0.95f, 0.75f, 0.20f}},   // left   amber
	    {1, 5, 6, 2, {1, 0, 0}, {0.30f, 0.85f, 0.45f}},    // right  green
	    {3, 2, 6, 7, {0, 1, 0}, {0.80f, 0.40f, 0.90f}},    // top    violet
	    {0, 1, 5, 4, {0, -1, 0}, {0.35f, 0.80f, 0.85f}},   // bottom cyan
	};
	for (int f = 0; f < 6; ++f) {
		const int quad[4] = {faces[f].a, faces[f].b, faces[f].c, faces[f].d};
		for (int v = 0; v < 4; ++v) {
			Vertex& out = g_vertices[f * 4 + v];
			const Vec3& c = corners[quad[v]];
			out.pos[0] = c.x; out.pos[1] = c.y; out.pos[2] = c.z;
			out.nrm[0] = faces[f].n.x; out.nrm[1] = faces[f].n.y; out.nrm[2] = faces[f].n.z;
			out.col[0] = faces[f].col[0]; out.col[1] = faces[f].col[1];
			out.col[2] = faces[f].col[2]; out.col[3] = 1.0f;
		}
		const uint16_t base = static_cast<uint16_t>(f * 4);
		const uint16_t order[6] = {0, 1, 2, 0, 2, 3};
		for (int i = 0; i < 6; ++i) {
			g_indices[f * 6 + i] = static_cast<uint16_t>(base + order[i]);
		}
	}
}

struct Mat4 { float m[16]; };

Mat4 MatIdentity() {
	Mat4 r = {{1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1}};
	return r;
}

// Row-vector convention: v' = v * M. HLSL sees the same layout because the cbuffer declares
// row_major, so what is uploaded here is what the shader multiplies.
Mat4 MatMul(const Mat4& a, const Mat4& b) {
	Mat4 r;
	for (int i = 0; i < 4; ++i) {
		for (int j = 0; j < 4; ++j) {
			float sum = 0.0f;
			for (int k = 0; k < 4; ++k) {
				sum += a.m[i * 4 + k] * b.m[k * 4 + j];
			}
			r.m[i * 4 + j] = sum;
		}
	}
	return r;
}

Mat4 MatRotationY(float a) {
	const float c = cosf(a), s = sinf(a);
	Mat4 r = MatIdentity();
	r.m[0] = c; r.m[2] = -s;
	r.m[8] = s; r.m[10] = c;
	return r;
}

Mat4 MatRotationX(float a) {
	const float c = cosf(a), s = sinf(a);
	Mat4 r = MatIdentity();
	r.m[5] = c; r.m[6] = s;
	r.m[9] = -s; r.m[10] = c;
	return r;
}

Mat4 MatTranslation(float x, float y, float z) {
	Mat4 r = MatIdentity();
	r.m[12] = x; r.m[13] = y; r.m[14] = z;
	return r;
}

Mat4 MatPerspective(float fov_y, float aspect, float zn, float zf) {
	const float f = 1.0f / tanf(fov_y * 0.5f);
	Mat4 r = {{0}};
	r.m[0]  = f / aspect;
	r.m[5]  = f;
	r.m[10] = zf / (zf - zn);
	r.m[11] = 1.0f;
	r.m[14] = -zn * zf / (zf - zn);
	return r;
}

struct SceneConstants {
	float mvp[16];
	float world[16];
	float light[4];
	float tint[4];
};

// --- pipeline state ---------------------------------------------------------------------------

struct Cube {
	ID3D12RootSignature*       root_sig = nullptr;
	ID3D12PipelineState*       pso      = nullptr;
	ID3D12Resource*            vb       = nullptr;
	ID3D12Resource*            ib       = nullptr;
	ID3D12Resource*            cb       = nullptr;
	ID3D12Resource*            depth    = nullptr;
	ID3D12DescriptorHeap*      dsv_heap = nullptr;
	D3D12_VERTEX_BUFFER_VIEW   vbv      = {};
	D3D12_INDEX_BUFFER_VIEW    ibv      = {};
	SceneConstants*            cb_data  = nullptr;
	DXGI_FORMAT                format   = DXGI_FORMAT_UNKNOWN;
	UINT                       width    = 0;
	UINT                       height   = 0;
};

Cube g_cube;

ID3D12Resource* CreateUploadBuffer(ID3D12Device* device, size_t bytes, void** mapped) {
	D3D12_HEAP_PROPERTIES heap = {};
	heap.Type             = D3D12_HEAP_TYPE_UPLOAD;
	heap.CreationNodeMask = 1;
	heap.VisibleNodeMask  = 1;

	D3D12_RESOURCE_DESC desc = {};
	desc.Dimension        = D3D12_RESOURCE_DIMENSION_BUFFER;
	desc.Width            = bytes;
	desc.Height           = 1;
	desc.DepthOrArraySize = 1;
	desc.MipLevels        = 1;
	desc.Format           = DXGI_FORMAT_UNKNOWN;
	desc.SampleDesc.Count = 1;
	desc.Layout           = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;

	ID3D12Resource* resource = nullptr;
	const long hr = device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &desc,
	                                                D3D12_RESOURCE_STATE_GENERIC_READ, nullptr,
	                                                __uuidof(ID3D12Resource),
	                                                reinterpret_cast<void**>(&resource));
	if (FAILED(hr) || resource == nullptr) {
		LogHr("CreateCommittedResource(upload)", hr);
		return nullptr;
	}
	if (mapped != nullptr) {
		const D3D12_RANGE none = {0, 0};
		resource->Map(0, &none, mapped);
	}
	return resource;
}

bool CubeCreatePipeline(DXGI_FORMAT format) {
	if (g_device == nullptr) {
		return false;
	}

	// The root signature has to match what dxc baked into the shaders byte for byte, otherwise the
	// PSO is rejected: the Xbox compiler resolves the root signature at compile time.
	{
		D3D12_ROOT_PARAMETER param = {};
		param.ParameterType             = D3D12_ROOT_PARAMETER_TYPE_CBV;
		param.Descriptor.ShaderRegister = 0;
		param.Descriptor.RegisterSpace  = 0;
		param.ShaderVisibility          = D3D12_SHADER_VISIBILITY_ALL;

		D3D12_ROOT_SIGNATURE_DESC desc = {};
		desc.NumParameters = 1;
		desc.pParameters   = &param;
		desc.NumStaticSamplers = 0;
		desc.pStaticSamplers   = nullptr;
		desc.Flags = D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT |
		             D3D12_ROOT_SIGNATURE_FLAG_DENY_HULL_SHADER_ROOT_ACCESS |
		             D3D12_ROOT_SIGNATURE_FLAG_DENY_DOMAIN_SHADER_ROOT_ACCESS |
		             D3D12_ROOT_SIGNATURE_FLAG_DENY_GEOMETRY_SHADER_ROOT_ACCESS;

		ID3DBlob* blob  = nullptr;
		ID3DBlob* error = nullptr;
		long      hr = D3D12SerializeRootSignature(&desc, D3D_ROOT_SIGNATURE_VERSION_1, &blob, &error);
		LogHr("D3D12SerializeRootSignature", hr);
		if (FAILED(hr) || blob == nullptr) {
			if (error != nullptr) {
				Log("  rs error: %s", static_cast<const char*>(error->GetBufferPointer()));
				error->Release();
			}
			return false;
		}
		hr = g_device->CreateRootSignature(0, blob->GetBufferPointer(), blob->GetBufferSize(),
		                                   __uuidof(ID3D12RootSignature),
		                                   reinterpret_cast<void**>(&g_cube.root_sig));
		LogHr("CreateRootSignature", hr);
		blob->Release();
		if (error != nullptr) {
			error->Release();
		}
		if (FAILED(hr)) {
			return false;
		}
	}

	D3D12_INPUT_ELEMENT_DESC layout[] = {
	    {"POSITION", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 0, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
	    {"NORMAL", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 12, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
	    {"COLOR", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 24, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
	};

	D3D12_GRAPHICS_PIPELINE_STATE_DESC desc = {};
	desc.pRootSignature = g_cube.root_sig;
	desc.VS.pShaderBytecode = kCubeVS;
	desc.VS.BytecodeLength  = kCubeVS_size;
	desc.PS.pShaderBytecode = kCubePS;
	desc.PS.BytecodeLength  = kCubePS_size;
	desc.InputLayout.pInputElementDescs = layout;
	desc.InputLayout.NumElements        = 3;
	desc.PrimitiveTopologyType          = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
	desc.RTVFormats[0]                  = format;
	desc.NumRenderTargets               = 1;
	desc.DSVFormat                      = DXGI_FORMAT_D32_FLOAT;
	desc.SampleDesc.Count               = 1;
	desc.SampleMask                     = 0xFFFFFFFFu;
	desc.RasterizerState.FillMode              = D3D12_FILL_MODE_SOLID;
	desc.RasterizerState.CullMode              = D3D12_CULL_MODE_BACK;
	desc.RasterizerState.FrontCounterClockwise = FALSE;
	desc.RasterizerState.DepthClipEnable       = TRUE;
	desc.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
	desc.DepthStencilState.DepthEnable    = TRUE;
	desc.DepthStencilState.DepthWriteMask = D3D12_DEPTH_WRITE_MASK_ALL;
	desc.DepthStencilState.DepthFunc      = D3D12_COMPARISON_FUNC_LESS;

	long hr = g_device->CreateGraphicsPipelineState(&desc, __uuidof(ID3D12PipelineState),
	                                                reinterpret_cast<void**>(&g_cube.pso));
	LogHr("CreateGraphicsPipelineState(cube)", hr);
	if (FAILED(hr)) {
		return false;
	}
	g_cube.format = format;
	return true;
}

// Geometry, constants and the depth buffer: everything that depends on the device only.
bool CubeCreateAssets() {
	BuildCubeGeometry();
	void* vb_map = nullptr;
	void* ib_map = nullptr;
	g_cube.vb = CreateUploadBuffer(g_device, sizeof(g_vertices), &vb_map);
	g_cube.ib = CreateUploadBuffer(g_device, sizeof(g_indices), &ib_map);
	g_cube.cb = CreateUploadBuffer(g_device, sizeof(SceneConstants),
	                               reinterpret_cast<void**>(&g_cube.cb_data));
	if (g_cube.vb == nullptr || g_cube.ib == nullptr || g_cube.cb == nullptr) {
		return false;
	}
	memcpy(vb_map, g_vertices, sizeof(g_vertices));
	memcpy(ib_map, g_indices, sizeof(g_indices));
	g_cube.vbv.BufferLocation = g_cube.vb->GetGPUVirtualAddress();
	g_cube.vbv.SizeInBytes    = sizeof(g_vertices);
	g_cube.vbv.StrideInBytes  = sizeof(Vertex);
	g_cube.ibv.BufferLocation = g_cube.ib->GetGPUVirtualAddress();
	g_cube.ibv.SizeInBytes    = sizeof(g_indices);
	g_cube.ibv.Format         = DXGI_FORMAT_R16_UINT;
	return true;
}

// The depth target has to follow whatever surface we draw into, since a swap chain resize changes it.
bool CubeEnsureDepth(UINT width, UINT height) {
	if (g_cube.depth != nullptr && g_cube.width == width && g_cube.height == height) {
		return true;
	}
	if (g_cube.depth != nullptr) {
		g_cube.depth->Release();
		g_cube.depth = nullptr;
	}
	D3D12_HEAP_PROPERTIES heap = {};
	heap.Type             = D3D12_HEAP_TYPE_DEFAULT;
	heap.CreationNodeMask = 1;
	heap.VisibleNodeMask  = 1;

	D3D12_RESOURCE_DESC desc = {};
	desc.Dimension        = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
	desc.Width            = width;
	desc.Height           = height;
	desc.DepthOrArraySize = 1;
	desc.MipLevels        = 1;
	desc.Format           = DXGI_FORMAT_D32_FLOAT;
	desc.SampleDesc.Count = 1;
	desc.Layout           = D3D12_TEXTURE_LAYOUT_UNKNOWN;
	desc.Flags            = D3D12_RESOURCE_FLAG_ALLOW_DEPTH_STENCIL;

	D3D12_CLEAR_VALUE clear = {};
	clear.Format             = DXGI_FORMAT_D32_FLOAT;
	clear.DepthStencil.Depth = 1.0f;

	const long hr = g_device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &desc,
	                                                  D3D12_RESOURCE_STATE_DEPTH_WRITE, &clear,
	                                                  __uuidof(ID3D12Resource),
	                                                  reinterpret_cast<void**>(&g_cube.depth));
	LogHr("CreateCommittedResource(depth)", hr);
	if (FAILED(hr)) {
		return false;
	}
	if (g_cube.dsv_heap == nullptr) {
		D3D12_DESCRIPTOR_HEAP_DESC hd = {};
		hd.Type           = D3D12_DESCRIPTOR_HEAP_TYPE_DSV;
		hd.NumDescriptors = 1;
		const long hr2 = g_device->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap),
		                                                reinterpret_cast<void**>(&g_cube.dsv_heap));
		LogHr("CreateDescriptorHeap(DSV)", hr2);
		if (FAILED(hr2)) {
			return false;
		}
	}
	g_device->CreateDepthStencilView(g_cube.depth, nullptr,
	                                 g_cube.dsv_heap->GetCPUDescriptorHandleForHeapStart());
	g_cube.width  = width;
	g_cube.height = height;
	return true;
}

// Record the cube into `list`. `rtv` is where it lands; nothing is cleared, so whatever the title
// drew this frame stays and the cube sits on top of it.
void CubeRecord(ID3D12GraphicsCommandList* list, D3D12_CPU_DESCRIPTOR_HANDLE rtv, float time) {
	if (g_cube.cb_data != nullptr) {
		const float aspect = g_cube.height > 0
		                         ? static_cast<float>(g_cube.width) / static_cast<float>(g_cube.height)
		                         : 1.0f;
		const Mat4 world = MatMul(MatRotationX(time * 0.55f), MatRotationY(time * 0.9f));
		const Mat4 view  = MatTranslation(0.0f, 0.0f, 3.4f);
		const Mat4 proj  = MatPerspective(1.05f, aspect, 0.1f, 20.0f);
		const Mat4 mvp   = MatMul(MatMul(world, view), proj);
		memcpy(g_cube.cb_data->mvp, mvp.m, sizeof(mvp.m));
		memcpy(g_cube.cb_data->world, world.m, sizeof(world.m));
		g_cube.cb_data->light[0] = 0.45f;
		g_cube.cb_data->light[1] = 0.75f;
		g_cube.cb_data->light[2] = -0.5f;
		g_cube.cb_data->light[3] = 0.25f;  // ambient
		g_cube.cb_data->tint[0]  = 1.0f;
		g_cube.cb_data->tint[1]  = 1.0f;
		g_cube.cb_data->tint[2]  = 1.0f;
		g_cube.cb_data->tint[3]  = time;
	}

	const D3D12_CPU_DESCRIPTOR_HANDLE dsv = g_cube.dsv_heap->GetCPUDescriptorHandleForHeapStart();
	list->OMSetRenderTargets(1, &rtv, FALSE, &dsv);
	list->ClearDepthStencilView(dsv, D3D12_CLEAR_FLAG_DEPTH, 1.0f, 0, 0, nullptr);

	D3D12_VIEWPORT viewport = {0.0f, 0.0f, static_cast<float>(g_cube.width),
	                           static_cast<float>(g_cube.height), 0.0f, 1.0f};
	D3D12_RECT     scissor  = {0, 0, static_cast<long>(g_cube.width),
	                           static_cast<long>(g_cube.height)};
	list->RSSetViewports(1, &viewport);
	list->RSSetScissorRects(1, &scissor);
	list->SetGraphicsRootSignature(g_cube.root_sig);
	list->SetPipelineState(g_cube.pso);
	list->SetGraphicsRootConstantBufferView(0, g_cube.cb->GetGPUVirtualAddress());
	list->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
	list->IASetVertexBuffers(0, 1, &g_cube.vbv);
	list->IASetIndexBuffer(&g_cube.ibv);
	list->DrawIndexedInstanced(36, 1, 0, 0, 0);
}

} // namespace

// ---------------------------------------------------------------------------------------------
// S3: the cube, offscreen, on our own device, read back to a BMP
// ---------------------------------------------------------------------------------------------

extern "C" __declspec(dllexport) int XCubeS3(const char* log_path) {
	LogOpen(log_path);
	Log("xcube S3: cube pipeline, offscreen, readback");

	EnumerateModules();
	BuildRanges();

	long hr = D3D12CreateDevice(nullptr, D3D_FEATURE_LEVEL_11_0, __uuidof(ID3D12Device),
	                            reinterpret_cast<void**>(&g_device));
	LogHr("D3D12CreateDevice", hr);
	if (FAILED(hr)) { LogClose(); return 1; }

	D3D12_COMMAND_QUEUE_DESC qd = {};
	qd.Type     = D3D12_COMMAND_LIST_TYPE_DIRECT;
	qd.NodeMask = 1;
	hr = g_device->CreateCommandQueue(&qd, __uuidof(ID3D12CommandQueue),
	                                  reinterpret_cast<void**>(&g_queue));
	LogHr("CreateCommandQueue", hr);
	if (FAILED(hr)) { LogClose(); return 1; }
	hr = g_device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, __uuidof(ID3D12CommandAllocator),
	                                      reinterpret_cast<void**>(&g_alloc));
	LogHr("CreateCommandAllocator", hr);
	hr = g_device->CreateCommandList(1, D3D12_COMMAND_LIST_TYPE_DIRECT, g_alloc, nullptr,
	                                 __uuidof(ID3D12GraphicsCommandList),
	                                 reinterpret_cast<void**>(&g_list));
	LogHr("CreateCommandList", hr);
	if (FAILED(hr)) { LogClose(); return 1; }
	hr = g_device->CreateFence(0, D3D12_FENCE_FLAG_NONE, __uuidof(ID3D12Fence),
	                           reinterpret_cast<void**>(&g_fence));
	LogHr("CreateFence", hr);
	g_event = CreateEventA(nullptr, FALSE, FALSE, nullptr);

	g_cube.width  = 640;
	g_cube.height = 360;

	if (!CubeCreateAssets()) { Log("assets failed"); LogClose(); return 2; }
	if (!CubeEnsureDepth(g_cube.width, g_cube.height)) { Log("depth failed"); LogClose(); return 2; }
	if (!CubeCreatePipeline(DXGI_FORMAT_B8G8R8A8_UNORM)) { Log("pipeline failed"); LogClose(); return 2; }

	D3D12_HEAP_PROPERTIES heap = {};
	heap.Type             = D3D12_HEAP_TYPE_DEFAULT;
	heap.CreationNodeMask = 1;
	heap.VisibleNodeMask  = 1;

	D3D12_RESOURCE_DESC desc = {};
	desc.Dimension        = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
	desc.Width            = g_cube.width;
	desc.Height           = g_cube.height;
	desc.DepthOrArraySize = 1;
	desc.MipLevels        = 1;
	desc.Format           = DXGI_FORMAT_B8G8R8A8_UNORM;
	desc.SampleDesc.Count = 1;
	desc.Layout           = D3D12_TEXTURE_LAYOUT_UNKNOWN;
	desc.Flags            = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;

	D3D12_CLEAR_VALUE clear = {};
	clear.Format   = DXGI_FORMAT_B8G8R8A8_UNORM;
	clear.Color[0] = 0.03f;
	clear.Color[1] = 0.04f;
	clear.Color[2] = 0.06f;
	clear.Color[3] = 1.0f;

	ID3D12Resource* target = nullptr;
	hr = g_device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &desc,
	                                       D3D12_RESOURCE_STATE_RENDER_TARGET, &clear,
	                                       __uuidof(ID3D12Resource), reinterpret_cast<void**>(&target));
	LogHr("CreateCommittedResource(RT)", hr);
	if (FAILED(hr)) { LogClose(); return 3; }

	D3D12_DESCRIPTOR_HEAP_DESC hd = {};
	hd.Type           = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
	hd.NumDescriptors = 1;
	ID3D12DescriptorHeap* rtv_heap = nullptr;
	hr = g_device->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap),
	                                    reinterpret_cast<void**>(&rtv_heap));
	LogHr("CreateDescriptorHeap(RTV)", hr);
	if (FAILED(hr)) { LogClose(); return 3; }
	const D3D12_CPU_DESCRIPTOR_HANDLE rtv = rtv_heap->GetCPUDescriptorHandleForHeapStart();
	g_device->CreateRenderTargetView(target, nullptr, rtv);

	g_alloc->Reset();
	g_list->Reset(g_alloc, nullptr);
	const FLOAT bg[4] = {0.03f, 0.04f, 0.06f, 1.0f};
	g_list->ClearRenderTargetView(rtv, bg, 0, nullptr);
	CubeRecord(g_list, rtv, 0.6f);
	hr = g_list->Close();
	LogHr("list->Close", hr);
	ID3D12CommandList* lists[] = {g_list};
	g_queue->ExecuteCommandLists(1, lists);
	Log("cube submitted; fence wait: %s", WaitGpu() ? "ok" : "FAILED");

	int w = 0, h = 0;
	const bool ok = ReadbackToBmp(g_device, g_queue, target, "R:\\xcube_s3_cube.bmp", &w, &h);
	Log("S3 result: %s (%dx%d)", ok ? "wrote s3_cube.bmp" : "readback failed", w, h);
	Log("xcube S3: done");
	LogClose();
	return ok ? 0 : 4;
}

// ---------------------------------------------------------------------------------------------
// S4: take the title's frame
//
// The detour sits on the swap chain's Present -- the call the title already makes, on the queue it
// already drives. Nothing is replaced and nothing is added: the title's own commands are submitted
// first, ours go into the same queue behind them, and the present then flips a frame that contains
// both. If anything here fails, the original Present is still called with its own arguments.
// ---------------------------------------------------------------------------------------------

namespace {

ID3D12CommandAllocator*    g_rtv_alloc = nullptr;
ID3D12GraphicsCommandList* g_rtv_list  = nullptr;
ID3D12DescriptorHeap*      g_rtv_heap  = nullptr;
volatile long              g_draw_errors = 0;
volatile long              g_backbuffer_ready = 0;

bool EnsureBackbufferTargets() {
	if (g_swap_chain == nullptr || g_device == nullptr) {
		return false;
	}
	void* buffer = nullptr;
	const long hr = reinterpret_cast<GetBufferFn>(TableSlot(g_swap_chain, kScGetBuffer))(
	    g_swap_chain, static_cast<unsigned>(g_backbuffer_index), &kIID_ID3D12Resource, &buffer);
	if (FAILED(hr) || buffer == nullptr) {
		static int logged = 0;
		if (logged < 3) {
			LogHr("swapchain->GetBuffer(0)", hr);
			++logged;
		}
		return false;
	}
	ID3D12Resource* resource = static_cast<ID3D12Resource*>(buffer);
	const D3D12_RESOURCE_DESC desc = resource->GetDesc();
	const UINT w = static_cast<UINT>(desc.Width);
	const UINT h = desc.Height;

	if (g_backbuffer == resource && g_cube.width == w && g_cube.height == h) {
		return true;
	}
	Log("backbuffer: %ux%u format=%d (was %ux%u)", w, h, static_cast<int>(desc.Format),
	    g_cube.width, g_cube.height);

	g_cube.width  = w;
	g_cube.height = h;
	g_backbuffer  = resource;  // held by the swap chain; not released here

	if (!CubeEnsureDepth(w, h)) {
		return false;
	}
	if (g_cube.pso == nullptr || g_cube.format != desc.Format) {
		if (!CubeCreatePipeline(desc.Format)) {
			return false;
		}
	}
	if (g_rtv_heap == nullptr) {
		D3D12_DESCRIPTOR_HEAP_DESC hd = {};
		hd.Type           = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
		hd.NumDescriptors = 1;
		const long hr2 = g_device->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap),
		                                               reinterpret_cast<void**>(&g_rtv_heap));
		LogHr("CreateDescriptorHeap(RTV backbuffer)", hr2);
		if (FAILED(hr2)) {
			return false;
		}
	}
	g_device->CreateRenderTargetView(resource, nullptr,
	                                 g_rtv_heap->GetCPUDescriptorHandleForHeapStart());
	return true;
}

void DrawIntoTitleFrame() {
	if (g_queue == nullptr || g_device == nullptr || !EnsureBackbufferTargets()) {
		return;
	}
	if (g_rtv_alloc == nullptr) {
		const long hr = g_device->CreateCommandAllocator(
		    D3D12_COMMAND_LIST_TYPE_DIRECT, __uuidof(ID3D12CommandAllocator),
		    reinterpret_cast<void**>(&g_rtv_alloc));
		LogHr("CreateCommandAllocator(present)", hr);
		if (FAILED(hr)) {
			return;
		}
	}
	if (g_rtv_list == nullptr) {
		const long hr = g_device->CreateCommandList(1, D3D12_COMMAND_LIST_TYPE_DIRECT, g_rtv_alloc,
		                                           nullptr, __uuidof(ID3D12GraphicsCommandList),
		                                           reinterpret_cast<void**>(&g_rtv_list));
		LogHr("CreateCommandList(present)", hr);
		if (FAILED(hr)) {
			return;
		}
		g_rtv_list->Close();
	}
	if (FAILED(g_rtv_alloc->Reset()) || FAILED(g_rtv_list->Reset(g_rtv_alloc, nullptr))) {
		InterlockedIncrement(&g_draw_errors);
		return;
	}

	const D3D12_CPU_DESCRIPTOR_HANDLE rtv = g_rtv_heap->GetCPUDescriptorHandleForHeapStart();
	D3D12_RESOURCE_BARRIER barrier = {};
	barrier.Type                   = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
	barrier.Transition.pResource   = g_backbuffer;
	barrier.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
	barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
	barrier.Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
	g_rtv_list->ResourceBarrier(1, &barrier);

	const float time = static_cast<float>(GetTickCount64() % 1000000ull) / 1000.0f;
	CubeRecord(g_rtv_list, rtv, time);

	barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
	barrier.Transition.StateAfter  = D3D12_RESOURCE_STATE_PRESENT;
	g_rtv_list->ResourceBarrier(1, &barrier);

	if (FAILED(g_rtv_list->Close())) {
		InterlockedIncrement(&g_draw_errors);
		return;
	}
	ID3D12CommandList* lists[] = {g_rtv_list};
	g_queue->ExecuteCommandLists(1, lists);
	const long n = InterlockedIncrement(&g_frames);
	if (n == 1 || (n % 240) == 0) {
		Log("drew cube into title frame #%ld", n);
	}
}

long __stdcall PresentDetour(void* self, unsigned sync, unsigned flags) {
	if (g_on != 0) {
		DrawIntoTitleFrame();
	}
	return reinterpret_cast<PresentFn>(g_present_original)(self, sync, flags);
}

} // namespace

extern "C" __declspec(dllexport) long XCubeFrames() {
	return g_frames;
}

extern "C" __declspec(dllexport) int XCubeS4(const char* log_path) {
	LogOpen(log_path);
	Log("xcube S4: hook the title's Present and draw the cube into its frame");

	EnumerateModules();
	BuildRanges();

	const int xgs = ModuleIndexByName("xgs12.dll");
	if (xgs < 0) {
		Log("xgs12.dll not loaded");
		LogClose();
		return 1;
	}

	// 1. the swap chain
	CensusScan();
	SortHits();
	for (int i = 0; i < kMaxHits && g_swap_chain == nullptr; ++i) {
		if (g_hits[i].table == 0 || g_hits[i].sample == 0) {
			break;
		}
		void* sc = nullptr;
		if (SUCCEEDED(QI(reinterpret_cast<void*>(g_hits[i].sample), &kIID_IDXGISwapChain, &sc)) &&
		    sc != nullptr) {
			g_swap_chain = sc;
			Log("swap chain = 0x%llx", static_cast<unsigned long long>(
			                              reinterpret_cast<uintptr_t>(sc)));
		}
	}
	if (g_swap_chain == nullptr) {
		Log("no swap chain");
		LogClose();
		return 2;
	}

	// 2. its device
	void* device = nullptr;
	long  hr = reinterpret_cast<long(__stdcall*)(void*, const GUID*, void**)>(
	              TableSlot(g_swap_chain, kScGetDevice))(g_swap_chain, &kIID_ID3D12Device, &device);
	LogHr("swapchain->GetDevice", hr);
	if (FAILED(hr) || device == nullptr) {
		LogClose();
		return 3;
	}
	g_device = static_cast<ID3D12Device*>(device);
	Log("title device = 0x%llx", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(device)));

	// 3. the title's queue: the same class table every queue of this kind shares
	{
		const uintptr_t qtable = g_modules[xgs].base + 0x95990;
		int picked = 0;
		for (int i = 0; i < kMaxHits; ++i) {
			if (g_hits[i].table != qtable || g_hits[i].sample == 0) {
				continue;
			}
			g_queue = reinterpret_cast<ID3D12CommandQueue*>(g_hits[i].sample);
			++picked;
			Log("queue candidate 0x%llx refcount=%u",
			    static_cast<unsigned long long>(g_hits[i].sample),
			    *reinterpret_cast<unsigned*>(g_hits[i].sample + 12));
			break;
		}
		if (g_queue == nullptr) {
			Log("no queue object; cannot submit");
			LogClose();
			return 4;
		}
	}
	{
		hr = g_device->CreateFence(0, D3D12_FENCE_FLAG_NONE, __uuidof(ID3D12Fence),
		                           reinterpret_cast<void**>(&g_fence));
		LogHr("CreateFence", hr);
		g_event = CreateEventA(nullptr, FALSE, FALSE, nullptr);
	}

	// 4. the cube
	if (!CubeCreateAssets()) {
		Log("assets failed");
		LogClose();
		return 5;
	}
	if (!EnsureBackbufferTargets()) {
		Log("backbuffer targets failed");
		LogClose();
		return 6;
	}

	// 5. the hook. Slot 8 of the swap chain's class table is Present; the table is the UMD's, shared
	//    by every swap chain in the process, and the detour calls the original it displaced.
	g_present_slot     = reinterpret_cast<void**>(*reinterpret_cast<void**>(g_swap_chain));
	g_present_original = g_present_slot[kScPresent];
	Log("swap chain table = 0x%llx  Present slot = 0x%llx (rva 0x%llx)",
	    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(g_present_slot)),
	    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(g_present_original)),
	    static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(g_present_original) -
	                                    g_modules[xgs].base));
	{
		DWORD old = 0;
		if (VirtualProtect(&g_present_slot[kScPresent], sizeof(void*), PAGE_READWRITE, &old) == 0) {
			Log("VirtualProtect failed on the Present slot");
			LogClose();
			return 7;
		}
		g_present_slot[kScPresent] = reinterpret_cast<void*>(&PresentDetour);
		VirtualProtect(&g_present_slot[kScPresent], sizeof(void*), old, &old);
		FlushInstructionCache(GetCurrentProcess(), &g_present_slot[kScPresent], sizeof(void*));
	}
	g_on = 1;
	Log("Present hooked: the cube now lands in the title's own frame");
	Log("xcube S4: armed");
	LogClose();
	return 0;
}

extern "C" __declspec(dllexport) int XCubeStop() {
	if (g_present_slot != nullptr && g_present_original != nullptr) {
		DWORD old = 0;
		if (VirtualProtect(&g_present_slot[kScPresent], sizeof(void*), PAGE_READWRITE, &old) != 0) {
			g_present_slot[kScPresent] = g_present_original;
			VirtualProtect(&g_present_slot[kScPresent], sizeof(void*), old, &old);
			FlushInstructionCache(GetCurrentProcess(), &g_present_slot[kScPresent], sizeof(void*));
		}
		g_present_slot = nullptr;
	}
	g_on = 0;
	return 0;
}

// ---------------------------------------------------------------------------------------------
// the whole thing, for when it is started as a program
// ---------------------------------------------------------------------------------------------

extern "C" __declspec(dllexport) int XCubeRun(const char* log_path) {
	const int rc = XCubeS4(log_path);
	if (rc != 0) {
		return rc;
	}
	// The hook does the drawing from the title's own present; this thread only reports.
	for (;;) {
		Sleep(5000);
		LogAppend(log_path);
		Log("xcube: frames=%ld errors=%ld", g_frames, g_draw_errors);
		LogClose();
	}
}

int main(int argc, char** argv) {
	const char* log = (argc > 1) ? argv[1] : "R:\\xcube.log";
	return XCubeRun(log);
}
