// xcube_exe.cpp -- a standalone native .exe that takes over the title's D3D12.x renderer and draws
// a rotating 3D cube. No exports to call, no Lua in the render path: map the image, jump to its
// entry point, and it installs itself.
//
//   local h = pe.load("R:\\xcube.exe")     -- custom PE host, hand-maps PE32+
//   -- nothing else. the entry point does the rest.
//
// The image is a PE32+ executable with no CRT start-up: the loader maps it, applies relocations,
// binds its imports (kernel32, ws2_32, d3d12_x) and calls XCubeEntry on a fresh thread. From there
// everything runs on the title's own GPU objects.
//
// What is proven on this console before this file was written:
//
//   xgs12+0x95990 is the command queue class table. Slot 10 is ExecuteCommandLists, slot 30 is the
//   old PresentX wrapper, and slot 32 (rva 0x220e0) is the entry the title's frame loop actually
//   calls once per frame. Disassembly of 0x220e0 shows:
//
//       mov eax,[rcx+8] / and eax,7        ; queue -> m_DeviceIndex -> per-device context
//       ... [rsi+8] with stride 0x48 ...   ; pPlaneParameters[].ResourceCount
//       ... [r9], [r9+4], [r9+0x18] ...    ; D3D12XBOX_PRESENT_PARAMETERS
//
//   which is PresentX(UINT PlaneCount, const D3D12XBOX_PRESENT_PLANE_PARAMETERS*,
//   const D3D12XBOX_PRESENT_PARAMETERS*) -- the same signature the GDK header declares. And
//   D3D12XBOX_PRESENT_PLANE_PARAMETERS is 0x48 bytes with ppResources at +0x10, so the resource
//   the title is about to display is readable straight out of the call arguments.
//
// So: patch that one slot. When the title presents, record a cube into the resource it is about to
// present, submit it on the *same* queue the title presented on, restore the resource state, and
// let the original PresentX carry on. Nothing is created but geometry, a PSO and a depth target;
// no device, no swap chain, no present, no second display owner. If anything fails the module
// simply passes calls through and the title is untouched.
//
// Resolution is taken from the resource itself, so this does not care whether the title runs at
// 720p, 900p or 1080p, and it follows a resize without being told about it.
//
// Load with the PE host, then call XCubeStart once (that one call is the only Lua involvement --
// everything after it is native and driven by the title's own present):
//
//   local h = pe.load("R:\\xcube2.dll", {})
//   pe.call(h, "XCubeStart", "int", {})
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

// The Xbox header, not the Windows SDK one. Their method tables disagree in exactly one dangerous
// place: the SDK's ID3D12Device::CreateCommandList passes (nodeMask, type, ...), while this build's
// table entry is CreateCommandListX(desc*, ...). Compiling against <d3d12.h> therefore handed the
// driver a pointer of 1 and took the VM down on the call right after the allocator. Everything
// below is compiled against the layout the console actually ships.
#include <d3d12_x.h>

#include <stdarg.h>
#include <string.h>
#include <stdint.h>

#include "shaders.h"

// ---------------------------------------------------------------------------------------------
// reporting
// ---------------------------------------------------------------------------------------------

// The image is hand-mapped, so DllMain and CRT init never run. Keep everything below self-contained:
// these are the only runtime-library entry points the compiler may emit on its own.
// The only runtime-library symbol the compiler emits on its own here is memset (for the zeroed
// D3D12 descriptors). /ALTERNATENAME in the build script points it at this, so the image stays
// independent of any CRT startup that a hand-mapped PE never performs.
extern "C" void* __cdecl XCubeZero(void* dst, int value, size_t count) {
	volatile unsigned char* p = static_cast<volatile unsigned char*>(dst);
	for (size_t i = 0; i < count; ++i) {
		p[i] = static_cast<unsigned char>(value);
	}
	return dst;
}

// memcpy the same way: the compiler emits it for the constant-buffer and geometry uploads, and a
// hand-mapped image has no CRT to satisfy it from.
extern "C" void* __cdecl XCubeCopy(void* dst, const void* src, size_t count) {
	volatile unsigned char*       d = static_cast<volatile unsigned char*>(dst);
	const volatile unsigned char* s = static_cast<const volatile unsigned char*>(src);
	for (size_t i = 0; i < count; ++i) {
		d[i] = s[i];
	}
	return dst;
}

// The MSVC float-used marker. Emitted by any translation unit that touches floating point when the
// CRT is not linked; defining it here keeps /NODEFAULTLIB honest.
extern "C" int _fltused = 0;

// sin/cos/tan without the CRT's floating-point runtime: reduce to [-pi, pi] and evaluate a short
// Taylor series. Six digits is far more than a cube needs.
namespace {

const float kPi    = 3.14159265358979f;
const float kTwoPi = 6.28318530717959f;

float SinF(float x) {
	const int turns = static_cast<int>(x / kTwoPi);
	x -= static_cast<float>(turns) * kTwoPi;
	if (x > kPi) {
		x -= kTwoPi;
	} else if (x < -kPi) {
		x += kTwoPi;
	}
	const float x2 = x * x;
	const float x3 = x2 * x;
	const float x5 = x3 * x2;
	const float x7 = x5 * x2;
	const float x9 = x7 * x2;
	return x - x3 / 6.0f + x5 / 120.0f - x7 / 5040.0f + x9 / 362880.0f;
}

float CosF(float x) { return SinF(x + kPi * 0.5f); }

float TanF(float x) {
	const float c = CosF(x);
	return c == 0.0f ? 0.0f : SinF(x) / c;
}

const char* kHost = "10.168.168.15";
const int   kPort = 9009;

volatile long          g_busy     = 0;
volatile unsigned long long g_frames = 0;
volatile unsigned long long g_drawn  = 0;
volatile unsigned long long g_skipped = 0;

int Append(char* out, int at, const char* text) {
	while (*text != 0) {
		out[at++] = *text++;
	}
	return at;
}

int AppendDec(char* out, int at, unsigned long long v) {
	char tmp[24];
	int  n = 0;
	do {
		tmp[n++] = static_cast<char>('0' + (v % 10));
		v /= 10;
	} while (v != 0 && n < 24);
	while (n > 0) {
		out[at++] = tmp[--n];
	}
	return at;
}

int AppendHex(char* out, int at, unsigned long long v) {
	static const char kHex[] = "0123456789abcdef";
	char tmp[16];
	int  n = 0;
	do {
		tmp[n++] = kHex[v & 0xF];
		v >>= 4;
	} while (v != 0 && n < 16);
	while (n > 0) {
		out[at++] = tmp[--n];
	}
	return at;
}

int StrLen(const char* s) {
	int n = 0;
	while (s[n] != 0) {
		++n;
	}
	return n;
}

// One short line per call. A fixed-tag append formatter keeps this independent of the CRT's printf,
// which a hand-mapped image has no business assuming.
void Say(const char* tag, const char* fmt, ...) {
	char body[420];
	int  n = Append(body, 0, tag);
	body[n++] = ' ';

	va_list args;
	va_start(args, fmt);
	for (const char* p = fmt; *p != 0 && n < 380; ++p) {
		if (*p != '%') {
			body[n++] = *p;
			continue;
		}
		++p;
		switch (*p) {
			case 's': {
				const char* s = va_arg(args, const char*);
				n = Append(body, n, s != nullptr ? s : "(null)");
				break;
			}
			case 'd': n = AppendDec(body, n, static_cast<unsigned long long>(va_arg(args, int))); break;
			case 'u': n = AppendDec(body, n, va_arg(args, unsigned int)); break;
			case 'x': n = AppendHex(body, n, va_arg(args, unsigned int)); break;
			case 'X': n = AppendHex(body, n, va_arg(args, unsigned long long)); break;
			case 'f': {
				const double d = va_arg(args, double);
				int          whole = static_cast<int>(d);
				int          frac  = static_cast<int>((d - whole) * 1000.0);
				if (frac < 0) { body[n++] = '-'; whole = -whole; frac = -frac; }
				n = AppendDec(body, n, static_cast<unsigned long long>(whole));
				body[n++] = '.';
				body[n++] = static_cast<char>('0' + (frac / 100) % 10);
				body[n++] = static_cast<char>('0' + (frac / 10) % 10);
				body[n++] = static_cast<char>('0' + frac % 10);
				break;
			}
			case '%': body[n++] = '%'; break;
			default: body[n++] = *p; break;
		}
	}
	va_end(args);

	body[n++] = '\n';

	WSADATA wsa;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
		return;
	}
	const SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (s != INVALID_SOCKET) {
		sockaddr_in sa = {};
		sa.sin_family      = AF_INET;
		sa.sin_port        = htons(static_cast<unsigned short>(kPort));
		sa.sin_addr.s_addr = inet_addr(kHost);
		if (connect(s, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
			const char* hdr = "PUSH cube.txt\n";
			send(s, hdr, StrLen(hdr), 0);
			send(s, body, n, 0);
		}
		closesocket(s);
	}
	WSACleanup();
}

} // namespace

namespace {

// ---------------------------------------------------------------------------------------------
// geometry and matrices (identical to the offscreen S3 test, which is the layout the shaders expect)
// ---------------------------------------------------------------------------------------------

struct Vec3 { float x, y, z; };

struct Vertex {
	float pos[3];
	float nrm[3];
	float col[4];
};

Vertex   g_vertices[24];
uint16_t g_indices[36];

const float kHalf = 0.7f;

void BuildCubeGeometry() {
	const float h = kHalf;
	const Vec3  corners[8] = {{-h, -h, -h}, {h, -h, -h}, {h, h, -h}, {-h, h, -h},
	                          {-h, -h, h},  {h, -h, h},  {h, h, h},  {-h, h, h}};
	struct Face { int a, b, c, d; Vec3 n; float col[3]; };
	const Face faces[6] = {
	    {0, 1, 2, 3, {0, 0, -1}, {0.95f, 0.30f, 0.25f}},
	    {4, 5, 6, 7, {0, 0, 1}, {0.25f, 0.55f, 0.95f}},
	    {0, 4, 7, 3, {-1, 0, 0}, {0.95f, 0.75f, 0.20f}},
	    {1, 5, 6, 2, {1, 0, 0}, {0.30f, 0.85f, 0.45f}},
	    {3, 2, 6, 7, {0, 1, 0}, {0.80f, 0.40f, 0.90f}},
	    {0, 1, 5, 4, {0, -1, 0}, {0.35f, 0.80f, 0.85f}},
	};
	for (int f = 0; f < 6; ++f) {
		const int quad[4] = {faces[f].a, faces[f].b, faces[f].c, faces[f].d};
		for (int v = 0; v < 4; ++v) {
			Vertex&       out = g_vertices[f * 4 + v];
			const Vec3&   c   = corners[quad[v]];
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

Mat4 MatIdentity() {
	Mat4 r = {{1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1}};
	return r;
}

Mat4 MatRotationY(float a) {
	const float c = CosF(a), s = SinF(a);
	Mat4        r = MatIdentity();
	r.m[0] = c; r.m[2] = -s;
	r.m[8] = s; r.m[10] = c;
	return r;
}

Mat4 MatRotationX(float a) {
	const float c = CosF(a), s = SinF(a);
	Mat4        r = MatIdentity();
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
	const float f = 1.0f / TanF(fov_y * 0.5f);
	Mat4        r = {{0}};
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

// ---------------------------------------------------------------------------------------------
// state
// ---------------------------------------------------------------------------------------------

struct RtvEntry {
	ID3D12Resource*           resource;
	D3D12_CPU_DESCRIPTOR_HANDLE handle;
	DXGI_FORMAT               format;
};

const int kMaxTargets = 8;

// Ring depth for both the scene passes and the present-time blit. Three is enough: the present
// takes a list and advances the slot, so a slot is only reused after two more presents.
const int kRing = 3;

ID3D12Device*              g_device    = nullptr;
ID3D12CommandAllocator*    g_copy_alloc[kRing] = {};
ID3D12GraphicsCommandList* g_copy_list[kRing]  = {};
int                        g_copy_slot = 0;

ID3D12RootSignature*  g_root  = nullptr;
ID3D12PipelineState*  g_pso   = nullptr;
ID3D12Resource*       g_vb    = nullptr;
ID3D12Resource*       g_ib    = nullptr;
ID3D12Resource*       g_cb    = nullptr;
SceneConstants*       g_cb_data = nullptr;
D3D12_VERTEX_BUFFER_VIEW g_vbv = {};
D3D12_INDEX_BUFFER_VIEW  g_ibv = {};

ID3D12Resource*        g_depth    = nullptr;
ID3D12DescriptorHeap*  g_dsv_heap = nullptr;
UINT                   g_depth_w  = 0;
UINT                   g_depth_h  = 0;

ID3D12DescriptorHeap*  g_rtv_heap = nullptr;
UINT                   g_rtv_size = 0;
RtvEntry               g_targets[kMaxTargets] = {};
int                    g_target_count = 0;
DXGI_FORMAT            g_pso_format = DXGI_FORMAT_UNKNOWN;

volatile long          g_ready = 0;
volatile long          g_wait_timeouts = 0;
// Cleared by XCubeStop. A stopped image stays mapped with its threads parked, so without this the
// heartbeat would keep reporting frozen counters for the rest of the title's life and make the log
// read as if two renderers were live.
volatile long          g_hb_run = 1;

bool Ok(long hr) { return hr >= 0; }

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
	const long      hr = device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &desc,
	                                                     D3D12_RESOURCE_STATE_GENERIC_READ, nullptr,
	                                                     __uuidof(ID3D12Resource),
	                                                     reinterpret_cast<void**>(&resource));
	if (!Ok(hr) || resource == nullptr) {
		Say("CUBE", "upload buffer failed hr=0x%x", static_cast<unsigned>(hr));
		return nullptr;
	}
	if (mapped != nullptr) {
		const D3D12_RANGE none = {0, 0};
		resource->Map(0, &none, mapped);
	}
	return resource;
}

bool CreatePipeline(DXGI_FORMAT format) {
	if (g_root == nullptr) {
		D3D12_ROOT_PARAMETER param = {};
		param.ParameterType             = D3D12_ROOT_PARAMETER_TYPE_CBV;
		param.Descriptor.ShaderRegister = 0;
		param.Descriptor.RegisterSpace  = 0;
		param.ShaderVisibility          = D3D12_SHADER_VISIBILITY_ALL;

		D3D12_ROOT_SIGNATURE_DESC desc = {};
		desc.NumParameters     = 1;
		desc.pParameters       = &param;
		desc.NumStaticSamplers = 0;
		desc.pStaticSamplers   = nullptr;
		desc.Flags = D3D12_ROOT_SIGNATURE_FLAG_ALLOW_INPUT_ASSEMBLER_INPUT_LAYOUT |
		             D3D12_ROOT_SIGNATURE_FLAG_DENY_HULL_SHADER_ROOT_ACCESS |
		             D3D12_ROOT_SIGNATURE_FLAG_DENY_DOMAIN_SHADER_ROOT_ACCESS |
		             D3D12_ROOT_SIGNATURE_FLAG_DENY_GEOMETRY_SHADER_ROOT_ACCESS;

		ID3DBlob* blob  = nullptr;
		ID3DBlob* error = nullptr;
		long      hr    = D3D12SerializeRootSignature(&desc, D3D_ROOT_SIGNATURE_VERSION_1, &blob, &error);
		if (!Ok(hr) || blob == nullptr) {
			Say("CUBE", "D3D12SerializeRootSignature failed hr=0x%x", static_cast<unsigned>(hr));
			if (error != nullptr) {
				error->Release();
			}
			return false;
		}
		hr = g_device->CreateRootSignature(0, blob->GetBufferPointer(), blob->GetBufferSize(),
		                                   __uuidof(ID3D12RootSignature),
		                                   reinterpret_cast<void**>(&g_root));
		blob->Release();
		if (error != nullptr) {
			error->Release();
		}
		Say("CUBE", "CreateRootSignature hr=0x%x", static_cast<unsigned>(hr));
		if (!Ok(hr)) {
			return false;
		}
	}

	if (g_pso != nullptr && g_pso_format == format) {
		return true;
	}
	if (g_pso != nullptr) {
		g_pso->Release();
		g_pso = nullptr;
	}

	D3D12_INPUT_ELEMENT_DESC layout[] = {
	    {"POSITION", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 0, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
	    {"NORMAL", 0, DXGI_FORMAT_R32G32B32_FLOAT, 0, 12, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
	    {"COLOR", 0, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 24, D3D12_INPUT_CLASSIFICATION_PER_VERTEX_DATA, 0},
	};

	D3D12_GRAPHICS_PIPELINE_STATE_DESC desc = {};
	desc.pRootSignature        = g_root;
	desc.VS.pShaderBytecode    = kCubeVS;
	desc.VS.BytecodeLength     = kCubeVS_size;
	desc.PS.pShaderBytecode    = kCubePS;
	desc.PS.BytecodeLength     = kCubePS_size;
	desc.InputLayout.pInputElementDescs = layout;
	desc.InputLayout.NumElements        = 3;
	desc.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
	desc.RTVFormats[0]         = format;
	desc.NumRenderTargets      = 1;
	desc.DSVFormat             = DXGI_FORMAT_D32_FLOAT;
	desc.SampleDesc.Count      = 1;
	desc.SampleMask            = 0xFFFFFFFFu;
	desc.RasterizerState.FillMode              = D3D12_FILL_MODE_SOLID;
	desc.RasterizerState.CullMode              = D3D12_CULL_MODE_BACK;
	desc.RasterizerState.FrontCounterClockwise = FALSE;
	desc.RasterizerState.DepthClipEnable       = TRUE;
	desc.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
	desc.DepthStencilState.DepthEnable    = TRUE;
	desc.DepthStencilState.DepthWriteMask = D3D12_DEPTH_WRITE_MASK_ALL;
	desc.DepthStencilState.DepthFunc      = D3D12_COMPARISON_FUNC_LESS;

	const long hr = g_device->CreateGraphicsPipelineState(&desc, __uuidof(ID3D12PipelineState),
	                                                      reinterpret_cast<void**>(&g_pso));
	Say("CUBE", "CreateGraphicsPipelineState hr=0x%x format=%u", static_cast<unsigned>(hr),
	    static_cast<unsigned>(format));
	if (!Ok(hr)) {
		return false;
	}
	g_pso_format = format;
	return true;
}

bool EnsureDepth(UINT width, UINT height) {
	if (g_depth != nullptr && g_depth_w == width && g_depth_h == height) {
		return true;
	}
	if (g_depth != nullptr) {
		g_depth->Release();
		g_depth = nullptr;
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
	                                                  reinterpret_cast<void**>(&g_depth));
	if (!Ok(hr) || g_depth == nullptr) {
		Say("CUBE", "depth failed hr=0x%x", static_cast<unsigned>(hr));
		return false;
	}
	if (g_dsv_heap == nullptr) {
		D3D12_DESCRIPTOR_HEAP_DESC hd = {};
		hd.Type           = D3D12_DESCRIPTOR_HEAP_TYPE_DSV;
		hd.NumDescriptors = 1;
		const long hr2 = g_device->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap),
		                                                reinterpret_cast<void**>(&g_dsv_heap));
		if (!Ok(hr2)) {
			Say("CUBE", "dsv heap failed hr=0x%x", static_cast<unsigned>(hr2));
			return false;
		}
	}
	g_device->CreateDepthStencilView(g_depth, nullptr, g_dsv_heap->GetCPUDescriptorHandleForHeapStart());
	g_depth_w = width;
	g_depth_h = height;
	return true;
}

// Find or create the RTV for the resource the title is about to present. The title may rotate
// between two back buffers, so this keeps a small cache keyed on the resource pointer.
bool TargetView(ID3D12Resource* resource, D3D12_CPU_DESCRIPTOR_HANDLE* out, DXGI_FORMAT* out_format,
                UINT* out_w, UINT* out_h) {
	for (int i = 0; i < g_target_count; ++i) {
		if (g_targets[i].resource == resource) {
			*out        = g_targets[i].handle;
			*out_format = g_targets[i].format;
			const D3D12_RESOURCE_DESC desc = resource->GetDesc();
			*out_w = static_cast<UINT>(desc.Width);
			*out_h = desc.Height;
			return true;
		}
	}
	if (g_target_count >= kMaxTargets) {
		return false;
	}
	const D3D12_RESOURCE_DESC desc = resource->GetDesc();
	if (desc.Dimension != D3D12_RESOURCE_DIMENSION_TEXTURE2D) {
		Say("CUBE", "target is not a texture (dim=%u)", static_cast<unsigned>(desc.Dimension));
		return false;
	}
	if (g_rtv_heap == nullptr) {
		D3D12_DESCRIPTOR_HEAP_DESC hd = {};
		hd.Type           = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
		hd.NumDescriptors = kMaxTargets;
		const long hr = g_device->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap),
		                                               reinterpret_cast<void**>(&g_rtv_heap));
		if (!Ok(hr)) {
			Say("CUBE", "rtv heap failed hr=0x%x", static_cast<unsigned>(hr));
			return false;
		}
		g_rtv_size = g_device->GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_RTV);
	}
	D3D12_CPU_DESCRIPTOR_HANDLE handle = g_rtv_heap->GetCPUDescriptorHandleForHeapStart();
	handle.ptr += static_cast<SIZE_T>(g_rtv_size) * static_cast<SIZE_T>(g_target_count);
	g_device->CreateRenderTargetView(resource, nullptr, handle);

	RtvEntry& e = g_targets[g_target_count++];
	e.resource  = resource;
	e.handle    = handle;
	e.format    = desc.Format;

	*out        = handle;
	*out_format = desc.Format;
	*out_w      = static_cast<UINT>(desc.Width);
	*out_h      = desc.Height;
	Say("CUBE", "new target #%d %ux%u fmt=%u", g_target_count - 1, *out_w, *out_h,
	    static_cast<unsigned>(desc.Format));
	return true;
}

bool Init(void* queue) {
	if (g_device == nullptr) {
		ID3D12CommandQueue* q = static_cast<ID3D12CommandQueue*>(queue);
		q->GetDevice(__uuidof(ID3D12Device), reinterpret_cast<void**>(&g_device));
		if (g_device == nullptr) {
			Say("CUBE", "queue->GetDevice returned null");
			return false;
		}
		Say("CUBE", "device=0x%X queue=0x%X", reinterpret_cast<unsigned long long>(g_device),
		    reinterpret_cast<unsigned long long>(queue));
	}

	for (int i = 0; i < kRing; ++i) {
		long hr = g_device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT,
		                                           __uuidof(ID3D12CommandAllocator),
		                                           reinterpret_cast<void**>(&g_copy_alloc[i]));
		if (!Ok(hr)) {
			Say("CUBE", "copy allocator %u hr=0x%x", static_cast<unsigned>(i), static_cast<unsigned>(hr));
			return false;
		}
		// Logged before the call as well as after: if a step takes the VM down, the last line names it.
		Say("CUBE", "-> CreateCommandList %u", static_cast<unsigned>(i));
		hr = g_device->CreateCommandList(1, D3D12_COMMAND_LIST_TYPE_DIRECT, g_copy_alloc[i], nullptr,
		                                 __uuidof(ID3D12GraphicsCommandList),
		                                 reinterpret_cast<void**>(&g_copy_list[i]));
		if (!Ok(hr)) {
			Say("CUBE", "copy list %u hr=0x%x", static_cast<unsigned>(i), static_cast<unsigned>(hr));
			return false;
		}
		// A newly created command list is already in the recording state; close it so it can be reset.
		hr = g_copy_list[i]->Close();
		if (!Ok(hr)) {
			Say("CUBE", "copy list close %u hr=0x%x", static_cast<unsigned>(i), static_cast<unsigned>(hr));
			return false;
		}
	}
	Say("CUBE", "copy ring ready");

	BuildCubeGeometry();
	void* vb_map = nullptr;
	void* ib_map = nullptr;
	g_vb = CreateUploadBuffer(g_device, sizeof(g_vertices), &vb_map);
	g_ib = CreateUploadBuffer(g_device, sizeof(g_indices), &ib_map);
	g_cb = CreateUploadBuffer(g_device, sizeof(SceneConstants), reinterpret_cast<void**>(&g_cb_data));
	if (g_vb == nullptr || g_ib == nullptr || g_cb == nullptr || vb_map == nullptr || ib_map == nullptr) {
		return false;
	}
	memcpy(vb_map, g_vertices, sizeof(g_vertices));
	memcpy(ib_map, g_indices, sizeof(g_indices));
	g_vbv.BufferLocation = g_vb->GetGPUVirtualAddress();
	g_vbv.SizeInBytes    = sizeof(g_vertices);
	g_vbv.StrideInBytes  = sizeof(Vertex);
	g_ibv.BufferLocation = g_ib->GetGPUVirtualAddress();
	g_ibv.SizeInBytes    = sizeof(g_indices);
	g_ibv.Format         = DXGI_FORMAT_R16_UINT;
	return true;
}


// Record and submit the cube into `target`. The resource state loop is closed: whatever the title
// left the back buffer in (PRESENT, because it is about to present it) is restored before we return,
// so the title's own present sees exactly the state it wrote.
// ---------------------------------------------------------------------------------------------
// the overlay scene: its own render target, its own allocator, its own thread, its own cadence
// ---------------------------------------------------------------------------------------------
//
// The title's present is the only legal way anything reaches the display (a present from injected
// code on its own queue takes the VM down -- measured), so this cannot be a second presenter. What
// it can be, and now is, is a renderer that does not live on the title's thread:
//
//   * a worker thread records the whole scene -- black background, then the cube -- into a private
//     render target at roughly 60 Hz, on its own allocator and list;
//   * the title's present does no drawing at all. It hands the newest recorded list to the GPU and
//     blits the private target into the back buffer it is about to show.
//
// So the animation advances on this module's clock, not the title's frame rate, and the title's own
// picture is replaced rather than drawn over: the overlay owns the screen, the game keeps running
// underneath with its Lua state untouched.

ID3D12Resource*             g_scene        = nullptr;
ID3D12DescriptorHeap*       g_scene_heap   = nullptr;
D3D12_CPU_DESCRIPTOR_HANDLE g_scene_rtv    = {};
// No fences anywhere: on this build the queue's Signal/Wait/SetMarker entries are `ret 0` stubs
// (xgs12+0x0ec10), so a fence never advances and every wait was a 200 ms timeout inside the title's
// present -- which is what froze, and then took down, the game. Work is instead handed over through
// a small ring of allocator/list pairs and never waited on.
ID3D12CommandAllocator*     g_scene_alloc[kRing] = {};
ID3D12GraphicsCommandList*  g_scene_list[kRing]  = {};
int                         g_scene_slot  = 0;
volatile long               g_scene_beat  = 0;
UINT                        g_scene_w      = 0;
UINT                        g_scene_h      = 0;
DXGI_FORMAT                 g_scene_format = DXGI_FORMAT_UNKNOWN;
volatile long               g_scene_ready  = 0;  // 1 = a closed list is waiting for the present hook
volatile long               g_scene_frames = 0;
volatile long               g_scene_running = 1;
bool                        g_have_scene   = false;
bool                        g_size_warned  = false;

void RecordCube(ID3D12GraphicsCommandList* list, D3D12_CPU_DESCRIPTOR_HANDLE rtv, float time,
                UINT width, UINT height) {
	if (g_cb_data != nullptr) {
		const float aspect = height > 0 ? static_cast<float>(width) / static_cast<float>(height) : 1.0f;
		const Mat4  world  = MatMul(MatRotationX(time * 0.55f), MatRotationY(time * 0.9f));
		const Mat4  view   = MatTranslation(0.0f, 0.0f, 3.4f);
		const Mat4  proj   = MatPerspective(1.05f, aspect, 0.1f, 20.0f);
		const Mat4  mvp    = MatMul(MatMul(world, view), proj);
		memcpy(g_cb_data->mvp, mvp.m, sizeof(mvp.m));
		memcpy(g_cb_data->world, world.m, sizeof(world.m));
		g_cb_data->light[0] = 0.45f;
		g_cb_data->light[1] = 0.75f;
		g_cb_data->light[2] = -0.5f;
		g_cb_data->light[3] = 0.25f;
		g_cb_data->tint[0]  = 1.0f;
		g_cb_data->tint[1]  = 1.0f;
		g_cb_data->tint[2]  = 1.0f;
		g_cb_data->tint[3]  = time;
	}

	const FLOAT black[4] = {0.02f, 0.03f, 0.05f, 1.0f};
	list->ClearRenderTargetView(rtv, black, 0, nullptr);

	const D3D12_CPU_DESCRIPTOR_HANDLE dsv = g_dsv_heap->GetCPUDescriptorHandleForHeapStart();
	list->OMSetRenderTargets(1, &rtv, FALSE, &dsv);
	list->ClearDepthStencilView(dsv, D3D12_CLEAR_FLAG_DEPTH, 1.0f, 0, 0, nullptr);

	D3D12_VIEWPORT viewport = {0.0f, 0.0f, static_cast<float>(width), static_cast<float>(height), 0.0f, 1.0f};
	D3D12_RECT     scissor  = {0, 0, static_cast<long>(width), static_cast<long>(height)};
	list->RSSetViewports(1, &viewport);
	list->RSSetScissorRects(1, &scissor);
	list->SetGraphicsRootSignature(g_root);
	list->SetPipelineState(g_pso);
	list->SetGraphicsRootConstantBufferView(0, g_cb->GetGPUVirtualAddress());
	list->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
	list->IASetVertexBuffers(0, 1, &g_vbv);
	list->IASetIndexBuffer(&g_ibv);
	list->DrawIndexedInstanced(36, 1, 0, 0, 0);
}

DWORD WINAPI SceneThread(LPVOID) {
	LARGE_INTEGER freq;
	QueryPerformanceFrequency(&freq);
	long ticks = 0;
	while (g_scene_running != 0) {
		if ((++ticks % 900) == 0) {
			Say("CUBE", "worker tick ready=%d pending=%d slot=%d frames=%u", static_cast<int>(g_ready),
			    static_cast<int>(g_scene_ready), g_scene_slot, static_cast<unsigned>(g_scene_frames));
		}
		if (g_scene == nullptr || g_ready != 1) {
			Sleep(4);
			continue;
		}
		if (g_scene_ready != 0) {          // the present hook has not taken the last list yet
			Sleep(2);
			continue;
		}
		const int slot = g_scene_slot;
		const long hr_alloc = g_scene_alloc[slot]->Reset();
		const long hr_list  = Ok(hr_alloc) ? g_scene_list[slot]->Reset(g_scene_alloc[slot], nullptr) : hr_alloc;
		if (!Ok(hr_list)) {
			static long fails = 0;
			if ((++fails % 20) == 1) {
				Say("CUBE", "worker reset hr=0x%x slot=%d alloc=0x%x", static_cast<unsigned>(hr_list), slot,
				    static_cast<unsigned>(hr_alloc));
			}
			Sleep(100);
			continue;
		}
		LARGE_INTEGER qpc;
		QueryPerformanceCounter(&qpc);
		const float time = static_cast<float>(static_cast<double>(qpc.QuadPart) /
		                                      static_cast<double>(freq.QuadPart));
		RecordCube(g_scene_list[slot], g_scene_rtv, time, g_scene_w, g_scene_h);
		if (!Ok(g_scene_list[slot]->Close())) {
			Sleep(50);
			continue;
		}
		InterlockedExchange(&g_scene_ready, 1);
		InterlockedIncrement(&g_scene_frames);
		if ((g_scene_frames % 120) == 0) {   // heartbeat, independent of the title presenting
			Say("CUBE", "scene passes=%u drawn=%u", static_cast<unsigned>(g_scene_frames),
			    static_cast<unsigned>(g_drawn));
		}
		Sleep(8);  // ~60 Hz ceiling; the present hook drains whatever is ready
	}
	return 0;
}

bool EnsureScene(UINT width, UINT height, DXGI_FORMAT format) {
	if (g_scene != nullptr) {
		if (g_scene_w == width && g_scene_h == height && g_scene_format == format) {
			return true;
		}
		// The title changed resolution. Rebuilding while the worker records would race, so the
		// overlay parks instead: the title keeps its own picture and nothing is touched.
		if (!g_size_warned) {
			Say("CUBE", "scene %ux%u fmt=%u does not match target %ux%u fmt=%u -- overlay parked",
			    g_scene_w, g_scene_h, static_cast<unsigned>(g_scene_format), width, height,
			    static_cast<unsigned>(format));
			g_size_warned = true;
		}
		return false;
	}
	if (width == 0 || height == 0) {
		return false;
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
	desc.Format           = format;
	desc.SampleDesc.Count = 1;
	desc.Layout           = D3D12_TEXTURE_LAYOUT_UNKNOWN;
	desc.Flags            = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;

	D3D12_CLEAR_VALUE clear = {};
	clear.Format   = format;
	clear.Color[0] = 0.02f;
	clear.Color[1] = 0.03f;
	clear.Color[2] = 0.05f;
	clear.Color[3] = 1.0f;

	long hr = g_device->CreateCommittedResource(&heap, D3D12_HEAP_FLAG_NONE, &desc,
	                                            D3D12_RESOURCE_STATE_RENDER_TARGET, &clear,
	                                            __uuidof(ID3D12Resource),
	                                            reinterpret_cast<void**>(&g_scene));
	Say("CUBE", "scene CreateCommittedResource hr=0x%x %ux%u", static_cast<unsigned>(hr), width, height);
	if (!Ok(hr)) {
		g_scene = nullptr;
		return false;
	}

	D3D12_DESCRIPTOR_HEAP_DESC hd = {};
	hd.Type           = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
	hd.NumDescriptors = 1;
	hr = g_device->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap),
	                                    reinterpret_cast<void**>(&g_scene_heap));
	if (!Ok(hr)) {
		Say("CUBE", "scene rtv heap hr=0x%x", static_cast<unsigned>(hr));
		return false;
	}
	g_scene_rtv = g_scene_heap->GetCPUDescriptorHandleForHeapStart();
	g_device->CreateRenderTargetView(g_scene, nullptr, g_scene_rtv);

	for (int i = 0; i < kRing; ++i) {
		hr = g_device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT,
		                                      __uuidof(ID3D12CommandAllocator),
		                                      reinterpret_cast<void**>(&g_scene_alloc[i]));
		if (!Ok(hr)) {
			Say("CUBE", "scene allocator %u hr=0x%x", static_cast<unsigned>(i), static_cast<unsigned>(hr));
			return false;
		}
		hr = g_device->CreateCommandList(1, D3D12_COMMAND_LIST_TYPE_DIRECT, g_scene_alloc[i], nullptr,
		                                 __uuidof(ID3D12GraphicsCommandList),
		                                 reinterpret_cast<void**>(&g_scene_list[i]));
		if (!Ok(hr)) {
			Say("CUBE", "scene list %u hr=0x%x", static_cast<unsigned>(i), static_cast<unsigned>(hr));
			return false;
		}
		g_scene_list[i]->Close();  // created open; close so the worker may reset it
	}

	g_scene_w      = width;
	g_scene_h      = height;
	g_scene_format = format;

	HANDLE thread = CreateThread(nullptr, 0, SceneThread, nullptr, 0, nullptr);
	if (thread != nullptr) {
		CloseHandle(thread);
	}
	Say("CUBE", "scene thread up %ux%u", width, height);
	return true;
}

// The present hook's entire job: hand the newest recorded scene to the GPU, then blit it into the
// back buffer the title is about to display. No drawing, no cube maths, no viewport setup here.
bool PresentOverlay(void* queue, ID3D12Resource* target, D3D12_CPU_DESCRIPTOR_HANDLE rtv, UINT width,
                    UINT height) {
	ID3D12CommandQueue* q = static_cast<ID3D12CommandQueue*>(queue);

	const int slot = g_copy_slot;
	g_copy_slot    = (g_copy_slot + 1) % kRing;
	ID3D12CommandAllocator*    alloc = g_copy_alloc[slot];
	ID3D12GraphicsCommandList* list  = g_copy_list[slot];
	if (!Ok(alloc->Reset()) || !Ok(list->Reset(alloc, nullptr))) {
		return false;
	}

	D3D12_RESOURCE_BARRIER barrier = {};
	barrier.Type                   = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
	barrier.Flags                  = D3D12_RESOURCE_BARRIER_FLAG_NONE;
	barrier.Transition.pResource   = target;
	barrier.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
	barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
	barrier.Transition.StateAfter  = D3D12_RESOURCE_STATE_RENDER_TARGET;
	list->ResourceBarrier(1, &barrier);

	LARGE_INTEGER freq;
	LARGE_INTEGER qpc;
	QueryPerformanceFrequency(&freq);
	QueryPerformanceCounter(&qpc);
	const float time = static_cast<float>(static_cast<double>(qpc.QuadPart) /
	                                      static_cast<double>(freq.QuadPart));
	RecordCube(list, rtv, time, width, height);

	barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
	barrier.Transition.StateAfter  = D3D12_RESOURCE_STATE_PRESENT;
	list->ResourceBarrier(1, &barrier);

	if (!Ok(list->Close())) {
		return false;
	}
	ID3D12CommandList* lists[] = {list};
	q->ExecuteCommandLists(1, lists);
	return true;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// the detour
// ---------------------------------------------------------------------------------------------

namespace {

typedef long (*PresentXFn)(void* queue, unsigned plane_count, const void* plane_params,
                           const void* params);

// Two entries in this build can carry a present: slot 32 (rva 0x220e0) is the one the title's frame
// loop used in the runs where the cube appeared, and slot 30 (rva 0x6c3d0) is the older wrapper
// that builds the plane descriptor itself. Both are hooked, each with its own original, because a
// state change can move the title from one to the other and a hook on only one of them is invisible
// from the outside.
PresentXFn g_original32 = nullptr;
PresentXFn g_original30 = nullptr;
volatile long g_slot32_hits = 0;
volatile long g_slot30_hits = 0;

// D3D12XBOX_PRESENT_PLANE_PARAMETERS, 0x48 bytes on this build (matches the stride the driver walks
// at xgs12+0x22158): Token, ResourceCount, ppResources, ...  Only the two fields needed here are
// named; the rest is padding so the offsets stay honest.
struct PlaneParameters {
	unsigned long long token;
	unsigned int       resource_count;
	unsigned int       pad0;
	ID3D12Resource**   resources;   // +0x10
	void*              src_rects;
	void*              dest_base;
	unsigned int       color_space;
	unsigned int       scale_filter;
	unsigned int       ext_count;
	unsigned int       pad1;
	void*              ext_descs;
	unsigned int       flags;
	unsigned int       pad2;
};

long CorePresent(int slot, PresentXFn original, void* queue, unsigned plane_count,
                 const void* plane_params, const void* params);

long Detour32(void* queue, unsigned plane_count, const void* plane_params, const void* params) {
	InterlockedIncrement(&g_slot32_hits);
	return CorePresent(32, g_original32, queue, plane_count, plane_params, params);
}

long Detour30(void* queue, unsigned plane_count, const void* plane_params, const void* params) {
	InterlockedIncrement(&g_slot30_hits);
	return CorePresent(30, g_original30, queue, plane_count, plane_params, params);
}

long CorePresent(int slot, PresentXFn original, void* queue, unsigned plane_count,
                 const void* plane_params, const void* params) {
	if (InterlockedCompareExchange(&g_busy, 1, 0) != 0) {
		return original(queue, plane_count, plane_params, params);
	}
	++g_frames;
	if (g_frames <= 2) {
		Say("CUBE", "present entry slot=%d planes=%u", slot, plane_count);
	}

	if (g_ready == 0) {
		g_ready = Init(queue) ? 1 : -1;
		if (g_ready == 1) {
			Say("CUBE", "init ok -- cube detour armed");
		}
	}

	if (g_ready == 1 && plane_count > 0 && plane_params != nullptr) {
		const PlaneParameters* planes = static_cast<const PlaneParameters*>(plane_params);
		if (planes[0].resources != nullptr && planes[0].resource_count > 0) {
			ID3D12Resource* target = planes[0].resources[0];
			if (target != nullptr) {
				D3D12_CPU_DESCRIPTOR_HANDLE rtv    = {};
				DXGI_FORMAT                 format = DXGI_FORMAT_UNKNOWN;
				UINT                        width  = 0;
				UINT                        height = 0;
				if (TargetView(target, &rtv, &format, &width, &height) && CreatePipeline(format) &&
				    EnsureDepth(width, height)) {
					if (PresentOverlay(queue, target, rtv, width, height)) {
						if (g_drawn == 0) {
							Say("CUBE", "overlay live: cube recorded into the presented buffer %ux%u", width, height);
						}
						++g_drawn;
					} else {
						++g_skipped;
					}
				}
			}
		}
	}

	InterlockedExchange(&g_busy, 0);

	if ((g_frames % 30) == 0) {
		Say("CUBE", "frames=%u drawn=%u skipped=%u waits=%u", static_cast<unsigned>(g_frames),
		    static_cast<unsigned>(g_drawn), static_cast<unsigned>(g_skipped),
		    static_cast<unsigned>(g_wait_timeouts));
	}

	return original(queue, plane_count, plane_params, params);
}

const uintptr_t kQueueTableRva = 0x95990;
const uintptr_t kPresentRva    = 0x220e0;  // PresentX, disassembled at xgs12+0x220e0
const int       kSlotPresent   = 32;
const uintptr_t kPresentAltRva = 0x6c3d0;  // the older present wrapper
const int       kSlotPresentAlt = 30;

long PatchPresent() {
	const HMODULE xgs = GetModuleHandleA("xgs12.dll");
	if (xgs == nullptr) {
		Say("CUBE", "xgs12.dll not loaded");
		return -1;
	}
	void** table = reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(xgs) + kQueueTableRva);
	void*  slot  = table[kSlotPresent];

	// Never chain onto whatever is already in the slot: the module may be reloaded over a previous
	// instance of itself (the shell has no way to unload one), and a chain like that recurses. Both
	// real entries are at known RVAs, so restore from those when a slot is not already clean.
	void* real    = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(xgs) + kPresentRva);
	void* realAlt = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(xgs) + kPresentAltRva);

	DWORD old = 0;
	if (VirtualProtect(&table[kSlotPresent], sizeof(void*), PAGE_READWRITE, &old) == 0) {
		Say("CUBE", "VirtualProtect failed %u", static_cast<unsigned>(GetLastError()));
		return -2;
	}
	const void* was = table[kSlotPresent];
	g_original32    = reinterpret_cast<PresentXFn>(was == real ? was : real);
	table[kSlotPresent] = reinterpret_cast<void*>(&Detour32);
	VirtualProtect(&table[kSlotPresent], sizeof(void*), old, &old);
	FlushInstructionCache(GetCurrentProcess(), &table[kSlotPresent], sizeof(void*));

	if (VirtualProtect(&table[kSlotPresentAlt], sizeof(void*), PAGE_READWRITE, &old) != 0) {
		const void* wasAlt      = table[kSlotPresentAlt];
		g_original30            = reinterpret_cast<PresentXFn>(wasAlt == realAlt ? wasAlt : realAlt);
		table[kSlotPresentAlt]  = reinterpret_cast<void*>(&Detour30);
		VirtualProtect(&table[kSlotPresentAlt], sizeof(void*), old, &old);
		FlushInstructionCache(GetCurrentProcess(), &table[kSlotPresentAlt], sizeof(void*));
	}

	Say("CUBE", "patched present slots 32 (was 0x%X) and 30 (was 0x%X)", 
	    reinterpret_cast<unsigned long long>(was),
	    reinterpret_cast<unsigned long long>(table[kSlotPresentAlt] ==
	        reinterpret_cast<void*>(&Detour30) ? g_original30 : nullptr));
	return 0;
}

// The module is mapped, not loaded, so nothing waits for it: the loader calls XCubeEntry and this
// runs on that thread. Two jobs, then it parks in a heartbeat so the host can watch the counters
// without a second channel into the image.
DWORD WINAPI Heartbeat(LPVOID) {
	while (g_hb_run != 0) {
		Sleep(5000);
		if (g_hb_run == 0) {
			break;
		}
		if (g_ready == 1) {
			Say("CUBE", "alive frames=%u drawn=%u skipped=%u s32=%d s30=%d",
			    static_cast<unsigned>(g_frames), static_cast<unsigned>(g_drawn),
			    static_cast<unsigned>(g_skipped), static_cast<int>(g_slot32_hits),
			    static_cast<int>(g_slot30_hits));
		}
	}
	return 0;
}

} // namespace

// ---------------------------------------------------------------------------------------------
// entry point -- this is the whole interface
// ---------------------------------------------------------------------------------------------

// d3d12_x.dll / xgs12.dll are already resident in the title, but the entry may be reached a few
// hundred milliseconds before the renderer has finished bringing its queue table up, so wait for it
// rather than failing once.
static HMODULE WaitForXgs(unsigned spins) {
	for (unsigned i = 0; i < spins; ++i) {
		const HMODULE xgs = GetModuleHandleA("xgs12.dll");
		if (xgs != nullptr) {
			return xgs;
		}
		Sleep(50);
	}
	return nullptr;
}

extern "C" __declspec(dllexport) int __stdcall XCubeEntry(void* /*reserved*/) {
	Say("CUBE", "entry reached -- xcube.exe mapped, taking over the D3D12.x renderer");

	const HMODULE xgs = WaitForXgs(200);
	if (xgs == nullptr) {
		Say("CUBE", "xgs12.dll never appeared -- nothing to take over");
		return -1;
	}
	Say("CUBE", "xgs12.dll base=0x%X", reinterpret_cast<unsigned long long>(xgs));

	const long rc = PatchPresent();
	if (rc != 0) {
		Say("CUBE", "present patch failed rc=%d", static_cast<int>(rc));
		return static_cast<int>(rc);
	}

	HANDLE beat = CreateThread(nullptr, 0, Heartbeat, nullptr, 0, nullptr);
	if (beat != nullptr) {
		CloseHandle(beat);
	}

	// Nothing else to do: the title's own present now runs our detour, and the first present it
	// makes initialises the device objects and starts drawing the cube.
	return 0;
}

extern "C" __declspec(dllexport) int XCubeStats(unsigned long long* frames, unsigned long long* drawn,
                                               unsigned long long* skipped) {
	if (frames != nullptr) *frames = g_frames;
	if (drawn != nullptr) *drawn = g_drawn;
	if (skipped != nullptr) *skipped = g_skipped;
	return static_cast<int>(g_ready);
}

// Kill switch: put both table slots back and stop the scene worker. The image stays mapped (there is
// no way to unmap it from inside), but from that point it is inert.
extern "C" __declspec(dllexport) int XCubeStop() {
	g_scene_running = 0;
	g_hb_run        = 0;
	const HMODULE xgs = GetModuleHandleA("xgs12.dll");
	if (xgs == nullptr) {
		return 0;
	}
	void** table = reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(xgs) + kQueueTableRva);
	DWORD  old   = 0;
	if (g_original32 != nullptr &&
	    VirtualProtect(&table[kSlotPresent], sizeof(void*), PAGE_READWRITE, &old) != 0) {
		table[kSlotPresent] = reinterpret_cast<void*>(g_original32);
		VirtualProtect(&table[kSlotPresent], sizeof(void*), old, &old);
	}
	if (g_original30 != nullptr &&
	    VirtualProtect(&table[kSlotPresentAlt], sizeof(void*), PAGE_READWRITE, &old) != 0) {
		table[kSlotPresentAlt] = reinterpret_cast<void*>(g_original30);
		VirtualProtect(&table[kSlotPresentAlt], sizeof(void*), old, &old);
	}
	Say("CUBE", "present slots restored -- renderer handed back to the title");
	return 1;
}

