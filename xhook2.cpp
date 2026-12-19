// xhook2.cpp -- find the queue the title actually presents on, and count its present.
//
// Why a second version: patching the static class table at xgs12+0x95990 caught ExecuteCommandLists
// but never a present, even though love.exe contains two `call qword ptr [rax+0xF0]` sites (slot 30,
// PresentX) and the game is running. The plausible reason is that an object can carry its own copy of
// the table (the swapchain class table is runtime-built -- zeros on disk -- so copies are clearly a
// thing this driver does).
//
// So each thunk now records `this` (rcx, the first argument of every one of these methods) into
// g_last, and the watcher thread reads that object's table. If the table is not the static one, the
// watcher patches the copy too -- once per table -- with thunks bound to that table's own originals.
//
// Still no D3D12 work: this only counts and records.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdint.h>

namespace {

const uintptr_t kQueueTableRva = 0x95990;
const int       kSlotExecute    = 10;
const int       kSlotPresent30  = 30;
const int       kSlotNext       = 32;   // offset +0x100: the entry love.exe's present path may use

const char* kHost = "10.168.168.15";
const int   kPort = 9009;

volatile unsigned long long g_execute  = 0;
volatile unsigned long long g_pres30   = 0;
volatile unsigned long long g_pres32   = 0;
volatile void*              g_last     = nullptr;
volatile long               g_running  = 0;

void** g_static_table = nullptr;
uintptr_t g_base = 0;

void* g_patched[16] = {};
int   g_patched_count = 0;

// --- formatting -------------------------------------------------------------------------------

int Append(char* out, int at, const char* text) {
	while (*text != 0) {
		out[at++] = *text++;
	}
	return at;
}

int AppendHex(char* out, int at, unsigned long long v, int digits) {
	static const char kHex[] = "0123456789abcdef";
	for (int i = digits - 1; i >= 0; --i) {
		out[at + i] = kHex[v & 0xF];
		v >>= 4;
	}
	return at + digits;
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

bool SendLine(const char* text, int len) {
	WSADATA wsa;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
		return false;
	}
	const SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (s == INVALID_SOCKET) {
		WSACleanup();
		return false;
	}
	sockaddr_in sa = {};
	sa.sin_family      = AF_INET;
	sa.sin_port        = htons(static_cast<unsigned short>(kPort));
	sa.sin_addr.s_addr = inet_addr(kHost);
	bool ok = false;
	if (connect(s, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0) {
		int off = 0;
		while (off < len) {
			const int n = send(s, text + off, len - off, 0);
			if (n <= 0) {
				break;
			}
			off += n;
		}
		ok = off == len;
	}
	closesocket(s);
	WSACleanup();
	return ok;
}

void Report(const char* text, int len) {
	char buf[600];
	int  n = 0;
	n = Append(buf, n, "PUSH hk2.txt\n");
	n = Append(buf, n, "HOOK ");
	n = Append(buf, n, text);
	buf[n++] = '\n';
	SendLine(buf, n);
}

// --- thunk --------------------------------------------------------------------------------------

// mov rax, &counter / lock inc [rax] / mov rax, &last / mov [rax], rcx / mov rax, orig / jmp rax
constexpr int kThunkBytes = 10 + 4 + 10 + 3 + 10 + 2;

void* MakeThunk(volatile unsigned long long* counter, volatile void** last, void* original) {
	void* mem = VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (mem == nullptr) {
		return nullptr;
	}
	auto* p = static_cast<unsigned char*>(mem);
	int   i = 0;
	const auto put64 = [&](uint64_t v) {
		for (int b = 0; b < 8; ++b) {
			p[i++] = static_cast<unsigned char>((v >> (8 * b)) & 0xFF);
		}
	};
	p[i++] = 0x48; p[i++] = 0xB8; put64(reinterpret_cast<uint64_t>(counter));
	p[i++] = 0xF0; p[i++] = 0x48; p[i++] = 0xFF; p[i++] = 0x00;
	p[i++] = 0x48; p[i++] = 0xB8; put64(reinterpret_cast<uint64_t>(last));
	p[i++] = 0x48; p[i++] = 0x89; p[i++] = 0x08;
	p[i++] = 0x48; p[i++] = 0xB8; put64(reinterpret_cast<uint64_t>(original));
	p[i++] = 0xFF; p[i++] = 0xE0;

	DWORD old = 0;
	if (VirtualProtect(mem, 64, PAGE_EXECUTE_READ, &old) == 0) {
		VirtualFree(mem, 0, MEM_RELEASE);
		return nullptr;
	}
	FlushInstructionCache(GetCurrentProcess(), mem, static_cast<SIZE_T>(i));
	return mem;
}

bool PatchSlot(void** slot, void* replacement, void** out_original) {
	DWORD old = 0;
	if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old) == 0) {
		return false;
	}
	*out_original = *slot;
	*slot         = replacement;
	VirtualProtect(slot, sizeof(void*), old, &old);
	FlushInstructionCache(GetCurrentProcess(), slot, sizeof(void*));
	return true;
}

void PatchTable(void** table) {
	for (int i = 0; i < g_patched_count; ++i) {
		if (g_patched[i] == table) {
			return;
		}
	}
	if (g_patched_count >= 16) {
		return;
	}
	void* orig = nullptr;
	void* t = MakeThunk(&g_execute, &g_last, table[kSlotExecute]);
	if (t != nullptr && PatchSlot(&table[kSlotExecute], t, &orig)) {
	}
	t = MakeThunk(&g_pres30, &g_last, table[kSlotPresent30]);
	if (t != nullptr) {
		PatchSlot(&table[kSlotPresent30], t, &orig);
	}
	t = MakeThunk(&g_pres32, &g_last, table[kSlotNext]);
	if (t != nullptr) {
		PatchSlot(&table[kSlotNext], t, &orig);
	}
	g_patched[g_patched_count++] = table;
}

DWORD WINAPI ThreadProc(LPVOID) {
	const HMODULE xgs = GetModuleHandleA("xgs12.dll");
	if (xgs == nullptr) {
		Report("no xgs12", 9);
		return 0;
	}
	g_base         = reinterpret_cast<uintptr_t>(xgs);
	g_static_table = reinterpret_cast<void**>(g_base + kQueueTableRva);

	char line[500];
	int n = 0;
	n = Append(line, n, "install base=0x");
	n = AppendHex(line, n, g_base, 12);
	n = Append(line, n, " static=0x");
	n = AppendHex(line, n, kQueueTableRva, 5);
	Report(line, n);

	PatchTable(g_static_table);
	Report("armed static table", 19);

	g_running = 1;
	while (g_running != 0) {
		Sleep(400);
		void* q = const_cast<void*>(g_last);
		if (q != nullptr) {
			void** table = *reinterpret_cast<void***>(q);
			if (table != nullptr && table != g_static_table) {
				const uintptr_t a = reinterpret_cast<uintptr_t>(table);
				const bool in_mod = a >= g_base && a < g_base + 0x200000;
				char note[200];
				int  m = 0;
				m = Append(note, m, in_mod ? "copy table rva=0x" : "copy table heap=0x");
				m = AppendHex(note, m, in_mod ? a - g_base : a, in_mod ? 6 : 12);
				note[m] = 0;
				PatchTable(table);
				int k = 0;
				char wrapped[320];
				k = Append(wrapped, k, note);
				k = Append(wrapped, k, " -> patched");
				Report(wrapped, k);
			}
		}

		n = 0;
		n = Append(line, n, "tick=");
		n = AppendDec(line, n, GetTickCount64());
		n = Append(line, n, " ecl=");
		n = AppendDec(line, n, g_execute);
		n = Append(line, n, " p30=");
		n = AppendDec(line, n, g_pres30);
		n = Append(line, n, " p32=");
		n = AppendDec(line, n, g_pres32);
		n = Append(line, n, " q=0x");
		n = AppendHex(line, n, reinterpret_cast<uintptr_t>(g_last), 10);
		Report(line, n);
	}
	return 0;
}

} // namespace

extern "C" __declspec(dllexport) int XHookStart() {
	if (g_running != 0) {
		return 1;
	}
	HANDLE thread = CreateThread(nullptr, 0, ThreadProc, nullptr, 0, nullptr);
	if (thread == nullptr) {
		return 2;
	}
	CloseHandle(thread);
	return 0;
}

extern "C" __declspec(dllexport) int XHookCounters(unsigned long long* e, unsigned long long* p30,
                                                  unsigned long long* p32, unsigned long long* q) {
	if (e != nullptr) *e = g_execute;
	if (p30 != nullptr) *p30 = g_pres30;
	if (p32 != nullptr) *p32 = g_pres32;
	if (q != nullptr) *q = reinterpret_cast<unsigned long long>(g_last);
	return 0;
}
