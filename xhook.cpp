// xhook.cpp -- a pass-through probe on the title's own D3D12 queue function table.
//
// What it measures: how often the title calls the two entries that matter --
//
//   slot 10  ExecuteCommandLists   (rva 0x22060 in xgs12.dll, verified by disassembly)
//   slot 30  PresentX              (rva 0x6c3d0, verified: builds {type=2, PlaneCount,
//                                   pPlaneParameters, 1} and calls slot 31 -> 0x6c940 ->
//                                   per-device context -> submit)
//
// The table is xgs12.dll + 0x95990, shared by every queue of this class in the process. Both hooks are
// pure pass-through: increment a counter, then jump to the original entry with every register intact
// (rax is volatile in the Win64 ABI and is not an argument register, so clobbering it is safe).
//
// Nothing is created, nothing is presented, nothing is drawn. If the counters stay at zero, the title
// is not using this table and there is nothing to build on; if they advance, the frame path is known
// and the cube has somewhere legal to go.
//
// The result is pushed over TCP: the shell's own reply path loses replies on a dial-out session.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdint.h>

namespace {

const uintptr_t kQueueTableRva = 0x95990;
const int       kSlotExecute    = 10;
const int       kSlotPresent    = 30;

const char* kHost = "10.168.168.15";
const int   kPort = 9009;

volatile unsigned long long g_execute = 0;
volatile unsigned long long g_present = 0;

volatile long g_running = 0;

// --- tiny formatting, so this image needs no CRT at all -------------------------------------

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
	char buf[512];
	int  n = 0;
	n = Append(buf, n, "PUSH hk.txt\n");
	const int header = n;
	n = Append(buf, n, "HOOK ");
	n = Append(buf, n, text);
	buf[n++] = '\n';
	SendLine(buf, n);
	(void)header;
}

// --- the thunk ---------------------------------------------------------------------------------

// 48 B8 <addr64>      mov rax, imm64
// F0 48 FF 00         lock inc qword ptr [rax]
// 48 B8 <addr64>      mov rax, imm64
// FF E0               jmp rax
constexpr int kThunkBytes = 10 + 4 + 10 + 2;

void* MakeThunk(volatile unsigned long long* counter, void* original) {
	void* mem = VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (mem == nullptr) {
		return nullptr;
	}
	auto*     p = static_cast<unsigned char*>(mem);
	int       i = 0;
	const auto put64 = [&](uint64_t v) {
		for (int b = 0; b < 8; ++b) {
			p[i++] = static_cast<unsigned char>((v >> (8 * b)) & 0xFF);
		}
	};
	p[i++] = 0x48;
	p[i++] = 0xB8;
	put64(reinterpret_cast<uint64_t>(counter));
	p[i++] = 0xF0;
	p[i++] = 0x48;
	p[i++] = 0xFF;
	p[i++] = 0x00;
	p[i++] = 0x48;
	p[i++] = 0xB8;
	put64(reinterpret_cast<uint64_t>(original));
	p[i++] = 0xFF;
	p[i++] = 0xE0;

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

DWORD WINAPI ThreadProc(LPVOID) {
	char line[400];

	const HMODULE xgs = GetModuleHandleA("xgs12.dll");
	if (xgs == nullptr) {
		Report("no xgs12", 9);
		return 0;
	}
	const uintptr_t base  = reinterpret_cast<uintptr_t>(xgs);
	auto** const    table = reinterpret_cast<void**>(base + kQueueTableRva);

	void* orig_exec = nullptr;
	void* orig_pres = nullptr;
	void* thunk_exec = MakeThunk(&g_execute, table[kSlotExecute]);
	void* thunk_pres = MakeThunk(&g_present, table[kSlotPresent]);
	if (thunk_exec == nullptr || thunk_pres == nullptr) {
		Report("alloc failed", 12);
		return 0;
	}

	int n = 0;
	n = Append(line, n, "install base=0x");
	n = AppendHex(line, n, base, 12);
	n = Append(line, n, " exec=0x");
	n = AppendHex(line, n, reinterpret_cast<uintptr_t>(table[kSlotExecute]) - base, 6);
	n = Append(line, n, " pres=0x");
	n = AppendHex(line, n, reinterpret_cast<uintptr_t>(table[kSlotPresent]) - base, 6);
	Report(line, n);

	if (!PatchSlot(&table[kSlotExecute], thunk_exec, &orig_exec)) {
		Report("patch exec failed", 18);
		return 0;
	}
	if (!PatchSlot(&table[kSlotPresent], thunk_pres, &orig_pres)) {
		Report("patch pres failed", 18);
		return 0;
	}
	Report("armed", 5);

	g_running = 1;
	while (g_running != 0) {
		Sleep(1000);
		n = 0;
		n = Append(line, n, "tick=");
		n = AppendDec(line, n, GetTickCount64());
		n = Append(line, n, " execute=");
		n = AppendDec(line, n, g_execute);
		n = Append(line, n, " present=");
		n = AppendDec(line, n, g_present);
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

extern "C" __declspec(dllexport) int XHookCounters(unsigned long long* executes,
                                                  unsigned long long* presents) {
	if (executes != nullptr) {
		*executes = g_execute;
	}
	if (presents != nullptr) {
		*presents = g_present;
	}
	return 0;
}
