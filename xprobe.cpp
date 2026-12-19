// xprobe.cpp -- read-only survey of the live D3D12 stack inside the running title.
//
// v2 exists because v1 took the GameOS VM down without leaving a trace: every line was buffered and
// the first send only happened at the end. Now every line is flushed as it is produced and each step
// is announced before it runs, so a fault leaves a report that names the step it died in.
//
// The census is also narrowed: only MEM_PRIVATE regions are scanned. A whole-address-space walk
// touches the hypervisor-backed and mapped ranges as well, and one of those is not safe to read even
// when VirtualQuery calls it committed.
//
// Build: build_xprobe.cmd -> build\xprobe.exe   (run with: #map R:\xprobe.exe)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace {

const char* kHost = "10.168.168.15";
const int   kPort = 9009;

SOCKET g_sock = INVALID_SOCKET;
char   g_buf[1 << 15];
size_t g_len = 0;

void Flush() {
	if (g_sock == INVALID_SOCKET || g_len == 0) {
		g_len = 0;
		return;
	}
	size_t off = 0;
	while (off < g_len) {
		const int n = send(g_sock, g_buf + off, static_cast<int>(g_len - off), 0);
		if (n <= 0) {
			break;
		}
		off += static_cast<size_t>(n);
	}
	g_len = 0;
}

void Out(const char* fmt, ...) {
	if (g_len > sizeof(g_buf) - 1024) {
		Flush();
	}
	va_list ap;
	va_start(ap, fmt);
	const int n = vsnprintf(g_buf + g_len, sizeof(g_buf) - g_len, fmt, ap);
	va_end(ap);
	if (n > 0) {
		g_len += static_cast<size_t>(n);
	}
	Flush();   // one line, one send: a fault after this leaves the line on the host
}

// ---------------------------------------------------------------- modules

struct Module {
	uintptr_t base;
	size_t    size;
	char      name[64];
};

constexpr int kMaxModules = 256;
Module g_mods[kMaxModules];
int    g_mod_count = 0;

void EnumerateModules() {
	const auto* peb = reinterpret_cast<const unsigned char*>(__readgsqword(0x60));
	if (peb == nullptr) {
		return;
	}
	const auto* ldr = *reinterpret_cast<const unsigned char* const*>(peb + 0x18);
	if (ldr == nullptr) {
		return;
	}
	const auto* head = ldr + 0x10;
	const auto* it   = *reinterpret_cast<const unsigned char* const*>(head);
	int         guard = 0;
	while (it != head && guard++ < 512) {
		const auto* entry = it - 0x10;
		const auto  base  = *reinterpret_cast<const uintptr_t*>(entry + 0x30);
		const auto  size  = *reinterpret_cast<const uintptr_t*>(entry + 0x40);
		const auto* name  = reinterpret_cast<const wchar_t*>(*reinterpret_cast<const uintptr_t*>(entry + 0x58));
		const auto  nlen  = *reinterpret_cast<const unsigned short*>(entry + 0x60);
		if (base != 0 && size != 0 && g_mod_count < kMaxModules) {
			Module& m = g_mods[g_mod_count];
			m.base = base;
			m.size = size;
			int i = 0;
			for (; i < 63 && name != nullptr && i * 2 < static_cast<int>(nlen) && name[i] != 0; ++i) {
				m.name[i] = static_cast<char>(name[i] < 128 ? name[i] : '?');
			}
			m.name[i] = 0;
			if (m.name[0] != 0) {
				++g_mod_count;
			}
		}
		it = *reinterpret_cast<const unsigned char* const*>(it);
	}
}

int ModByName(const char* name) {
	for (int i = 0; i < g_mod_count; ++i) {
		if (lstrcmpiA(g_mods[i].name, name) == 0) {
			return i;
		}
	}
	return -1;
}

// ---------------------------------------------------------------- tables

struct TableHit {
	uintptr_t table;
	uintptr_t first;
	int       count;
};

constexpr int kMaxTables = 512;
TableHit g_tab[kMaxTables];
int      g_tab_count = 0;

TableHit* FindTable(uintptr_t table) {
	for (int i = 0; i < g_tab_count; ++i) {
		if (g_tab[i].table == table) {
			return &g_tab[i];
		}
	}
	if (g_tab_count >= kMaxTables) {
		return nullptr;
	}
	TableHit* h = &g_tab[g_tab_count++];
	h->table = table;
	h->first = 0;
	h->count = 0;
	return h;
}

bool LooksLikeTable(uintptr_t table, const Module& m) {
	const auto* e = reinterpret_cast<const uintptr_t*>(table);
	int good = 0;
	for (int s = 0; s < 40; ++s) {
		const uintptr_t fn = e[s];
		if (fn < m.base || fn >= m.base + m.size) {
			break;
		}
		++good;
	}
	return good >= 3;
}

} // namespace

int main(int argc, char** argv) {
	(void)argc;
	(void)argv;

	WSADATA wsa;
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
		return 1;
	}
	g_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (g_sock != INVALID_SOCKET) {
		sockaddr_in sa = {};
		sa.sin_family      = AF_INET;
		sa.sin_port        = htons(static_cast<unsigned short>(kPort));
		sa.sin_addr.s_addr = inet_addr(kHost);
		if (connect(g_sock, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) {
			closesocket(g_sock);
			g_sock = INVALID_SOCKET;
		}
	}
	if (g_sock == INVALID_SOCKET) {
		return 2;
	}

	Out("XPROBE v2 alive pid=%lu tick=%lu\n", GetCurrentProcessId(), GetTickCount());

	Out("stage modules\n");
	EnumerateModules();
	Out("modules=%d\n", g_mod_count);
	const char* want[] = {"love.exe", "xgs12.dll", "d3d12_x.dll", "xg_x.dll", "kernel32.dll", "ws2_32.dll"};
	for (int w = 0; w < static_cast<int>(sizeof(want) / sizeof(want[0])); ++w) {
		const int i = ModByName(want[w]);
		if (i >= 0) {
			Out("mod %-14s base=0x%llx size=0x%llx\n", want[w],
			    static_cast<unsigned long long>(g_mods[i].base),
			    static_cast<unsigned long long>(g_mods[i].size));
		} else {
			Out("mod %-14s absent\n", want[w]);
		}
	}

	const int xgs = ModByName("xgs12.dll");
	if (xgs < 0) {
		Out("no xgs12.dll\n");
		return 3;
	}
	const Module& m = g_mods[xgs];

	Out("stage tables\n");
	const uintptr_t kTables[] = {0x95990, 0x96bb8, 0x95d90, 0x956f0, 0xbbf70, 0x95e08};
	for (int t = 0; t < static_cast<int>(sizeof(kTables) / sizeof(kTables[0])); ++t) {
		const uintptr_t table = m.base + kTables[t];
		const auto*     e     = reinterpret_cast<const uintptr_t*>(table);
		int slots = 0;
		char line[1200];
		int  n = 0;
		for (int s = 0; s < 40; ++s) {
			const uintptr_t fn = e[s];
			if (fn >= m.base && fn < m.base + m.size) {
				n += snprintf(line + n, sizeof(line) - n, "%d:%llx ", s,
				              static_cast<unsigned long long>(fn - m.base));
				++slots;
			} else {
				break;
			}
		}
		line[n] = 0;
		Out("tbl %05llx slots=%d %s\n", static_cast<unsigned long long>(kTables[t]), slots, line);
	}

	Out("stage census\n");
	const uintptr_t self = reinterpret_cast<uintptr_t>(&g_sock);
	uintptr_t addr  = 0x10000;
	size_t    bytes = 0;
	while (addr < 0x7FFFFFFE0000ull) {
		MEMORY_BASIC_INFORMATION info = {};
		if (VirtualQuery(reinterpret_cast<void*>(addr), &info, sizeof(info)) != sizeof(info)) {
			break;
		}
		const uintptr_t start = reinterpret_cast<uintptr_t>(info.BaseAddress);
		const uintptr_t next  = start + info.RegionSize;
		if (next <= addr) {
			break;
		}
		const bool ours = self >= start && self < next;
		const bool readable = !ours && info.State == MEM_COMMIT && info.Type == MEM_PRIVATE &&
		                      (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0 &&
		                      info.RegionSize >= 8;
		if (readable) {
			bytes += info.RegionSize;
			const uintptr_t end = start + info.RegionSize;
			for (uintptr_t p = (start + 7) & ~static_cast<uintptr_t>(7); p + 8 <= end; p += 8) {
				const uintptr_t v = *reinterpret_cast<const uintptr_t*>(p);
				if (v < m.base || v >= m.base + m.size) {
					continue;
				}
				if (!LooksLikeTable(v, m)) {
					continue;
				}
				TableHit* h = FindTable(v);
				if (h == nullptr) {
					continue;
				}
				++h->count;
				if (h->first == 0) {
					h->first = p;
				}
			}
		}
		addr = next;
	}
	Out("scanned=%llu MB tables=%d\n", static_cast<unsigned long long>(bytes >> 20), g_tab_count);

	Out("stage report\n");
	for (int rank = 0; rank < 14 && rank < g_tab_count; ++rank) {
		int best = -1;
		for (int i = 0; i < g_tab_count; ++i) {
			if (g_tab[i].table == 0) {
				continue;
			}
			if (best < 0 || g_tab[i].count > g_tab[best].count) {
				best = i;
			}
		}
		if (best < 0 || g_tab[best].count == 0) {
			break;
		}
		const TableHit& h = g_tab[best];
		const auto*     e = reinterpret_cast<const uintptr_t*>(h.table);
		char line[512];
		int  n = 0;
		for (int s = 0; s < 8; ++s) {
			const uintptr_t fn = e[s];
			if (fn >= m.base && fn < m.base + m.size) {
				n += snprintf(line + n, sizeof(line) - n, "%d:%llx ", s,
				              static_cast<unsigned long long>(fn - m.base));
			} else {
				break;
			}
		}
		line[n] = 0;
		Out("live %05llx count=%-4d first=0x%llx %s\n",
		    static_cast<unsigned long long>(h.table - m.base), h.count,
		    static_cast<unsigned long long>(h.first), line);
		g_tab[best].table = 0;
	}

	Out("XPROBE done\n");
	return 0;
}
