#!/usr/bin/env python3
"""pe_dis.py -- read a PE by RVA and disassemble it with capstone.

The console's user-mode driver is the only authority on what its function tables do, and pulling the
DLL once is far cheaper (and far safer) than interrogating it live. This tool turns an RVA into
instructions, with call/jmp targets resolved back to RVAs.

    python pe_dis.py xgs12.dll table 0x95990 32
    python pe_dis.py xgs12.dll fn 0x6c3d0 40
    python pe_dis.py xgs12.dll bytes 0x6c3d0 64
    python pe_dis.py xgs12.dll exports
"""
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs


class Pe:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        self.base = struct.unpack_from("<Q", self.data, 0x30 + 0x18)[0]
        nt = struct.unpack_from("<I", self.data, 0x3C)[0]
        nsec = struct.unpack_from("<H", self.data, nt + 6)[0]
        opt = struct.unpack_from("<H", self.data, nt + 20)[0]
        self.image_size = struct.unpack_from("<I", self.data, nt + 24 + 56)[0]
        self.image_base = struct.unpack_from("<Q", self.data, nt + 24 + 24)[0]
        self.sections = []
        sec = nt + 24 + opt
        for _ in range(nsec):
            name = self.data[sec:sec + 8].rstrip(b"\x00").decode("latin1")
            vsize, va, rsize, raw = struct.unpack_from("<IIII", self.data, sec + 8)
            chars = struct.unpack_from("<I", self.data, sec + 36)[0]
            self.sections.append((name, va, vsize, raw, rsize, chars))
            sec += 40
        # export table
        self.exports = {}
        dd = nt + 24 + 112
        try:
            edir_rva = struct.unpack_from("<I", self.data, dd)[0]
            if edir_rva:
                off = self.off(edir_rva)
                nnames = struct.unpack_from("<I", self.data, off + 24)[0]
                funcs = struct.unpack_from("<I", self.data, off + 28)[0]
                names = struct.unpack_from("<I", self.data, off + 32)[0]
                ords = struct.unpack_from("<I", self.data, off + 36)[0]
                for i in range(nnames):
                    nrva = struct.unpack_from("<I", self.data, self.off(names) + 4 * i)[0]
                    name = self.cstr(self.off(nrva))
                    o = struct.unpack_from("<H", self.data, self.off(ords) + 2 * i)[0]
                    frva = struct.unpack_from("<I", self.data, self.off(funcs) + 4 * o)[0]
                    self.exports[name] = frva
        except (struct.error, OSError):
            pass

    def off(self, rva):
        for _, va, vsize, raw, rsize, _ in self.sections:
            if va <= rva < va + max(vsize, rsize):
                return raw + (rva - va)
        raise KeyError("rva 0x%x not in any section" % rva)

    def cstr(self, off):
        end = self.data.index(b"\x00", off)
        return self.data[off:end].decode("latin1")

    def u64(self, rva):
        return struct.unpack_from("<Q", self.data, self.off(rva))[0]

    def in_text(self, rva):
        for name, va, vsize, raw, rsize, _ in self.sections:
            if name == ".text" and va <= rva < va + vsize:
                return True
        return False


def disasm(pe, rva, count, base=None):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = False
    code = pe.data[pe.off(rva):pe.off(rva) + count * 16]
    out = []
    n = 0
    for insn in cs.disasm(code, (base or pe.image_base) + rva):
        target = ""
        if insn.mnemonic in ("call", "jmp") and insn.op_str.startswith("0x"):
            dest = int(insn.op_str, 16) - (base or pe.image_base)
            target = "   ; -> rva 0x%x%s" % (dest, "" if pe.in_text(dest) else " (not text)")
        out.append("  %-6x %-8s %-40s%s" % (rva + (insn.address - ((base or pe.image_base) + rva)),
                                            insn.mnemonic, insn.op_str, target))
        n += 1
        if n >= count:
            break
    return "\n".join(out)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    pe = Pe(sys.argv[1])
    cmd = sys.argv[2]
    if cmd == "table":
        rva = int(sys.argv[3], 0)
        n = int(sys.argv[4]) if len(sys.argv) > 4 else 32
        print("image base 0x%x  table rva 0x%x" % (pe.image_base, rva))
        for i in range(n):
            try:
                v = pe.u64(rva + 8 * i)
            except (KeyError, struct.error):
                break
            r = v - pe.image_base
            flag = "text" if pe.in_text(r) else "-"
            print("  slot %2d  rva 0x%-6x  %s" % (i, r, flag))
        return 0
    if cmd == "fn":
        rva = int(sys.argv[3], 0)
        n = int(sys.argv[4]) if len(sys.argv) > 4 else 40
        print(disasm(pe, rva, n))
        return 0
    if cmd == "bytes":
        rva = int(sys.argv[3], 0)
        n = int(sys.argv[4]) if len(sys.argv) > 4 else 64
        print(pe.data[pe.off(rva):pe.off(rva) + n].hex(" "))
        return 0
    if cmd == "exports":
        for name, rva in sorted(pe.exports.items(), key=lambda kv: kv[1]):
            print("  0x%-6x %s" % (rva, name))
        return 0
    print("unknown command", cmd)
    return 1


if __name__ == "__main__":
    sys.exit(main())
