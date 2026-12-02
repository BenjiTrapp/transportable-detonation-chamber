"""How the driver samples next to this script were made; run it to write them again:

    .venv/bin/python tests/samples/drivers/make_driver_samples.py

Neither comes off a Windows machine: both are built by `conftest.make_pe`, the
minimal-PE builder the binary-graph tests already use, so that this repository
carries no vendored binary and anybody can see what is in them.

  tiny.sys     subsystem IMAGE_SUBSYSTEM_NATIVE (1), importing ntoskrnl.exe:
               a WDM driver, which `driver_inventory.identify` must name as one.
  renamed.sys  subsystem 3 (console), importing kernel32.dll and nothing of the
               kernel: a user-mode PE under a `.sys` name, which `identify` must
               refuse with a reason. A refusal proves nothing against a file that
               is not really a PE, so this one parses - and
               tests/test_driver_inventory.py holds both files to what they claim.

Both carry IMAGE_FILE_DLL, because `make_pe` sets it on every image that has an
import table (its `dll` parameter is shadowed in the import loop). It makes no
difference here: a driver is a native subsystem and a kernel import, and
`identify` does not read the characteristics at all.

Beside them lies `signer.pem`, which this script does not write: the
certificate "Microsoft Windows Third Party Component CA 2014" (serial
330000000d690d5d7893d076df00000000000d, SHA-256 of its DER
a0f259a07039908eeb943e223fdf996e5e1e131d9aa6a602ff4672f7b9298aee), as published
in the certificate transparency logs (crt.sh id 12725867). It is a public CA
certificate and carries no key. It is here because the TBS hash of *this*
certificate is a value Microsoft's own published blocklist denies
(`<CertRoot Type="TBS" Value="D8BE9E4D...CF0AE" />`, 84 of the 217 signer rules
of DriverPolicy_Enforced.xml are 32 bytes long like it), so the test of the TBS
hash is held against Microsoft's ground truth and not against the library the
implementation uses. tests/test_drivers_api.py checks the file is still that
certificate before it computes anything from it.

The four `code_*.sys` carry machine code at RVA 0x11C0 (VA 0x1400011C0), in a section
marked executable, with the entry point on its first byte. The code pass
(webui/driver_code.py) reads them through rizin, and tests/test_driver_code.py through
the rizin answers frozen beside each one (`<name>.answers.json`, written by
capture_rizin_answers.py):

  code_x64.sys     x64, ntoskrnl.exe. DriverEntry stores MajorFunction[IRP_MJ_CREATE] and
                   [IRP_MJ_DEVICE_CONTROL]; the handler compares 0x222004 (METHOD_BUFFERED)
                   and 0x22200F (METHOD_NEITHER, FILE_ANY_ACCESS), walks a sub chain
                   (0x222010, then 4 more: 0x222014), and calls a helper that compares
                   0x226003 (METHOD_NEITHER, FILE_READ_ACCESS).
  code_x64_gs.sys  the same behind a GsDriverEntry: entry0 calls a cookie init and ends in a
                   jmp to DriverEntry.
  code_arm64.sys   0xAA64: adr/str through a copy of x0 (x19), and a movz/movk pair the
                   handler compares (0x222004). It has no sub chain: rizin 0.9.1 reads
                   `sub w10, w8, #0x222, lsl #12` as a 2-byte instruction and loses the
                   ones behind it.
  code_kmdf.sys    imports wdfldr.sys; DriverEntry stores nothing.

The bytes are written out below, one instruction per line, with rizin 0.9.1's own
disassembly of them (`rz-asm -D -o 0x1400011c0`) beside each. They were assembled by
clang's integrated assembler (`clang -c -target x86_64-pc-windows-msvc` and
`-target aarch64-pc-windows-msvc`, labels resolved by the assembler, no relocations),
not by rz-asm: rz-asm 0.9.1 assembles `mov ecx, dword ptr [rax+0x18]` as
`mov r9d, ...` and every ARM64 `adr x8, X` one byte too far (`adr x8, 0x100` becomes
`adr x8, 0x101`), so its output is wrong for exactly the instructions these samples
are about. Nothing here is computed by hand: the targets are the assembler's labels,
and the comments are rizin's reading of the bytes.

`sha1_ca.pem` and `sha1_leaf.pem` are two throwaway test certificates, public halves
only, whose keys were discarded: a self-signed CA ("TDC Test SHA-1 CA", BasicConstraints
ca=True, valid 2011-12-01 to 2030-12-01) and a code-signing leaf it signed ("TDC Test
SHA-1 Signer", serial 4242, valid 2012-01-01 to 2015-01-01), both signed with
sha1WithRSAEncryption. They are committed because `cryptography` refuses to sign with
SHA-1, and the signature facts must be held against a chain that really is SHA-1
(tests/test_driver_static.py). Made with OpenSSL 4.1:

    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out sha1_ca.pem -sha1 \\
        -subj "/CN=TDC Test SHA-1 CA" -not_before 20111201000000Z -not_after 20301201000000Z \\
        -addext "basicConstraints=critical,CA:TRUE"
    openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=TDC Test SHA-1 Signer"
    openssl x509 -req -in leaf.csr -CA sha1_ca.pem -CAkey ca.key -set_serial 4242 -sha1 \\
        -not_before 20120101000000Z -not_after 20150101000000Z \\
        -extfile <(printf "basicConstraints=CA:FALSE\\nextendedKeyUsage=codeSigning\\n") -out sha1_leaf.pem
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))          # tests/, where conftest lives

from conftest import make_pe                                        # noqa: E402 - after sys.path

CODE_X64 = bytes.fromhex(
    # DriverEntry:
    "488d0519000000"              # 0x1400011c0  lea rax, qword [rip+0x19]
    "48894170"                    # 0x1400011c7  mov qword [rcx+0x70], rax
    "488d051e000000"              # 0x1400011cb  lea rax, qword [rip+0x1e]
    "488981e0000000"              # 0x1400011d2  mov qword [rcx+0xe0], rax
    "31c0"                        # 0x1400011d9  xor eax, eax
    "c3"                          # 0x1400011db  ret
    "cccccccc"                    # 0x1400011dc  int3 x4
    # Create:
    "31c0"                        # 0x1400011e0  xor eax, eax
    "c3"                          # 0x1400011e2  ret
    "cccccccccccccccccccccccccc"  # 0x1400011e3  int3 x13
    # Handler (IRP_MJ_DEVICE_CONTROL):
    "53"                          # 0x1400011f0  push rbx
    "4883ec20"                    # 0x1400011f1  sub rsp, 0x20
    "488b82b8000000"              # 0x1400011f5  mov rax, qword [rdx+0xb8]
    "8b4818"                      # 0x1400011fc  mov ecx, dword [rax+0x18]
    "81f904202200"                # 0x1400011ff  cmp ecx, 0x222004
    "741b"                        # 0x140001205  jz 0x140001222
    "81f90f202200"                # 0x140001207  cmp ecx, 0x22200f
    "7413"                        # 0x14000120d  jz 0x140001222
    "89c8"                        # 0x14000120f  mov eax, ecx
    "2d10202200"                  # 0x140001211  sub eax, 0x222010
    "740a"                        # 0x140001216  jz 0x140001222
    "83e804"                      # 0x140001218  sub eax, 0x04
    "7405"                        # 0x14000121b  jz 0x140001222
    "e80e000000"                  # 0x14000121d  call 0x140001230
    "31c0"                        # 0x140001222  xor eax, eax
    "4883c420"                    # 0x140001224  add rsp, 0x20
    "5b"                          # 0x140001228  pop rbx
    "c3"                          # 0x140001229  ret
    "cccccccccccc"                # 0x14000122a  int3 x6
    # Helper, which Handler calls:
    "81f903602200"                # 0x140001230  cmp ecx, 0x226003
    "7505"                        # 0x140001236  jnz 0x14000123d
    "b801000000"                  # 0x140001238  mov eax, 0x01
    "c3"                          # 0x14000123d  ret
)
CODE_X64_GS = bytes.fromhex(
    # GsDriverEntry (entry0):
    "53"                          # 0x1400011c0  push rbx
    "4883ec20"                    # 0x1400011c1  sub rsp, 0x20
    "4889cb"                      # 0x1400011c5  mov rbx, rcx
    "e813000000"                  # 0x1400011c8  call 0x1400011e0
    "4889d9"                      # 0x1400011cd  mov rcx, rbx
    "4883c420"                    # 0x1400011d0  add rsp, 0x20
    "5b"                          # 0x1400011d4  pop rbx
    "eb19"                        # 0x1400011d5  jmp 0x1400011f0
    "cccccccccccccccccc"          # 0x1400011d7  int3 x9
    # CookieInit:
    "31c0"                        # 0x1400011e0  xor eax, eax
    "c3"                          # 0x1400011e2  ret
    "cccccccccccccccccccccccccc"  # 0x1400011e3  int3 x13
    # DriverEntry:
    "488d0519000000"              # 0x1400011f0  lea rax, qword [rip+0x19]
    "48894170"                    # 0x1400011f7  mov qword [rcx+0x70], rax
    "488d051e000000"              # 0x1400011fb  lea rax, qword [rip+0x1e]
    "488981e0000000"              # 0x140001202  mov qword [rcx+0xe0], rax
    "31c0"                        # 0x140001209  xor eax, eax
    "c3"                          # 0x14000120b  ret
    "cccccccc"                    # 0x14000120c  int3 x4
    # Create:
    "31c0"                        # 0x140001210  xor eax, eax
    "c3"                          # 0x140001212  ret
    "cccccccccccccccccccccccccc"  # 0x140001213  int3 x13
    # Handler (IRP_MJ_DEVICE_CONTROL):
    "53"                          # 0x140001220  push rbx
    "4883ec20"                    # 0x140001221  sub rsp, 0x20
    "488b82b8000000"              # 0x140001225  mov rax, qword [rdx+0xb8]
    "8b4818"                      # 0x14000122c  mov ecx, dword [rax+0x18]
    "81f904202200"                # 0x14000122f  cmp ecx, 0x222004
    "741b"                        # 0x140001235  jz 0x140001252
    "81f90f202200"                # 0x140001237  cmp ecx, 0x22200f
    "7413"                        # 0x14000123d  jz 0x140001252
    "89c8"                        # 0x14000123f  mov eax, ecx
    "2d10202200"                  # 0x140001241  sub eax, 0x222010
    "740a"                        # 0x140001246  jz 0x140001252
    "83e804"                      # 0x140001248  sub eax, 0x04
    "7405"                        # 0x14000124b  jz 0x140001252
    "e80e000000"                  # 0x14000124d  call 0x140001260
    "31c0"                        # 0x140001252  xor eax, eax
    "4883c420"                    # 0x140001254  add rsp, 0x20
    "5b"                          # 0x140001258  pop rbx
    "c3"                          # 0x140001259  ret
    "cccccccccccc"                # 0x14000125a  int3 x6
    # Helper, which Handler calls:
    "81f903602200"                # 0x140001260  cmp ecx, 0x226003
    "7505"                        # 0x140001266  jnz 0x14000126d
    "b801000000"                  # 0x140001268  mov eax, 0x01
    "c3"                          # 0x14000126d  ret
)
CODE_ARM64 = bytes.fromhex(
    # DriverEntry:
    "f30300aa"                    # 0x1400011c0  mov x19, x0
    "e8000010"                    # 0x1400011c4  adr x8, 0x1400011e0
    "683a00f9"                    # 0x1400011c8  str x8, [x19, 0x70]
    "28010010"                    # 0x1400011cc  adr x8, 0x1400011f0
    "687200f9"                    # 0x1400011d0  str x8, [x19, 0xe0]
    "00008052"                    # 0x1400011d4  mov w0, 0
    "c0035fd6"                    # 0x1400011d8  ret
    "1f2003d5"                    # 0x1400011dc  nop x1
    # Create:
    "00008052"                    # 0x1400011e0  mov w0, 0
    "c0035fd6"                    # 0x1400011e4  ret
    "1f2003d51f2003d5"            # 0x1400011e8  nop x2
    # Handler (IRP_MJ_DEVICE_CONTROL):
    "285c40f9"                    # 0x1400011f0  ldr x8, [x1, 0xb8]
    "081940b9"                    # 0x1400011f4  ldr w8, [x8, 0x18]
    "89008452"                    # 0x1400011f8  mov w9, 0x2004
    "4904a072"                    # 0x1400011fc  movk w9, 0x22, lsl 16
    "1f01096b"                    # 0x140001200  cmp w8, w9
    "20000054"                    # 0x140001204  b.eq 0x140001208
    "00008052"                    # 0x140001208  mov w0, 0
    "c0035fd6"                    # 0x14000120c  ret
)
CODE_KMDF = bytes.fromhex(
    # DriverEntry:
    "4889cb"                      # 0x1400011c0  mov rbx, rcx
    "31c0"                        # 0x1400011c3  xor eax, eax
    "c3"                          # 0x1400011c5  ret
)

CODE_RVA = 0x11C0                                                   # where make_pe puts `code`
NTOSKRNL = ("ntoskrnl.exe", ("IoCreateDevice", "IofCompleteRequest"))

SAMPLES = {
    "tiny.sys": dict(subsystem=1, imports=(("ntoskrnl.exe", ("KeBugCheckEx", "IoCreateDevice")),)),
    "renamed.sys": dict(dll=True, imports=(("kernel32.dll", ("Sleep", "GetLastError")),)),
    "code_x64.sys": dict(subsystem=1, imports=(NTOSKRNL,), code=CODE_X64, entry=CODE_RVA, executable=True),
    "code_x64_gs.sys": dict(subsystem=1, imports=(NTOSKRNL,), code=CODE_X64_GS, entry=CODE_RVA, executable=True),
    "code_arm64.sys": dict(subsystem=1, machine=0xAA64, imports=(NTOSKRNL,), code=CODE_ARM64, entry=CODE_RVA,
                           executable=True),
    "code_kmdf.sys": dict(subsystem=1, imports=(("wdfldr.sys", ("WdfVersionBind", "WdfVersionUnbind")), NTOSKRNL),
                          code=CODE_KMDF, entry=CODE_RVA, executable=True),
}


def main():
    for name, how in SAMPLES.items():
        data = make_pe(**how)
        with open(os.path.join(HERE, name), "wb") as fh:
            fh.write(data)
        print(f"{name}: {len(data)} bytes")


if __name__ == "__main__":
    main()
