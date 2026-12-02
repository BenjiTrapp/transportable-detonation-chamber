"""How tiny.sys and renamed.sys next to this script were made; run it to write them again:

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

SAMPLES = {
    "tiny.sys": dict(subsystem=1, imports=(("ntoskrnl.exe", ("KeBugCheckEx", "IoCreateDevice")),)),
    "renamed.sys": dict(dll=True, imports=(("kernel32.dll", ("Sleep", "GetLastError")),)),
}


def main():
    for name, how in SAMPLES.items():
        data = make_pe(**how)
        with open(os.path.join(HERE, name), "wb") as fh:
            fh.write(data)
        print(f"{name}: {len(data)} bytes")


if __name__ == "__main__":
    main()
