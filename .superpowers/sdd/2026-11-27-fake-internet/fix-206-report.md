# Fix: WinError 206 on every PowerShell call of WindowsSystemOps (Ruling 191)

**Measured (VM):** every `_powershell` call failed with `FileNotFoundError: [WinError 206]`: the whole `_SCRIPT`
(12214 chars, 32572 as `-EncodedCommand`) plus the other arguments passed CreateProcess's 32767-character limit.

**Root cause verified first:** a new test builds the exact argv `_powershell` passes for every operation of the switch
(enumerated by parsing `_SCRIPT`) and measures `subprocess.list2cmdline`. On the old code all ten failed at
33053–39909 characters (budget 30000).

**Fix (webui/net_system.py):** `_SCRIPT` stays the single source text. At import `_split_script` cuts it into the
prelude (up to `switch ($p.op) {`), one block per `'op' { ... }` branch and the rest (the `default` branch and the
catch); every line goes to exactly one part, otherwise the import fails. `_script_for(op)` = prelude + that branch +
rest; `_powershell` sends that via `-EncodedCommand` as before. An operation that is not in the switch is a
`ValueError` and nothing runs. No file on disk. PowerShell 5.1 unchanged (the code is the same text).
Largest script now: secure_dirs 2720 chars / 7256 encoded.

**Tests (tests/test_net_system.py):**
- the parsed parts put back together are exactly `_SCRIPT`, and the known ops are found;
- for every op (parametrised from the code, so a new op is covered): command line < 30000 with a large payload;
- for every op: the sent script equals prelude + exactly that branch + rest of `_SCRIPT` (payload aside) and contains
  no other branch;
- an unknown or missing op runs nothing;
- `test_the_script_is_the_same_text_whatever_the_call...` (same text for *all* ops) contradicted the ruling; it is
  replaced by: the same op gives the same text whatever the payload, two ops give different texts.

**Results:** tests/test_net_system.py `-W error`: 399 passed, 1 skipped. The net/docs/smoke test files: 3121 passed
without `-W error`. With `-W error` there are 51 failures and 202 errors, the same count as on the unchanged code (a
urllib3 `NotOpenSSLWarning`, LibreSSL on this Mac). Full suite: 7951 passed, 2 skipped.

**Not proven here:** that PowerShell on the VM accepts the shorter scripts. That needs a run on the VM.
