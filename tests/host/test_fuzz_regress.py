# SPDX-License-Identifier: Apache-2.0
"""The inputs in tests/fuzz/regress/ replayed through the fuzz harnesses they were found with, built with ASan and
UBSan: each one crashed a harness (or failed one of its checks) before its fix and must run clean now.

  regress/zynqmp/   ZYNQMP=1 tests/fuzz/run.sh (zynqmp/fuzz_zynqmp_bridge.c): the ZynqMP bridge, the TA's entry
                    point and the core

Needs clang with libFuzzer and the mldsa-native / mlkem-native v2.0.0 trees (MLDSA_NATIVE_DIR, MLKEM_NATIVE_DIR)."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FUZZ = os.path.join(ROOT, "tests", "fuzz")
TOOLS = os.environ.get("AEGIS_TOOLS", os.path.expanduser("~/aegis-tools"))
MLDSA = os.environ.get("MLDSA_NATIVE_DIR", os.path.join(TOOLS, "mldsa-native", "mldsa"))
MLKEM = os.environ.get("MLKEM_NATIVE_DIR", os.path.join(TOOLS, "mlkem-native", "mlkem"))


def _libfuzzer():
    if not shutil.which("clang"):
        return False
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "t.c")
        with open(src, "w") as f:
            f.write("#include <stdint.h>\n#include <stddef.h>\n"
                    "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { (void)d; (void)n; return 0; }\n")
        return subprocess.run(["clang", "-fsanitize=fuzzer", src, "-o", os.path.join(d, "t")],
                              capture_output=True).returncode == 0


@unittest.skipUnless(os.path.isdir(MLDSA) and os.path.isdir(MLKEM) and _libfuzzer(),
                     "needs clang with libFuzzer and mldsa-native / mlkem-native")
class FuzzRegress(unittest.TestCase):
    def replay(self, mode, name):
        inputs = sorted(os.path.join(FUZZ, "regress", name, f) for f in os.listdir(os.path.join(FUZZ, "regress", name)))
        self.assertTrue(inputs)
        with tempfile.TemporaryDirectory() as out:
            env = dict(os.environ, FUZZ_OUT=out, BUILD_ONLY="1", **{mode: "1"})
            subprocess.run(["sh", os.path.join(FUZZ, "run.sh")], env=env, check=True, capture_output=True)
            for path in inputs:
                r = subprocess.run([os.path.join(out, "fuzz_target"), path], capture_output=True, text=True,
                                   errors="replace", cwd=out)
                self.assertEqual(r.returncode, 0, "%s:\n%s" % (os.path.basename(path), r.stderr[-3000:]))

    def test_zynqmp_bridge(self):
        """The bridge never reads or writes past its reply buffer, whatever size the secure side reports, and sets a
        send timeout on every connection before it answers."""
        self.replay("ZYNQMP", "zynqmp")


if __name__ == "__main__":
    unittest.main()
