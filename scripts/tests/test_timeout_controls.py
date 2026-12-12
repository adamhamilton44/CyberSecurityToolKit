from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WAF = ROOT / 'scripts/bin/Osint_waf_detect_bounded'


class TimeoutControlTests(unittest.TestCase):
    def test_waf_file_timeout_continues_to_next_target(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            loot = base / 'loot'; loot.mkdir()
            targets = base / 'targets.txt'
            targets.write_text('slow.example\nfast.example\n')
            mock = base / 'bin'; mock.mkdir()
            tool = mock / 'wafw00f'
            tool.write_text('#!/bin/sh\ncase "$*" in *slow.example*) sleep 3;; *) echo "checked $*";; esac\n')
            tool.chmod(0o755)
            env = dict(os.environ, PATH=f'{mock}:/usr/bin:/bin', CSTK_MAIN_RUNNER='1',
                       CSTK_LOOT_DIR=str(loot), CSTK_WAF_REQUEST_TIMEOUT='1',
                       CSTK_WAF_TARGET_TIMEOUT='1')
            result = subprocess.run([str(WAF)], input=f'2\n{targets}\n', text=True,
                                    capture_output=True, env=env, timeout=8)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('[TIMEOUT] https://slow.example', result.stdout)
            self.assertIn('checked --timeout 1 https://fast.example', result.stdout)
            self.assertIn('[DONE] https://fast.example', result.stdout)
            self.assertIn('=== CSTK Execution Summary ===', result.stdout)
            self.assertIn('Completed: 1', result.stdout)
            self.assertIn('Timed out: 1', result.stdout)
            reports = list(loot.glob('waf-detect-*.txt'))
            self.assertEqual(len(reports), 1)
            self.assertIn('inconclusive', reports[0].read_text())

    def test_public_timeout_policy_is_present(self):
        launcher = (ROOT / 'cstk.sh').read_text()
        self.assertIn('--connect-timeout 5 --max-time 10', launcher)
        self.assertIn('2h', launcher)
        self.assertIn('10m', launcher)
        self.assertIn('30m', launcher)


if __name__ == '__main__':
    unittest.main()
