from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = (ROOT / 'cstk.sh').read_text()


class UserExperienceTests(unittest.TestCase):
    def test_main_menu_groups_and_dispatches_new_shortcuts(self):
        body = LAUNCHER[LAUNCHER.index('main_menu() {'):LAUNCHER.index('\nhandle_input() {')]
        for heading in ('TOOLS:', 'ENGAGEMENTS:', 'AUTOMATION / UPDATES:', 'HELPERS:'):
            self.assertIn(heading, body)
        for route in (
            '5|8) clear; defense_menu',
            '6|7) clear; private_data_menu',
            '[Bb]) toggle_auth',
            '[Cc]) toggle_fonts',
            '[Mm]) clear; show_man_page',
            '[Hh]) clear; more_help',
        ):
            self.assertIn(route, body)

    def test_doctor_is_read_only_and_has_actionable_checks(self):
        body = LAUNCHER[LAUNCHER.index('run_doctor() {'):LAUNCHER.index('\nshow_guided_tour() {')]
        for expected in ('realpath -e /usr/local/bin/cstk', 'sha256sum --quiet -c', 'dpkg --audit', 'docker info',
                         'man -w cstk', 'git -C "$home_dir" status --porcelain'):
            self.assertIn(expected, body)
        for forbidden in ('apt-get install', 'systemctl start', 'chmod -R', 'chown -R'):
            self.assertNotIn(forbidden, body)

    def test_tour_content_can_render_without_starting_tools(self):
        body = LAUNCHER[LAUNCHER.index('show_guided_tour() {'):LAUNCHER.index('\nmark_tour_complete() {')]
        body = body.replace("[[ -t 0 && -t 1 ]] || { echo 'The guided tour requires an interactive terminal.' >&2; return 2; }", ':')
        command = "O= G= X= CSTK_USER_DATA_DIR=/private/cstk; clear() { :; }; " + body + "\nshow_guided_tour\n"
        result = subprocess.run(['bash', '-c', command], input='\n\n\n', text=True,
                                capture_output=True, check=True)
        self.assertIn('Welcome to CSTK', result.stdout)
        self.assertIn('Engagements and lab mode', result.stdout)
        self.assertIn('cstk --doctor', result.stdout)


if __name__ == '__main__':
    unittest.main()
