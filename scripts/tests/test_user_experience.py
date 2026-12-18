from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
LAUNCHER = (ROOT / 'cstk.sh').read_text()


class UserExperienceTests(unittest.TestCase):
    def test_local_helpers_do_not_request_engagement_or_enable_lab(self):
        guard = LAUNCHER[LAUNCHER.index('engagement_dispatch_guard() {'):LAUNCHER.index('\nrun_guarded_operation() {')]
        command = guard + '''
unset CSTK_STANDALONE_LAB CSTK_ENGAGEMENT_ID CSTK_ENGAGEMENT_SLUG
for tool in extract_arch hash_id r_b_g_wrapper cstk_ai_analyst; do
    engagement_dispatch_guard "$tool" || exit 1
done
[[ -z ${CSTK_STANDALONE_LAB:-} && -z ${CSTK_ENGAGEMENT_ID:-} ]] || exit 2
engagement_dispatch_guard unreviewed_tool && exit 3
CSTK_ENGAGEMENT_ID=selected
engagement_dispatch_guard unreviewed_tool && exit 4
exit 0
'''
        result = subprocess.run(['bash', '-c', command], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, check=True)
        self.assertIn('restricted in local mode', result.stderr)
        self.assertIn('selected engagement scope', result.stderr)

    def test_engagement_storage_is_lazy_and_backups_include_existing_records(self):
        startup = LAUNCHER.split('######################### MAIN SCRIPT', 1)[1]
        self.assertNotIn('mkdir -p -- "$CSTK_ENGAGEMENTS_DIR"', startup)
        archive = LAUNCHER[LAUNCHER.index('create_private_data_archive() {'):LAUNCHER.index('\nprivate_data_menu() {')]
        helper = LAUNCHER[LAUNCHER.index('run_engagement_helper() {'):LAUNCHER.index('\napply_engagement_selection() {')]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for folder in ('Loot', 'Malware', 'Logs', 'Keys'):
                (root / folder).mkdir()
            command = '''
set -e
CSTK_USER_DATA_DIR=$1
CSTK_ENGAGEMENTS_DIR=$1/Engagements
cstk_export_dir=$1
engagement_helper=/usr/bin/true
secure_user_data_permissions() { :; }
prepare_export_dir() { :; }
run_as_cstk_user() { "$@"; }
''' + archive + helper + '''
create_private_data_archive plain
[[ ! -e "$CSTK_ENGAGEMENTS_DIR" ]]
run_engagement_helper list
[[ -d "$CSTK_ENGAGEMENTS_DIR" ]]
touch "$CSTK_ENGAGEMENTS_DIR/record"
create_private_data_archive plain
'''
            subprocess.run(['bash', '-c', command, 'fixture', directory], check=True, capture_output=True)
            archives = sorted(root.glob('*.tar.gz'))
            self.assertEqual(len(archives), 2)
            with tarfile.open(archives[0]) as first, tarfile.open(archives[1]) as second:
                self.assertEqual(set(first.getnames()), {'Loot', 'Malware', 'Logs', 'Keys'})
                self.assertIn('Engagements/record', second.getnames())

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
