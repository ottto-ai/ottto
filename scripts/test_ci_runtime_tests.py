#!/usr/bin/env python3
"""Synthetic regressions for ci_runtime_tests.py; never runs cargo."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import signal
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

SCRIPT = Path(__file__).with_name('ci_runtime_tests.py').resolve()
spec = importlib.util.spec_from_file_location('ci_runtime_tests', SCRIPT)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class SerialSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.src = Path(self.temp.name)

    def write(self, name, text):
        path = self.src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def test_every_attribute_form_marks_the_next_fn(self):
        self.write('a.rs', '\n'.join([
            'use serial_test::serial;',
            '// Tests below hold #[serial] because they swap HOME.',
            '#[test]',
            '#[serial]',
            'fn bare() {}',
            '#[test]',
            '#[serial(source_manifests)]',
            '#[serial(client_report)]',
            '/// Stacked keys.',
            '#[ignore = "run natively in serial isolation"]',
            '',
            'fn stacked() {}',
            '#[test]',
            'fn not_serial() {}',
        ]))
        self.write('nested/b.rs', '    #[serial_test::serial(source_cadences)]\n    #[test]\n    pub fn pathed() {}\n')
        self.assertEqual(runner.serial_test_functions(self.src), {'bare', 'stacked', 'pathed'})

    def test_multi_line_attribute_after_serial(self):
        self.write('a.rs', '\n'.join([
            '#[test]',
            '#[serial(source_manifests)]',
            '#[cfg_attr(',
            '    not(any(target_os = "macos", target_os = "linux")),',
            '    ignore = "needs macOS heap layout"',
            ')]',
            'fn gated() {}',
        ]) + '\n')
        self.assertEqual(runner.serial_test_functions(self.src), {'gated'})

    def test_unknown_forms_fail_closed(self):
        cases = {
            'parallel': '#[parallel]\n#[test]\nfn a() {}\n',
            'file lock': '#[file_serial]\n#[test]\nfn a() {}\n',
            'same line': '#[test] #[serial]\nfn a() {}\n',
            'grouped use': 'use serial_test::{serial, parallel};\n',
            'cfg_attr': '#[cfg_attr(test, serial)]\nfn a() {}\n',
            'macro body': '#[serial]\n#[test]\nfn $name() {}\n',
            'dangling': '#[serial]\n',
            'multi-line cfg_attr': '#[serial]\n#[cfg_attr(\n    test,\n    parallel\n)]\nfn a() {}\n',
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.write('a.rs', text)
                with self.assertRaises(runner.SetupError):
                    runner.serial_test_functions(self.src)

    def test_a_tree_without_serial_tests_is_an_error(self):
        self.write('a.rs', '#[test]\nfn a() {}\n')
        with self.assertRaises(runner.SetupError):
            runner.serial_test_functions(self.src)

    def test_the_service_crate_parses(self):
        source = SCRIPT.parent.parent / runner.SERVICE_SRC
        self.assertGreater(len(runner.serial_test_functions(source)), 100)


class GroupTests(unittest.TestCase):
    def test_selects_by_function_name_and_rejects_clashes(self):
        lib = ['a::tests::one', 'a::tests::two', 'b::tests::one']
        others = ['tests::cli_case']
        self.assertEqual(runner.serial_group(lib, {'one'}), ['a::tests::one', 'b::tests::one'])
        runner.require_unique(['a::tests::one'], lib + others)
        with self.assertRaises(runner.SetupError):
            runner.require_unique(['a::tests::one'], lib + others + ['a::tests::one'])
        with self.assertRaises(runner.SetupError):
            runner.serial_group(lib, {'missing'})

    def test_shards_cover_every_name_once(self):
        names = [f't{i}' for i in range(10)]
        shares = [runner.shard_of(names, (i, 3)) for i in (1, 2, 3)]
        self.assertEqual(sorted(sum(shares, [])), sorted(names))
        self.assertEqual(shares[0], ['t0', 't3', 't6', 't9'])
        self.assertEqual(runner.shard_of(names, (1, 1)), names)


class CoverageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        sha = mock.patch.dict(os.environ, {'GITHUB_SHA': 'pilot-sha'})
        sha.start()
        self.addCleanup(sha.stop)

    def test_mac_selection_resolves_exact_names_and_reviewed_modules(self):
        manifest = self.root / 'manifest.txt'
        manifest.write_text('# native coverage\nwatcher::tests::*\nlayout::receipt\n')
        catalog = {
            'runtime/service src/lib.rs\twatcher::tests::native_event',
            'runtime/service src/lib.rs\twatcher::tests::ignored_fixture',
            'runtime/core src/lib.rs\tlayout::receipt',
            'runtime/core src/lib.rs\tlayout::receipt_fixture',
            'runtime/service src/lib.rs\tportable',
        }
        selected = runner.coverage.mac_selection(catalog, manifest)
        self.assertEqual(selected, catalog - {
            'runtime/core src/lib.rs\tlayout::receipt_fixture',
            'runtime/service src/lib.rs\tportable',
        })
        manifest.write_text('misspelled::test\n')
        with self.assertRaisesRegex(runner.coverage.CoverageError, 'matches no tests'):
            runner.coverage.mac_selection(catalog, manifest)

    def test_execution_joins_unit_and_doctest_ids_but_excludes_ignored(self):
        rows = [
            '     Running unittests src/lib.rs (target/debug/deps/service-1234abcd)',
            'test same_name ... ok',
            'test fixture ... ignored, invoked as a subprocess',
            'test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 3 filtered out',
            '     Running tests/scope.rs (target/debug/deps/scope-3456abcd)',
            'test same_name ... FAILED',
            'failures:',
            'test captured_child ... ok',
            'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out',
            'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out',
            '   Doc-tests service',
            'test src/lib.rs - example (line 42) ... ok',
            'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out',
        ]
        executed, ignored = runner.coverage.test_ids(rows, 'runtime', listing=False)
        self.assertEqual(executed, {
            'runtime/service src/lib.rs\tsame_name',
            'runtime/scope tests/scope.rs\tsame_name',
            'runtime/doc service\tsrc/lib.rs - example (line 42)',
        })
        self.assertEqual(ignored, {'runtime/service src/lib.rs\tfixture'})
        with self.assertRaisesRegex(runner.coverage.CoverageError, 'libtest reported'):
            runner.coverage.test_ids(rows[0:1] + rows[2:], 'runtime', listing=False)

    def test_receipt_counts_inherited_fixture_successes_once(self):
        for binary, fixture, child_count in (
            ('ottto_core', 'claude_config_slots::tests::multiprocess_settings_child', 9),
            ('ottto_service', 'agent_status::tests::claude_collection_attempt_lock_child', 2),
        ):
            with self.subTest(binary=binary):
                marker = f'     Running unittests src/lib.rs (target/debug/deps/{binary}-1234abcd)'
                success = f'test {fixture} ... ok'
                child_summary = 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 214 filtered out'
                parent_summary = 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out'
                rows = [
                    marker, 'running 3 tests', success, 'running 1 test', 'running 1 test',
                    success, child_summary, 'test tests::unrelated ... ok',
                    *([success, child_summary] * (child_count - 1)),
                    'test tests::multiprocess_parent ... ok', parent_summary,
                ]
                executed, ignored = runner.coverage.test_ids(rows, 'runtime', listing=False)
                prefix = f'runtime/{binary} src/lib.rs\t'
                self.assertEqual(executed, {prefix + name for name in
                                            (fixture, 'tests::unrelated', 'tests::multiprocess_parent')})
                self.assertEqual(ignored, set())

                with self.assertRaisesRegex(runner.coverage.CoverageError, 'libtest reported'):
                    runner.coverage.test_ids(
                        [row for row in rows if 'tests::unrelated' not in row], 'runtime', listing=False
                    )
                for duplicate in (f'test {fixture} ... FAILED', f'test {fixture} ... ignored',
                                  'test tests::unrelated ... ok'):
                    with self.subTest(duplicate=duplicate), self.assertRaisesRegex(
                        runner.coverage.CoverageError, 'duplicate executed ID'
                    ):
                        runner.coverage.test_ids([*rows[:-1], duplicate, parent_summary], 'runtime', listing=False)

                with self.assertRaisesRegex(runner.coverage.CoverageError, 'duplicate executed ID'):
                    runner.coverage.test_ids(
                        [*rows, marker, 'running 1 test', success, child_summary], 'runtime', listing=False
                    )

    def test_binary_log_supplies_top_level_ids_when_diagnostics_split_console_results(self):
        directory = self.root / 'main'
        executable = 'target/debug/deps/ottto_core-1234abcd'
        binary = Path(executable).name
        runner.coverage.binary_log_config(directory, {binary: ['--lib']})
        path = directory / f'{binary}.log'
        with mock.patch.object(runner.coverage.os, 'execv') as execute:
            runner.coverage.exec_test_binary(directory, executable, ['--exact', 'case'])
            execute.assert_called_once_with(executable, [executable, '--exact', 'case', '--logfile', str(path)])
            with self.assertRaises(FileExistsError):
                runner.coverage.exec_test_binary(directory, executable, ['--exact', 'case'])

        fixture = 'claude_config_slots::tests::multiprocess_settings_child'
        path.write_text(f'ok {fixture}\nok case\nignored: helper ignored_case\n')
        rows = [
            f'     Running unittests src/lib.rs ({executable})',
            'running 3 tests',
            'running 1 test',
            f'test {fixture} ... ok',
            'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 214 filtered out',
            f'test {fixture} ... ok',
            'test case ... ottto-service: local_resources diagnostic',
            'ok',
            'test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out',
            '   Doc-tests ottto_core',
            'test src/lib.rs - example (line 7) ... ok',
            'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out',
        ]
        executed, ignored = runner.coverage.test_ids(rows, 'runtime', listing=False, binary_logs=directory)
        self.assertEqual(executed, {
            f'runtime/ottto_core src/lib.rs\t{fixture}',
            'runtime/ottto_core src/lib.rs\tcase',
            'runtime/doc ottto_core\tsrc/lib.rs - example (line 7)',
        })
        self.assertEqual(ignored, {'runtime/ottto_core src/lib.rs\tignored_case'})
        path.write_text(f'ok {fixture}\nok {fixture}\nignored: helper ignored_case\n')
        with self.assertRaisesRegex(runner.coverage.CoverageError, 'duplicate executed ID'):
            runner.coverage.test_ids(rows, 'runtime', listing=False, binary_logs=directory)

    def test_receipts_detect_lost_native_coverage_and_bind_comparison_to_sha(self):
        mac, ubuntu, full = (self.root / lane for lane in ('mac', 'ubuntu', 'full'))
        native = 'runtime/service src/lib.rs\tnative'
        portable = 'runtime/doc service\tsrc/lib.rs - portable (line 1)'
        linux = 'runtime/service src/lib.rs\tlinux_only'
        connector = 'connectors/sdk src/lib.rs\tconnector_contract'
        write = runner.coverage.write_receipt
        for lane in (mac, ubuntu, full):
            write(lane / 'connectors.json', {connector} if lane != mac else set(),
                  {connector} if lane == mac else None)
        write(mac / 'runtime.json', {native}, {native, portable})
        write(ubuntu / 'runtime.json', {portable, linux})
        write(full / 'runtime.json', {native, portable})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            runner.coverage.verify(mac, ubuntu, 'pilot-sha', full)
        self.assertIn(linux, out.getvalue())
        self.assertIn(native, out.getvalue())

        with contextlib.redirect_stdout(io.StringIO()) as out:
            runner.coverage.verify(None, ubuntu, 'pilot-sha')
        self.assertIn('Ubuntu only: 3 IDs', out.getvalue())
        for lanes in ((None, mac, 'pilot-sha'), (None, ubuntu, 'another-sha'), (None, ubuntu, 'pilot-sha', full)):
            with self.subTest(lanes=lanes), self.assertRaises(runner.coverage.CoverageError):
                runner.coverage.verify(*lanes)

        with self.assertRaisesRegex(runner.coverage.CoverageError, 'different SHA'):
            runner.coverage.verify(mac, ubuntu, 'another-sha', full)
        write(full / 'runtime.json', {native})
        with self.assertRaisesRegex(runner.coverage.CoverageError, 'full Mac execution'):
            runner.coverage.verify(mac, ubuntu, 'pilot-sha', full)
        write(mac / 'runtime.json', {native}, {native, portable, 'runtime/service src/lib.rs\tnew_macos_only'})
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                runner.coverage.CoverageError, '(?s)missing .*new_macos_only.*ci_macos_runtime_tests.txt'):
            runner.coverage.verify(mac, ubuntu, 'pilot-sha')

    def test_aggregate_requires_success_for_every_active_child(self):
        require = runner.coverage.require_children
        require('split', 'success', 'success', 'skipped')
        require('full', 'success', 'skipped', 'skipped')
        require('linux', 'skipped', 'success', 'skipped')
        for macos, ubuntu in (('success', 'success'), ('failure', 'success'), ('abandoned', 'success'),
                              ('skipped', 'skipped'), ('skipped', 'failure')):
            with self.subTest(macos=macos, ubuntu=ubuntu), self.assertRaises(runner.coverage.CoverageError):
                require('linux', macos, ubuntu, 'skipped')
        require('compare', 'success', 'success', 'success')
        for status in ('', 'skipped', 'failure', 'cancelled', 'neutral'):
            with self.subTest(status=status), self.assertRaises(runner.coverage.CoverageError):
                require('split', status, 'success', 'skipped')
            with self.subTest(status=status), self.assertRaises(runner.coverage.CoverageError):
                require('split', 'success', status, 'skipped')
        with self.assertRaises(runner.coverage.CoverageError):
            require('compare', 'success', 'success', 'skipped')


class MacSelectionGuardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/runtime"]\n')
        crate = self.root / "crates/runtime"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text('[package]\nname = "runtime"\n')
        (crate / "src/lib.rs").write_text('mod checks;\n')
        self.source = crate / "src/checks.rs"
        self.manifest = self.root / "macos.txt"
        self.manifest.write_text('checks::selected::*\n')
        self.exclusions = self.root / "excluded.txt"
        self.exclusions.write_text('# Reviewed exclusions\n')

    def guard(self, source):
        self.source.write_text(source)
        with contextlib.redirect_stdout(io.StringIO()):
            runner.coverage.guard_macos_selection(self.root, self.manifest, self.exclusions)

    def test_selected_platform_tests_pass(self):
        self.guard("""
mod selected {
    #[test]
    fn native() {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert!(cfg!(target_os = "macos") || cfg!(target_os = "linux"));
    }
}
""")

    def test_an_unselected_test_with_an_os_specific_assertion_fails(self):
        with self.assertRaisesRegex(runner.coverage.CoverageError, r"checks::native \(body\)"):
            self.guard("""
#[test]
fn native() {
    #[cfg_attr(target_os = "macos", allow(unused_variables))]
    let answer = cfg!(target_os = "macos");
}
""")

    def test_unselected_caller_of_platform_helper_fails(self):
        with self.assertRaisesRegex(runner.coverage.CoverageError, r"checks::native \(helper answer\)"):
            self.guard("""
fn answer() -> bool { cfg!(target_os = "macos") }
#[test]
fn native() { assert_eq!(answer(), false); }
""")

    def test_a_reasoned_exact_exclusion_passes(self):
        self.exclusions.write_text(
            'crates/runtime/src/checks.rs:checks::linux_watch # Only Linux adds an inotify assertion.\n'
        )
        self.guard("""
#[test]
fn linux_watch() {
    #[cfg(target_os = "linux")]
    assert!(true);
}
""")
        self.exclusions.write_text('crates/runtime/src/checks.rs:checks::linux_watch\n')
        with self.assertRaisesRegex(runner.coverage.CoverageError, "needs a unique test and a reason"):
            self.guard("")

    def test_portable_body_ignores_comments_strings_and_non_macos_outer_cfg(self):
        self.guard("""
#[cfg(unix)]
#[test]
fn portable_body() {
    // #[cfg(target_os = "macos")] panic!();
    let text = r#"cfg!(target_os = "macos")"#;
    assert!(!text.is_empty());
}
#[cfg(target_os = "linux")]
#[test]
fn linux_only() {}
#[cfg(not(target_os = "macos"))]
#[test]
fn not_mac() {}
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn both() {}
#[cfg(target_os = "macos")]
#[ignore = "manual"]
#[test]
fn ignored_mac() {}
""")

    def test_an_unselected_macos_only_test_fails_and_no_exclusion_covers_it(self):
        source = """
#[cfg(target_os = "macos")]
#[test]
#[serial_test::serial]
fn acl_check() {}
"""
        with self.assertRaisesRegex(
                runner.coverage.CoverageError,
                r"checks\.rs:2: checks::acl_check \(macOS-only cfg\) must run on Mac: add it to "
                r"scripts/ci_macos_runtime_tests\.txt"):
            self.guard(source)
        self.exclusions.write_text('crates/runtime/src/checks.rs:checks::acl_check # Never runs on Linux.\n')
        with self.assertRaisesRegex(runner.coverage.CoverageError, "checks::acl_check \\(macOS-only cfg\\)"):
            self.guard(source)
        self.exclusions.write_text('# Reviewed exclusions\n')
        self.manifest.write_text('checks::selected::*\nchecks::acl_check\n')
        self.guard(source)

    def test_macos_only_modules_and_file_attributes_need_selection(self):
        (self.root / "crates/runtime/src/lib.rs").write_text(
            'mod checks;\n#[cfg(all(unix, target_os = "macos"))]\nmod native;\n'
        )
        native = self.root / "crates/runtime/src/native.rs"
        native.write_text('#[cfg(test)]\nmod tests {\n    #[test]\n    fn handoff() {}\n}\n')
        with self.assertRaisesRegex(runner.coverage.CoverageError, r"native::tests::handoff \(macOS-only cfg\)"):
            self.guard("")
        native.unlink()
        (self.root / "crates/runtime/src/lib.rs").write_text('mod checks;\n')
        with self.assertRaisesRegex(runner.coverage.CoverageError, r"checks::inline::gated \(macOS-only cfg\)"):
            self.guard("""
mod inline {
    #![cfg(target_os = "macos")]
    #[test]
    fn gated() {}
}
""")
        with self.assertRaisesRegex(runner.coverage.CoverageError, r"checks::by_feature \(macOS-only cfg\)"):
            self.guard("""
#[cfg(all(target_os = "macos", feature = "native"))]
#[test]
fn by_feature() {}
""")

    def test_cfg_evaluation(self):
        keeps = runner.coverage.cfg_keeps
        cases = {
            '#[cfg(target_os = "macos")]': (True, False),
            '#[cfg(not(target_os = "macos"))]': (False, True),
            '#[cfg(all(unix, any(target_os = "macos", target_os = "ios")))]': (True, False),
            '#[cfg(any())]': (False, False),
            '#[cfg(all())]': (True, True),
            '#[cfg(feature = "x")]': (None, None),
            '#[cfg(any(feature = "x", target_os = "macos"))]': (True, None),
            '#[cfg(target_family = "windows")]': (False, False),
            '#[cfg(not(target_os = "macos", unix))]': (None, None),
            '#[cfg(target_os = )]': (None, None),
            '#[cfg_attr(target_os = "macos", ignore)]': (True, True),
            '#[serial_test::serial]': (True, True),
        }
        for attr, expected in cases.items():
            with self.subTest(attr=attr):
                self.assertEqual((keeps(attr, "macos"), keeps(attr, "linux")), expected)

    def test_connector_cfg_requires_review_even_if_name_matches_runtime_selector(self):
        crate = self.root / "crates/connector"
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text('[package]\nname = "connector"\n')
        (self.root / "crates/Cargo.toml").write_text('[workspace]\nmembers = ["connector"]\n')
        (crate / "src/lib.rs").write_text("""
mod checks {
    mod selected {
        #[test]
        fn connector_only() { assert!(cfg!(target_os = "macos")); }
    }
}
""")
        with self.assertRaisesRegex(runner.coverage.CoverageError, "checks::selected::connector_only"):
            self.guard("")


class SummaryTests(unittest.TestCase):
    STREAM = [
        '\x1b[1m\x1b[92m     Running\x1b[0m unittests src/lib.rs (target/debug/deps/ottto_core-0123abcd)\n',
        'test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n',
        '     Running unittests src/lib.rs (target/debug/deps/ottto_service-89abcdef)\n',
        'running 5 tests\n',
        'Running a child probe\n',
        'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 0.0s\n',
        'test result: FAILED. 3 passed; 1 failed; 1 ignored; 0 measured; 2 filtered out; finished in 9s\n',
        '     Running unittests src/main.rs (target/debug/deps/ottto_service-76543210)\n',
        'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n',
        '   Doc-tests ottto_service\n',
    ]

    def test_lib_summary_is_the_last_one_inside_the_lib_target(self):
        summary = runner.libtest_log.lib_summary
        self.assertEqual(summary(self.STREAM, 'ottto_service'), (3, 1, 1, 0, 2))
        self.assertEqual(summary(self.STREAM[3:7], None), (3, 1, 1, 0, 2))
        self.assertIsNone(summary(self.STREAM[:2], 'ottto_service'))

    def test_counts_must_partition_the_lib(self):
        self.assertEqual(runner.check_counts('g', (3, 1, 1, 0, 2), 5, 2), [])
        self.assertTrue(runner.check_counts('g', (3, 1, 1, 0, 2), 5, 3))
        self.assertTrue(runner.check_counts('g', (3, 1, 0, 0, 2), 5, 2))
        self.assertTrue(runner.check_counts('g', None, 5, 2))

    def test_required_test_must_print_ok(self):
        lines = ['test a::receipt ... ok\n', 'test b::flaky ... ok\n', 'test b::flaky ... FAILED\n',
                 'test c::skipped ... ignored\n']
        self.assertEqual(runner.require_passed(['a::receipt'], lines), [])
        self.assertEqual(
            runner.require_passed(['b::flaky', 'c::skipped', 'receipt'], lines),
            ['b::flaky: did not pass (FAILED)', 'c::skipped: did not pass (ignored)', 'receipt: did not pass (not run)'],
        )


class RetryTests(unittest.TestCase):
    LIB = '     Running unittests src/lib.rs (target/debug/deps/ottto_service-89abcdef)\n'
    CLI = '     Running tests/cli.rs (target/debug/deps/cli-0123abcd)\n'

    @staticmethod
    def summary(passed, failed):
        state = 'FAILED' if failed else 'ok'
        return f'test result: {state}. {passed} passed; {failed} failed; 0 ignored; 0 measured; 0 filtered out\n'

    @staticmethod
    def exited(binary, status=None):
        """Cargo 1.95's lines after a failing test binary: the rerun line alone
        for libtest's exit 101, plus the process line for a signal or other code."""
        text = '\x1b[1m\x1b[91merror\x1b[0m: test failed, to rerun pass `-p ottto-service --lib`\n'
        if status:
            text += (f"Caused by:\n  process didn't exit successfully: `/w/target/debug/deps/{binary} "
                     f'--nocapture` ({status})\n')
        return text

    @staticmethod
    def total(n):
        return f'\x1b[1m\x1b[91merror\x1b[0m: {n} target{"s" if n > 1 else ""} failed:\n    `--lib`\n'

    def plan(self, lines, required=(), limit=3, scope_of=lambda binary: [binary], status=101):
        return runner.retry_plan([(lines, scope_of, status)], set(required), limit)

    def test_failed_names_map_to_their_binary(self):
        lines = [self.LIB, 'test a::one ... FAILED\n', 'test a::two ... ok\n', self.summary(1, 1),
                 self.exited('ottto_service-89abcdef'),
                 self.CLI, 'test case ... FAILED\n', self.summary(0, 1), self.exited('cli-0123abcd'),
                 '   Doc-tests ottto_service\n', self.summary(2, 0), self.total(2)]
        self.assertEqual(self.plan(lines), ([('a::one', ['ottto_service-89abcdef']), ('case', ['cli-0123abcd'])], None))

    def test_a_name_split_from_its_verdict_comes_from_the_failures_list(self):
        # --nocapture: other output landed between "test NAME ..." and "FAILED"
        # (merge-queue run 45641961926); only libtest's closing list names it.
        name = 'mcp_inventory::tests::probe_mcp_protected_deadline_defers_busy_inventory_until_safe'
        split = [self.LIB, f'test {name} ... \n', f"thread '{name}' (171418) panicked at src/m.rs:1:9:\n",
                 'ottto-service: local_resources {"stage":"walk_gate"}\n', 'FAILED\n', 'test a::two ... ok\n',
                 '\n', 'failures:\n', '\n', 'failures:\n', f'    {name}\n', '\n', self.summary(1, 1),
                 self.exited('ottto_service-89abcdef'), self.total(1)]
        self.assertEqual(self.plan(split), ([(name, ['ottto_service-89abcdef'])], None))
        # Captured output first, then the names: only the last list counts.
        captured = [self.LIB, 'test a::one ... \n', 'noise\n', 'FAILED\n', '\n', 'failures:\n', '\n',
                    '---- a::one stdout ----\n', '    not_a_test_name\n', '\n', 'failures:\n', '    a::one\n', '\n',
                    self.summary(0, 1), self.exited('ottto_service-89abcdef'), self.total(1)]
        self.assertEqual(self.plan(captured), ([('a::one', ['ottto_service-89abcdef'])], None))
        # A child probe's list is not the binary's: the last summary wins.
        child = [self.LIB, 'failures:\n', '    child::probe\n', self.summary(0, 1), 'test a::one ... \n', 'FAILED\n',
                 self.summary(0, 1), self.exited('ottto_service-89abcdef'), self.total(1)]
        plan, reason = self.plan(child)
        self.assertEqual(plan, [])
        self.assertIn('cannot retry by test name', reason)
        # The list must still agree with the summary count.
        short = [self.LIB, 'test a::one ... \n', 'FAILED\n', 'failures:\n', '    a::one\n', '\n', self.summary(0, 2),
                 self.exited('ottto_service-89abcdef'), self.total(1)]
        self.assertEqual(self.plan(short)[0], [])

    def test_retries_nothing_it_cannot_tie_to_a_name(self):
        lib_fail = [self.LIB, 'test a::one ... FAILED\n']
        flaky_one = [self.CLI, 'test case ... FAILED\n', self.summary(0, 1), self.exited('cli-0123abcd'), self.total(2)]
        cases = {
            'crash': lib_fail + [self.exited('ottto_service-89abcdef'), self.total(1)],
            'count mismatch': lib_fail + [self.summary(0, 2), self.exited('ottto_service-89abcdef'), self.total(1)],
            'signal': lib_fail + [self.summary(0, 1), self.exited('ottto_service-89abcdef', 'signal: 11, SIGSEGV'),
                                  self.total(1)],
            'other exit code': lib_fail + [self.summary(0, 1), self.exited('ottto_service-89abcdef', 'exit status: 1'),
                                           self.total(1)],
            'no cargo error line': lib_fail + [self.summary(0, 1), self.total(1)],
            'no closing total': lib_fail + [self.summary(0, 1), self.exited('ottto_service-89abcdef')],
            # A child probe printed a clean summary, then the binary aborted; a
            # retried flaky test elsewhere must not turn that green.
            'crash after child summary': [self.LIB, 'running 1 test\n', self.summary(1, 0),
                                          self.exited('ottto_service-89abcdef', 'signal: 6, SIGABRT')] + flaky_one,
            'non-zero exit, clean summary': [self.LIB, self.summary(3, 0),
                                             self.exited('ottto_service-89abcdef')] + flaky_one,
            'doc-test': ['   Doc-tests ottto_core\n', self.summary(1, 1),
                         'error: doctest failed, to rerun pass `-p ottto-core --doc`\n'],
            'no names': ['error: could not compile\n'],
            # Cargo could not start the binary: Running line, no summary.
            'never executed': [self.LIB, 'error: test failed, to rerun pass `-p ottto-service --lib`\n',
                               'Caused by:\n', '  could not execute process `/w/x` (never executed)\n'] + flaky_one,
            'two rerun lines': lib_fail + [self.summary(0, 1), self.exited('ottto_service-89abcdef'),
                                           self.exited('ottto_service-89abcdef'), self.total(2)],
            'target total off': lib_fail + [self.summary(0, 1), self.exited('ottto_service-89abcdef'), self.total(2)],
            'cargo error before any binary': [self.exited('x')] + flaky_one,
        }
        for label, lines in cases.items():
            with self.subTest(label):
                plan, reason = self.plan(lines)
                self.assertEqual(plan, [])
                self.assertTrue(reason)
        plan, reason = self.plan(lib_fail + [self.summary(0, 1), self.exited('ottto_service-89abcdef'), self.total(1)],
                                 scope_of=lambda _b: None)
        self.assertIn('unknown test binary', reason)
        # A failed group with nothing to retry blocks the other group's retry.
        retried = [self.CLI, 'test case ... FAILED\n', self.summary(0, 1), self.exited('cli-0123abcd'), self.total(1)]
        plan, reason = runner.retry_plan([(['error: build failed\n'], lambda b: [b], 101),
                                          (retried, lambda b: [b], 101)], set(), 3)
        self.assertEqual(plan, [])
        self.assertIn('without a failed test name', reason)
        # A group that passed is not read at all.
        plan, reason = runner.retry_plan([(['test x ... FAILED\n'], lambda b: [b], 0),
                                          (retried, lambda b: [b], 101)], set(), 3)
        self.assertEqual((plan, reason), ([('case', ['cli-0123abcd'])], None))

    def test_limit_money_and_receipts_are_never_retried(self):
        four = [self.LIB, *[f'test a::t{i} ... FAILED\n' for i in range(4)], self.summary(0, 4),
                self.exited('ottto_service-89abcdef'), self.total(1)]
        self.assertIn('over the retry limit', self.plan(four)[1])
        self.assertEqual(len(self.plan(four, limit=4)[0]), 4)
        for name in ('snapshot_sync::claude_money_e2_pipeline_tests::x', 'snapshots::state_v2_money_tests::y',
                     'a::money_equivalence_tests::m::z', 'layout::receipt'):
            with self.subTest(name):
                lines = [self.LIB, f'test {name} ... FAILED\n', self.summary(0, 1), self.exited('ottto_service-89abcdef'),
                         self.total(1)]
                plan, reason = self.plan(lines, required=['layout::receipt'])
                self.assertEqual(plan, [])
                self.assertIn('never retried', reason)

    def test_binaries_from_cargo_json(self):
        def artifact(kind, name, exe, test=True):
            return runner.json.dumps({'reason': 'compiler-artifact', 'manifest_path': '/w/c/Cargo.toml',
                                      'target': {'kind': kind, 'name': name}, 'profile': {'test': test},
                                      'executable': exe})
        output = '\n'.join([
            artifact(['lib'], 'c', '/w/target/debug/deps/c-1'),
            artifact(['test'], 'cli', '/w/target/debug/deps/cli-2'),
            artifact(['bin'], 'tool', '/w/target/debug/deps/tool-3'),
            artifact(['bin'], 'tool', '/w/target/debug/tool', test=False),
            '{"reason": "build-finished", "success": true}',
            'not json',
        ])
        self.assertEqual(runner.test_binaries(output), {
            'c-1': ['--workspace', '--lib'],
            'cli-2': ['--workspace', '--test', 'cli'],
            'tool-3': ['--workspace', '--bin', 'tool'],
        })

    def test_a_file_under_a_tests_directory_is_named_with_its_owner(self):
        cases = {
            'crates/c/src/snapshots/tests/upload.rs': 'snapshots::tests::upload',
            'crates/c/src/snapshots/tests/sources/claude.rs': 'snapshots::tests::sources::claude',
            'crates/c/src/snapshots/tests/sources/mod.rs': 'snapshots::tests::sources',
            'crates/c/src/tests/upload.rs': 'tests::upload',
            # Unchanged: a `tests` module file, other stems, integration-test targets.
            'crates/c/src/snapshots/tests.rs': 'snapshots::tests',
            'crates/c/src/snapshots/tests/mod.rs': 'snapshots::tests',
            'crates/c/src/snapshots/upload_tests.rs': 'upload_tests',
            'crates/c/src/snapshots/sampled_scan/mod.rs': 'sampled_scan',
            'crates/c/tests/upload.rs': 'upload',
            'crates/c/tests/support/upload.rs': 'upload',
        }
        self.assertEqual({path: runner.module_name(Path(path)) for path in cases}, cases)

    def test_a_generic_topic_stem_under_tests_does_not_widen_never_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'c' / 'src' / 'snapshots' / 'tests').mkdir(parents=True)
            (root / 'c' / 'src' / 'snapshots' / 'tests' / 'upload.rs').write_text('money_oracle::assert_held();\n')
            modules = runner.oracle_modules(root)
        self.assertEqual(modules, {'snapshots::tests::upload'})
        self.assertTrue(runner.never_retry('snapshots::tests::upload::x', set(), modules))
        self.assertFalse(runner.never_retry('relay::upload::x', set(), modules))
        self.assertFalse(runner.never_retry('snapshots::upload::tests::x', set(), modules))

    def test_folders_above_the_crates_root_do_not_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'src' / 'checkout' / 'crates'
            (root / 'c' / 'tests' / 'support').mkdir(parents=True)
            (root / 'c' / 'tests' / 'support' / 'ledger.rs').write_text('money_oracle::assert_held();\n')
            self.assertEqual(runner.oracle_modules(root), {'ledger'})

    def test_owner_qualified_names_keep_every_current_never_retry_decision(self):
        def old_module_name(path):
            if path.stem in ('mod', 'lib', 'main'):
                path = path.parent
            return f'{path.parent.name}::tests' if path.stem == 'tests' else path.stem

        source = SCRIPT.parent.parent / 'crates'
        relative = [path.relative_to(source) for path in source.rglob('*.rs')]
        changed = {path.as_posix(): runner.module_name(path) for path in relative
                   if runner.module_name(path) != old_module_name(path)}
        # Only files under a src/**/tests/ directory get a new name.
        self.assertTrue(changed)
        self.assertTrue(all('/src/' in path and '/tests/' in path for path in changed), changed)
        new = runner.oracle_modules(source)
        with mock.patch.object(runner, 'module_name', old_module_name):
            old = runner.oracle_modules(source)
        for path, module in changed.items():
            if 'money_oracle' in (source / path).read_text():
                # Include fragments need their owner to protect the actual test IDs.
                self.assertTrue(runner.never_retry(f'{module}::probe', set()), path)
                old.remove(old_module_name(Path(path)))
                old.add(module)
        self.assertEqual(new, old)

    def test_modules_that_use_the_money_oracle_are_never_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'a').mkdir()
            (root / 'a' / 'route_tests.rs').write_text('use x::money_oracle::assert_equivalent;\n')
            (root / 'a' / 'mod.rs').write_text('money_oracle::assert_held();\n')
            (root / 'a' / 'plain_tests.rs').write_text('fn t() {}\n')
            (root / 'b').mkdir()
            (root / 'b' / 'owed').mkdir()
            (root / 'b' / 'owed' / 'tests.rs').write_text('money_oracle::assert_held();\n')
            (root / 'b' / 'cursor.rs').write_text(
                '#[cfg(test)]\n#[path = "cursor_tests.rs"]\npub(in crate::b) mod tests;\n')
            (root / 'b' / 'cursor_tests.rs').write_text('money_oracle::assert_held();\n')
            (root / 'c' / 'tests').mkdir(parents=True)
            (root / 'c' / 'tests' / 'mod.rs').write_text('money_oracle::assert_held();\n')
            modules = runner.oracle_modules(root)
        self.assertEqual(modules, {'route_tests', 'a', 'owed::tests', 'cursor_tests', 'cursor::tests', 'c::tests'})
        self.assertTrue(runner.never_retry('b::cursor::tests::x', set(), modules))
        self.assertTrue(runner.never_retry('s::route_tests::x', set(), modules))
        self.assertFalse(runner.never_retry('s::plain_tests::x', set(), modules))
        self.assertTrue(runner.never_retry('b::owed::tests::x', set(), modules))
        # Any other module's `tests` stays retriable.
        self.assertFalse(runner.never_retry('relay::legacy::tests::x', set(), modules))
        self.assertFalse(runner.never_retry('owed::other::tests::x', set(), modules))
        source = SCRIPT.parent.parent / 'crates'
        real = runner.NEVER_RETRY_MODULES | runner.oracle_modules(source)
        self.assertIn('copy_prefix_route_tests', real)
        self.assertNotIn('tests', real)
        self.assertTrue(runner.never_retry('snapshots::sampled_scan::codex_cursor::tests::x', set(), real))
        self.assertTrue(runner.never_retry('snapshot_sync::stale_owed::tests::x', set(), real))

    def test_retry_uses_final_target_summaries_when_diagnostics_split_the_test_line(self):
        marker = '     Running unittests src/lib.rs (target/debug/deps/ottto_service-89abcdef)'
        passed = 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5559 filtered out'
        no_match = 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5560 filtered out'
        output = [
            '     Running unittests src/lib.rs (target/debug/deps/ottto_core-0123abcd)',
            no_match,
            marker,
            'test otlp_relay::tests::supervisor_rebinds_a_drained_listener_on_the_same_port ... relay stopped',
            'local OTLP relay listening again',
            'ok',
            passed,
        ]
        self.assertTrue(runner.exact_retry_passed(output))
        self.assertFalse(runner.exact_retry_passed([*output, marker, passed]))
        self.assertFalse(runner.exact_retry_passed([*output, no_match]))
        self.assertFalse(runner.exact_retry_passed(output[:-1]))

    def test_retry_passes_kills_on_timeout_and_reports(self):
        lock = threading.Lock()

        def fake_cargo(tmp, body):
            # Stands in for cargo; ignores the `test <scope> -- ...` arguments.
            path = Path(tmp) / 'cargo'
            path.write_text(f'#!{sys.executable}\n{body}\n', encoding='utf-8')
            path.chmod(0o755)
            return str(path)

        with tempfile.TemporaryDirectory() as tmp, \
                contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())):
            successful_output = (
                '     Running unittests src/lib.rs (target/debug/deps/ottto_service-89abcdef)\n'
                'test a::b ... ok\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out'
            )
            passed = runner.retry_alone(fake_cargo(tmp, f'print({successful_output!r})'), 'a::b', ['--lib'], 30, lock)
            failed = runner.retry_alone(fake_cargo(tmp, 'print("test a::b ... FAILED"); raise SystemExit(101)'),
                                        'a::b', ['--lib'], 30, lock)
            started = time.monotonic()
            hung = runner.retry_alone(fake_cargo(tmp, 'import time; time.sleep(60)'), 'a::b', ['--lib'], 1, lock)
        self.assertTrue(passed)
        self.assertFalse(failed)
        self.assertFalse(hung)
        self.assertLess(time.monotonic() - started, 20)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'flaky.json'
            out = io.StringIO()
            # Keep the real CI step summary clean.
            with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': ''}):
                runner.record_flaky([('a::b', 1)], str(path), (2, 3))
            record = runner.json.loads(path.read_text())
        self.assertEqual(record['shard'], '2/3')
        self.assertEqual(record['flaky'], [{'test': 'a::b', 'retry': 1}])
        self.assertEqual(runner.libtest_log.flaky(out.getvalue().splitlines()), {'a::b'})


class WatchdogTests(unittest.TestCase):
    """Real child processes; each test finishes in a few seconds."""

    def run_groups(self, scripts, idle_limit):
        lock = threading.Lock()
        last = [time.monotonic()]
        started = time.monotonic()
        # The relay writes bytes to sys.stdout.buffer, so swap in a text wrapper.
        with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())):
            runs = [(f'g{i}', runner.start(f'g{i}', [sys.executable, '-c', code], lock, last))
                    for i, code in enumerate(scripts)]
            problems = runner.wait_groups(runs, last, idle_limit, poll=0.1)
        return problems, time.monotonic() - started, runs

    def test_only_a_failing_group_is_reported(self):
        problems, _, _ = self.run_groups(['print("a")', 'import sys; sys.exit(3)'], idle_limit=30)
        self.assertEqual(problems, ['g1: cargo test exited 3'])

    def test_a_silent_hung_group_is_killed_with_its_children(self):
        # The hung group also starts a grandchild that holds the output pipe.
        hang = ('import subprocess, sys, time; print("started", flush=True); '
                'subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]); time.sleep(60)')
        problems, took, runs = self.run_groups(['print("done")', hang], idle_limit=1.5)
        self.assertLess(took, 20)
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith('g1: killed after'), problems)
        self.assertEqual(runs[1][1][0].returncode, -signal.SIGKILL)

    def test_output_keeps_a_slow_group_alive(self):
        slow = 'import time\nfor _ in range(6):\n    print("tick", flush=True); time.sleep(0.5)'
        problems, _, _ = self.run_groups([slow], idle_limit=1.5)
        self.assertEqual(problems, [])


if __name__ == '__main__':
    unittest.main()
