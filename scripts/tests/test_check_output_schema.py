# Copyright (C) 2026 tyk-swe
# SPDX-License-Identifier: AGPL-3.0-only
from contextlib import redirect_stderr
from copy import deepcopy
from io import StringIO
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from support import ROOT, load_script
from rust_source import production_sources

checker = load_script('check_output_schema')

IDENTITY = checker.Identity('packetcraftr.output/v7', 7)
SCHEMA = {
    '$schema': 'https://json-schema.org/draft/2020-12/schema',
    '$id': 'urn:packetcraftr:output:v7',
    '$ref': '#/$defs/baseEnvelope',
    '$defs': {'baseEnvelope': {
        'type': 'object',
        'required': ['schema', 'status'],
        'properties': {'schema': {'const': 'packetcraftr.output/v7'},
                       'status': {'enum': ['success', 'error']}},
    }},
}
VALID = {'schema': 'packetcraftr.output/v7', 'status': 'success'}


def with_const(value):
    schema = json.loads(json.dumps(SCHEMA))
    schema['$defs']['baseEnvelope']['properties']['schema']['const'] = value
    return schema


class IdentityTests(unittest.TestCase):
    def test_identity_matches_runtime_constant(self):
        source = 'use x;\n/// doc\npub const OUTPUT_SCHEMA: &str = "packetcraftr.output/v19";\n'
        identity = checker.read_identity(source)
        self.assertEqual(identity, checker.Identity('packetcraftr.output/v19', 19))
        self.assertEqual(identity.schema_path, 'schemas/packetcraftr.output.v19.schema.json')
        self.assertEqual(identity.urn, 'urn:packetcraftr:output:v19')

    def test_invalid_runtime_constant_fails(self):
        for source in ('', 'pub const SCHEMA_V1: &str = "packetcraftr.output/v1";',
                       'pub const OUTPUT_SCHEMA: &str = "packetcraftr.output/v0";',
                       'pub const OUTPUT_SCHEMA: &str = "packetcraftr.packet/v1";'):
            with self.subTest(source=source), self.assertRaises(checker.CheckError):
                checker.read_identity(source)

    def test_only_the_active_schema_declaration_counts(self):
        source = ('/*\npub const OUTPUT_SCHEMA: &str = "packetcraftr.output/v6";\n*/\n'
                  'pub const OUTPUT_SCHEMA: &str = "packetcraftr.output/v7";')
        for suffix in (' \t', ' // current', ' /* current */'):
            with self.subTest(suffix=suffix):
                self.assertEqual(checker.read_identity(source + suffix), IDENTITY)

    def test_agreeing_schema_identity_passes(self):
        self.assertEqual(checker.check_identity(SCHEMA, IDENTITY), [])

    def test_each_identity_disagreement_is_reported(self):
        cases = {
            '$id': dict(SCHEMA, **{'$id': 'urn:packetcraftr:output:v1'}),
            'const': with_const('packetcraftr.output/v1'),
            'missing const': dict(SCHEMA, **{'$defs': {}}),
        }
        for label, schema in cases.items():
            with self.subTest(label=label):
                problems = checker.check_identity(schema, IDENTITY)
                self.assertEqual(len(problems), 1, problems)


class ReleaseAssetTests(unittest.TestCase):
    CURRENT = 'schemas/packetcraftr.output.v7.schema.json'

    def test_current_schema_alone_passes(self):
        assets = ['LICENSE', self.CURRENT, 'schemas/packetcraftr.packet.v1.schema.json']
        self.assertEqual(checker.check_release_assets(assets, IDENTITY), [])

    def test_missing_current_schema_is_reported(self):
        problems = checker.check_release_assets(['LICENSE'], IDENTITY)
        self.assertEqual(len(problems), 1)
        self.assertIn(self.CURRENT, problems[0])

    def test_reports_obsolete_output_schemas(self):
        for extra in ('schemas/packetcraftr.output.v1.schema.json',
                      'schemas/historical/packetcraftr.output.v1-reset-4766fe78.schema.json'):
            with self.subTest(extra=extra):
                problems = checker.check_release_assets([self.CURRENT, extra], IDENTITY)
                self.assertEqual(len(problems), 1)
                self.assertIn(extra, problems[0])


class DocumentValidationTests(unittest.TestCase):
    def setUp(self):
        self.validator = checker.load_validator(SCHEMA)

    def test_validates_json_and_ndjson_examples(self):
        with tempfile.TemporaryDirectory() as directory:
            documents = Path(directory) / 'examples' / 'documents'
            documents.mkdir(parents=True)
            (documents / 'output-good.json').write_text(json.dumps(VALID))
            (documents / 'packet-ignored.json').write_text('{}')
            (documents / 'legacy.json').write_text(json.dumps(dict(VALID, status='bogus')))
            (documents / 'stream.ndjson').write_text(
                json.dumps(VALID) + '\n' + json.dumps(dict(VALID, status='bogus')) + '\n')
            _, problems = checker.read_examples(Path(directory), {'examples/documents/output-good.json'}, self.validator, set())
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(any('legacy.json' in p for p in problems))
        self.assertTrue(any('stream.ndjson:2' in p for p in problems))

    def test_ndjson_keeps_unicode_line_separators_inside_strings(self):
        document = dict(VALID, command='read', event='packet', seq=0,
                        label='first\u0085second\u2028third\u2029fourth')
        complete = dict(VALID, command='read', event='complete', seq=1)
        text = '\r\n'.join(json.dumps(record, ensure_ascii=False)
                           for record in (document, complete)) + '\r\n'
        self.assertEqual(checker.validated(self.validator, 'stream', text, ndjson=True), [])

    def test_ndjson_examples_require_complete_ordered_streams_for_one_command(self):
        packet = dict(VALID, command='read', event='packet', seq=0)
        complete = dict(VALID, command='read', event='complete', seq=1)
        cases = (
            ((packet, complete), []),
            ((packet,), ['stream.ndjson:1: missing terminal event']),
            ((packet, complete, dict(complete, seq=2)),
             ['stream.ndjson:2: terminal event before end of stream']),
            ((dict(packet, seq=1), dict(complete, seq=2)),
             ['stream.ndjson:1: non-contiguous stream sequence, expected 0']),
            ((packet, dict(complete, seq=2)),
             ['stream.ndjson:2: non-contiguous stream sequence, expected 1']),
            ((dict(packet, command='decode'), complete),
             ['stream.ndjson:1: command changed within stream']),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'examples/documents/stream.ndjson'
            path.parent.mkdir(parents=True)
            for records, problems in cases:
                with self.subTest(records=records):
                    path.write_text(''.join(json.dumps(record) + '\n' for record in records))
                    _, found = checker.read_examples(root, set(), self.validator, set())
                    self.assertEqual(found, [f'examples/documents/{problem}' for problem in problems])

    def test_unpublished_code_is_rejected(self):
        document = dict(VALID, error={'code': 'cli.invented', 'message': 'x', 'kind': 'usage'})
        problems = checker.code_problems('doc', document, {'cli.known'})
        self.assertEqual(len(problems), 1)
        self.assertIn('cli.invented', problems[0])
        self.assertEqual(checker.code_problems('doc', document, {'cli.invented'}), [])

    def test_http3_issues_require_a_published_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'crates/mini/src/output.rs'
            source.parent.mkdir(parents=True)
            source.write_text(
                'published_enum! { pub(super) enum Code from http3::Code {\n'
                '    Known => "known_issue",\n'
                '} }\n'
                'const OTHER: &str = "unpublished_issue";\n')
            published = checker.published_codes(production_sources(root).values())
        document = dict(VALID, command='http3', result={
            'exchange': {'request': {'issues': [
                {'code': 'known_issue'}, {'code': 'unpublished_issue'},
            ]}},
        })
        self.assertEqual(checker.code_problems('doc', document, published), [
            "doc: /result/exchange/request/issues/1/code: unpublished code 'unpublished_issue'",
        ])

    def test_wrong_identity_document_is_rejected(self):
        problems = checker.document_problems(
            self.validator, 'doc', dict(VALID, schema='packetcraftr.output/v1'))
        self.assertEqual(len(problems), 1)
        self.assertIn('doc', problems[0])

    def test_missing_jsonschema_reports_install_steps(self):
        with patch.dict(sys.modules, {'jsonschema': None}):
            with self.assertRaisesRegex(checker.CheckError, 'jsonschema'):
                checker.load_validator(SCHEMA)

    def test_missing_jsonschema_reports_install_steps_through_check(self):
        with patch.dict(sys.modules, {'jsonschema': None}):
            with self.assertRaisesRegex(checker.CheckError, 'jsonschema'):
                checker.check(ROOT)

    def test_published_codes_skip_test_sources(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            live = root / 'crates/mini/src/live.rs'
            live.parent.mkdir(parents=True)
            live.write_text(
                '// #[cfg(test)] appears only in this example\n'
                'const DOC: &str = r#"#[cfg(test)]"#;\n'
                'fn f() { let _ = "cli.live"; }\n'
                '#[cfg(test)]\nmod tests {\n'
                '    fn g() { assert!(1 < 2); let _ = "cli.inline_test"; }\n}\n'
                'fn after_tests() { let _ = "cli.after"; }\n'
            )
            tests = root / 'crates/mini/tests/check.rs'
            tests.parent.mkdir(parents=True)
            tests.write_text('fn g() { let _ = "cli.test_file"; }\n')
            artifact = root / 'crates/mini/target/debug/generated.rs'
            artifact.parent.mkdir(parents=True)
            artifact.write_text('fn g() { let _ = "cli.artifact"; }\n')
            planning = root / 'crates/mini/src/target/planning.rs'
            planning.parent.mkdir(parents=True)
            planning.write_text('fn g() { let _ = "cli.planning"; }\n')
            self.assertEqual(
                checker.published_codes(production_sources(root).values()),
                {'cli.live', 'cli.after', 'cli.planning'},
            )

    def test_invalid_schema_is_rejected(self):
        with self.assertRaises(checker.CheckError):
            checker.load_validator(dict(SCHEMA, type=7))


class RuntimeValidationTests(unittest.TestCase):
    COMMANDS = (
        checker.RuntimeCommand(('--output', 'json', 'aggregate'), succeeds=True),
        checker.RuntimeCommand(('--output', 'ndjson', 'stream'), succeeds=True),
        checker.RuntimeCommand(('--output', 'json', 'missing'), succeeds=False),
    )

    def fake_binary(self, directory, document, stdout=None, *, failure_status: str = 'error'):
        path = Path(directory) / 'fake-cli'
        success = stdout if stdout is not None else json.dumps(document) + '\n'
        failure = stdout if stdout is not None else json.dumps(dict(document, status=failure_status)) + '\n'
        stream = stdout if stdout is not None else json.dumps(dict(document, mode='stream', event='complete', seq=0)) + '\n'
        path.write_text(
            f'#!{sys.executable}\nimport sys\n'
            "failed = 'missing' in sys.argv\n"
            f"sys.stdout.write({failure!r} if failed else {stream!r} if 'stream' in sys.argv else {success!r})\n"
            'sys.exit(2 if failed else 0)\n')
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def problems(self, document=VALID, stdout=None):
        validator = checker.load_validator(SCHEMA)
        with tempfile.TemporaryDirectory() as directory:
            binary = self.fake_binary(directory, document, stdout)
            return checker.runtime_problems(binary, Path(directory), validator, set(), self.COMMANDS)

    def test_conforming_runtime_output_passes(self):
        self.assertEqual(self.problems(), [])

    def test_reports_invalid_output_per_command(self):
        problems = self.problems(dict(VALID, schema='packetcraftr.output/v1'))
        self.assertEqual(len(problems), len(self.COMMANDS), problems)

    def test_reports_empty_and_nonjson_output(self):
        for stdout in ('', 'not json\n'):
            with self.subTest(stdout=stdout):
                self.assertEqual(len(self.problems(stdout=stdout)), len(self.COMMANDS))

    def test_unexpected_exit_status_is_reported(self):
        commands = (checker.RuntimeCommand(('--output', 'json', 'missing'), succeeds=True),)
        validator = checker.load_validator(SCHEMA)
        with tempfile.TemporaryDirectory() as directory:
            binary = self.fake_binary(directory, VALID)
            problems = checker.runtime_problems(binary, Path(directory), validator, set(), commands)
        self.assertEqual(len(problems), 1)
        self.assertIn('exit', problems[0])

    def test_failure_exit_status_requires_an_error_envelope(self):
        validator = checker.load_validator(SCHEMA)
        with tempfile.TemporaryDirectory() as directory:
            binary = self.fake_binary(directory, VALID, failure_status='success')
            problems = checker.runtime_problems(binary, Path(directory), validator, set(), self.COMMANDS)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("expected 'error'", problems[0])

    def test_ndjson_exit_status_matches_the_final_record(self):
        command = checker.RuntimeCommand(('--output', 'ndjson', 'missing'), succeeds=False)
        validator = checker.load_validator(SCHEMA)
        success = json.dumps(dict(VALID, mode='stream', event='event', seq=0))
        error = json.dumps(dict(VALID, mode='stream', status='error', event='error', seq=1))
        complete = json.dumps(dict(VALID, mode='stream', event='complete', seq=0))
        with tempfile.TemporaryDirectory() as directory:
            binary = self.fake_binary(directory, VALID, stdout=f'{success}\n{error}\n')
            self.assertEqual(checker.runtime_problems(binary, Path(directory), validator, set(), (command,)), [])
            binary = self.fake_binary(directory, VALID, stdout=f'{complete}\n')
            problems = checker.runtime_problems(binary, Path(directory), validator, set(), (command,))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("missing:1: expected 'error'", problems[0])

    def test_runtime_ndjson_requires_one_terminal_record_at_the_end(self):
        command = checker.RuntimeCommand(('--output', 'ndjson', 'stream'), succeeds=True)
        identity = checker.read_identity((ROOT / checker.CONTRACT).read_text(encoding='utf-8'))
        validator = checker.load_schema_set(ROOT, identity).validator
        examples = ROOT / 'examples/documents'
        records = {
            event: json.loads((examples / f'output-read-{event}.json').read_text(encoding='utf-8'))
            for event in ('event', 'error', 'complete')
        }
        published = checker.published_codes(production_sources(ROOT).values())
        with tempfile.TemporaryDirectory() as directory:
            def problems(*events: str) -> list[str]:
                stdout = ''.join(json.dumps(records[event]) + '\n' for event in events)
                binary = self.fake_binary(directory, VALID, stdout=stdout)
                return checker.runtime_problems(binary, Path(directory), validator, published, (command,))

            self.assertEqual(problems('event', 'complete'), [])
            for events, message in ((('error', 'complete'), 'terminal event before end of stream'),
                                    (('event',), 'missing terminal event')):
                with self.subTest(events=events):
                    found = problems(*events)
                    self.assertEqual(len(found), 1, found)
                    self.assertIn(message, found[0])

    def test_runtime_ndjson_requires_contiguous_sequences_for_one_command(self):
        command = checker.RuntimeCommand(('--output', 'ndjson', 'stream'), succeeds=True)
        validator = checker.load_validator(SCHEMA)
        reader = dict(VALID, mode='stream', command='read')
        with tempfile.TemporaryDirectory() as directory:
            def problems(first: int, last: int, terminal_command: str = 'read') -> list[str]:
                event = json.dumps(dict(reader, event='event', seq=first))
                terminal = json.dumps(dict(reader, event='complete', seq=last, command=terminal_command))
                binary = self.fake_binary(directory, VALID, stdout=f'{event}\n{terminal}\n')
                return checker.runtime_problems(binary, Path(directory), validator, set(), (command,))

            self.assertEqual(problems(0, 1), [])
            for first, last in ((0, 0), (0, 2), (1, 2)):
                with self.subTest(first=first, last=last):
                    self.assertIn('non-contiguous stream sequence', problems(first, last)[0])
            self.assertIn('command changed within stream', problems(0, 1, 'dns')[0])


REGISTRY_SCHEMA = checker.RegistrySchema(
    definitions={
        'buildSuccess': {
            'type': 'object',
            'properties': {'command': {'const': 'build'}, 'status': {'const': 'success'}},
            'required': ['command', 'status'],
        },
        'buildStreamSuccess': {
            'type': 'object',
            'properties': {
                'command': {'const': 'build'},
                'event': {'enum': ['packet', 'complete']},
                'status': {'const': 'success'},
            },
            'required': ['command', 'status'],
        },
    },
    modes={
        'buildSuccess': {'build': {'aggregate'}},
        'buildStreamSuccess': {'build': {'stream'}},
    },
)

REGISTRY_SOURCE = '''
pub const PUBLISHED_TYPES: &[PublishedType] = &[
    PublishedType {
        definition: "buildSuccess",
        command: "build",
        rust_types: &["crate::output::build::Report"],
        events: &[],
        example: "examples/documents/output-build-success.json",
    },
    PublishedType {
        definition: "buildStreamSuccess",
        command: "build",
        rust_types: &["crate::output::build::PacketEvent", "crate::output::build::Complete"],
        events: &["complete", "packet"],
        example: "examples/documents/output-build-complete.json",
    },
];
'''


class RegistryTests(unittest.TestCase):
    def workspace(self, registry_source):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        files = {
            'crates/packetcraftr-cli/src/output/contract.rs': registry_source,
            'crates/packetcraftr-cli/src/output/build.rs':
                'pub struct Report {}\npub struct Complete {}\n'
                'pub struct PacketEvent {}\n'
                'impl StreamRecord for PacketEvent {\n'
                '    fn event_name(&self) -> &\'static str { "packet" }\n}\n'
                'impl StreamRecord for Complete {\n'
                '    fn event_name(&self) -> &\'static str { "complete" }\n}\n',
            'examples/documents/output-build-success.json':
                json.dumps(dict(VALID, command='build', mode='aggregate')),
            'examples/documents/output-build-complete.json':
                json.dumps(dict(VALID, command='build', mode='stream', event='complete')),
        }
        for relative, text in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return root

    def test_agreeing_registry_passes(self):
        root = self.workspace(REGISTRY_SOURCE)
        sources = production_sources(root)
        self.assertEqual(
            checker.registry_problems(root, REGISTRY_SCHEMA, checker.load_validator({}), set(), sources),
            [],
        )

    def test_shared_payload_example_must_match_row_command_and_mode(self):
        relative = 'examples/documents/output-read-success.json'
        read_row = f"""    PublishedType {{
        definition: "buildSuccess",
        command: "read",
        rust_types: &["crate::output::build::Report"],
        events: &[],
        example: "{relative}",
    }},
"""
        root = self.workspace(REGISTRY_SOURCE.replace('];', read_row + '];'))
        schema = deepcopy(REGISTRY_SCHEMA)
        schema.definitions['buildSuccess']['properties']['command'] = {'enum': ['build', 'read']}
        schema.modes['buildSuccess']['read'] = {'aggregate'}
        path = root / relative
        sources = production_sources(root)
        for command, mode, valid in [('build', 'aggregate', False), ('read', 'stream', False),
                                     ('read', 'aggregate', True)]:
            with self.subTest(command=command, mode=mode):
                path.write_text(json.dumps({'command': command, 'mode': mode, 'status': 'success'}))
                problems = checker.registry_problems(root, schema, checker.load_validator({}), set(), sources)
                self.assertEqual(problems, [] if valid else [
                    f'{checker.REGISTRY}: buildSuccess/read: {relative} has no successful aggregate '
                    "record for 'read' matching buildSuccess",
                ])

    def test_non_string_command_and_event_declarations_are_diagnosed(self):
        root = self.workspace(REGISTRY_SOURCE)
        validator = checker.load_validator({})
        sources = production_sources(root)
        for definition, field, declaration in (
            ('buildSuccess', 'command', {'const': {}}),
            ('buildStreamSuccess', 'event', {'enum': ['complete', 1]}),
        ):
            schema = deepcopy(REGISTRY_SCHEMA)
            schema.definitions[definition]['properties'][field] = declaration
            with self.subTest(field=field), self.assertRaisesRegex(checker.CheckError, field):
                checker.registry_problems(root, schema, validator, set(), sources)

    def test_registered_examples_outside_output_glob_require_published_codes(self):
        relative = 'examples/documents/build.json'
        root = self.workspace(REGISTRY_SOURCE.replace('examples/documents/output-build-success.json', relative))
        (root / relative).write_text(json.dumps({
            'schema': 'packetcraftr.packet/v1', 'command': 'build', 'mode': 'aggregate',
            'status': 'success', 'result': {'code': 'cli.unpublished'},
        }))
        sources = production_sources(root)
        problems = checker.registry_problems(
            root, REGISTRY_SCHEMA, checker.load_validator(SCHEMA), set(), sources)
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(any(problem.startswith(f'{relative}: /schema:') and IDENTITY.identifier in problem
                            for problem in problems), problems)
        self.assertIn(f"{relative}: /result/code: unpublished code 'cli.unpublished'", problems)

    def test_registry_ignores_comments_and_test_only_records(self):
        root = self.workspace(REGISTRY_SOURCE + '\n/*\n' + REGISTRY_SOURCE + '\n*/\n')
        output = root / checker.CLI_SRC / 'output/build.rs'
        source = output.read_text()
        output.write_text(source + '''
#[cfg(test)]
mod tests {
    pub struct TestRecord;
    impl StreamRecord for TestRecord {
        fn event_name(&self) -> &'static str { "test" }
    }
}
/*
impl StreamRecord for CommentedRecord {
    fn event_name(&self) -> &'static str { "commented" }
}
*/
''')
        sources = production_sources(root)
        self.assertEqual(
            checker.registry_problems(root, REGISTRY_SCHEMA, checker.load_validator({}), set(), sources),
            [],
        )
        output.write_text(source.replace('pub struct Report {}', '/* pub struct Report {} */'))
        sources = production_sources(root)
        problems = checker.registry_problems(root, REGISTRY_SCHEMA, checker.load_validator({}), set(), sources)
        self.assertEqual(len(problems), 1)
        self.assertIn('rust type crate::output::build::Report is not defined', problems[0])

    def test_registered_type_must_be_declared_at_its_named_owner(self):
        registry = REGISTRY_SOURCE.replace(
            'crate::output::build::PacketEvent', 'crate::output::build::nested::PacketEvent')
        root = self.workspace(registry)
        output = root / checker.CLI_SRC / 'output/build.rs'
        output.write_text("""
mod child;
const EXAMPLE: &str = "struct Report; impl StreamRecord for Ghost {}";
mod nested {
    pub struct Report;
    pub struct PacketEvent;
    impl StreamRecord for &PacketEvent {
        fn event_name(&self) -> &'static str { "packet" }
    }
}
fn local() { struct Report; }
pub struct Complete;
impl crate::output::stream::StreamRecord for Complete {
    fn event_name(&self) -> &'static str { "complete" }
}
""")
        child = root / checker.CLI_SRC / 'output/build/child.rs'
        child.parent.mkdir(parents=True, exist_ok=True)
        child.write_text('pub struct Report;\n')
        problems = checker.registry_problems(
            root, REGISTRY_SCHEMA, checker.load_validator({}), set(), production_sources(root))
        self.assertEqual(problems, [
            f'{checker.REGISTRY}: buildSuccess/build: rust type crate::output::build::Report is not defined',
        ])
        contract = root / checker.CONTRACT
        for owner in ('child', 'nested'):
            with self.subTest(owner=owner):
                contract.write_text(registry.replace(
                    'crate::output::build::Report', f'crate::output::build::{owner}::Report'))
                self.assertEqual(
                    checker.registry_problems(
                        root, REGISTRY_SCHEMA, checker.load_validator({}), set(), production_sources(root)),
                    [],
                )

    def test_reports_unused_schema_definitions(self):
        root = self.workspace(REGISTRY_SOURCE.replace('buildSuccess"', 'goneSuccess"'))
        problems = checker.registry_problems(root, REGISTRY_SCHEMA, checker.load_validator({}), set(), production_sources(root))
        self.assertTrue(any('no such schema definition' in problem for problem in problems))
        self.assertTrue(any('buildSuccess claims' in problem for problem in problems))

    def test_unregistered_stream_type_is_reported(self):
        source = REGISTRY_SOURCE.replace('"crate::output::build::PacketEvent", ', '')
        root = self.workspace(source)
        problems = checker.registry_problems(root, REGISTRY_SCHEMA, checker.load_validator({}), set(), production_sources(root))
        self.assertTrue(any('PacketEvent' in problem for problem in problems))

    def registered_at(self, module):
        relative = module.removeprefix('crate::').replace('::', '/')
        root = self.workspace(REGISTRY_SOURCE.replace('crate::output::build::Report',
                                                      f'{module}::Report'))
        path = root / checker.CLI_SRC / f'{relative}.rs'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('pub struct Report {}\n')
        return checker.registry_problems(root, REGISTRY_SCHEMA, checker.load_validator({}), set(), production_sources(root))

    def test_published_type_in_a_command_output_module_passes(self):
        self.assertEqual(self.registered_at('crate::commands::packet::build::output'), [])

    def test_published_type_outside_an_output_module_is_reported(self):
        for module in ('crate::commands::packet::build', 'crate::staged_output'):
            with self.subTest(module=module):
                problems = self.registered_at(module)
                self.assertEqual(len(problems), 1)
                self.assertIn('outside an output module', problems[0])


class RepositoryTests(unittest.TestCase):
    def test_repository_outputs_match_current_schema(self):
        self.assertEqual(checker.check(ROOT), [])

    def test_historical_v23_and_current_v24_envelopes_validate_with_real_schema_resolution(self):
        jsonschema = checker.load_jsonschema()
        common = json.loads((ROOT / checker.COMMON_SCHEMA).read_text(encoding='utf-8'))
        common_prefix = f'{checker.COMMON_URN}#/$defs/'
        local_prefix = '#/$defs/'

        def rewrite_refs(node, *, inside_common):
            if isinstance(node, dict):
                out = {}
                for key, value in node.items():
                    if key == '$ref' and isinstance(value, str):
                        if value.startswith(common_prefix):
                            out[key] = f'#/$defs/__common__{value[len(common_prefix):]}'
                        elif inside_common and value.startswith(local_prefix):
                            out[key] = f'#/$defs/__common__{value[len(local_prefix):]}'
                        else:
                            out[key] = value
                    else:
                        out[key] = rewrite_refs(value, inside_common=inside_common)
                return out
            if isinstance(node, list):
                return [rewrite_refs(item, inside_common=inside_common) for item in node]
            return node

        common_defs = {
            f'__common__{name}': rewrite_refs(defn, inside_common=True)
            for name, defn in common.get('$defs', {}).items()
        }

        def make_validator(relative):
            raw = json.loads((ROOT / relative).read_text(encoding='utf-8'))
            scoped = rewrite_refs(raw, inside_common=False)
            defs = dict(common_defs)
            defs.update(scoped.get('$defs', {}))
            scoped['$defs'] = defs
            return jsonschema.Draft202012Validator(scoped)

        v23_validator = make_validator('schemas/historical/packetcraftr.output.v23.schema.json')
        v24_validator = make_validator('schemas/packetcraftr.output.v24.schema.json')
        build_validator = make_validator('schemas/output/build.v1.schema.json')
        fidelity_validator = make_validator('schemas/output/capture-fidelity.v1.schema.json')

        examples = ROOT / 'examples/documents'
        build_v24 = json.loads((examples / 'output-build-success.json').read_text(encoding='utf-8'))
        build_err_v24 = json.loads((examples / 'output-build-error.json').read_text(encoding='utf-8'))
        info_v24 = json.loads((examples / 'output-info-success.json').read_text(encoding='utf-8'))
        read_complete_v24 = json.loads((examples / 'output-read-complete.json').read_text(encoding='utf-8'))
        read_err_v24 = json.loads((examples / 'output-read-error.json').read_text(encoding='utf-8'))
        fidelity_v24 = json.loads(
            (examples / 'output-capture-fidelity-success.json').read_text(encoding='utf-8')
        )

        build_v23 = dict(build_v24, schema='packetcraftr.output/v23')
        build_err_v23 = dict(build_err_v24, schema='packetcraftr.output/v23')
        info_v23 = dict(info_v24, schema='packetcraftr.output/v23')
        read_complete_v23 = dict(read_complete_v24, schema='packetcraftr.output/v23')
        read_err_v23 = dict(read_err_v24, schema='packetcraftr.output/v23')
        fidelity_v23 = dict(fidelity_v24, schema='packetcraftr.output/v23')

        for doc in (build_v23, build_err_v23, info_v23, read_complete_v23, read_err_v23):
            self.assertEqual(list(v23_validator.iter_errors(doc)), [], doc)
            self.assertTrue(list(v24_validator.iter_errors(doc)), doc)

        for doc in (build_v24, build_err_v24, info_v24, read_complete_v24, read_err_v24, fidelity_v24):
            self.assertEqual(list(v24_validator.iter_errors(doc)), [], doc)
            self.assertTrue(list(v23_validator.iter_errors(doc)), doc)

        self.assertTrue(list(v23_validator.iter_errors(fidelity_v23)))
        self.assertEqual(list(build_validator.iter_errors(build_v23)), [])
        self.assertEqual(list(build_validator.iter_errors(build_v24)), [])
        self.assertEqual(list(fidelity_validator.iter_errors(fidelity_v24)), [])
        self.assertTrue(list(fidelity_validator.iter_errors(fidelity_v23)))

        wide_skew = deepcopy(fidelity_v24)
        wide_skew['result']['max_abs_skew_ms'] = 20_000_000_000_000_000_000
        wide_skew['result']['median_abs_skew_ms'] = 20_000_000_000_000_000_000
        self.assertEqual(list(fidelity_validator.iter_errors(wide_skew)), [])

    def test_malformed_repository_inputs_get_contextual_diagnostics(self):
        assets = {
            'schema': 'packetcraftr.release-assets/v1',
            'source_assets': [IDENTITY.schema_path],
            'generated_assets': ['BUILD-METADATA.json'],
        }
        for path, value in (
            (IDENTITY.schema_path, []),
            (checker.RELEASE_ASSETS, {'schema': assets['schema']}),
            (checker.RELEASE_ASSETS, dict(assets, source_assets=[1])),
        ):
            with self.subTest(path=path, value=value), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                inputs = {
                    checker.CONTRACT: f'pub const OUTPUT_SCHEMA: &str = "{IDENTITY.identifier}";\n',
                    IDENTITY.schema_path: json.dumps(SCHEMA),
                    checker.COMMON_SCHEMA: json.dumps({
                        '$schema': 'https://json-schema.org/draft/2020-12/schema',
                        '$id': checker.COMMON_URN,
                        '$defs': {},
                    }),
                    'schemas/output/build.v1.schema.json': json.dumps({
                        '$schema': 'https://json-schema.org/draft/2020-12/schema',
                        '$id': 'urn:packetcraftr:output:build:v1',
                    }),
                    checker.RELEASE_ASSETS: json.dumps(assets),
                    path: json.dumps(value),
                }
                for relative, content in inputs.items():
                    source = root / relative
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.write_text(content, encoding='utf-8')
                stderr = StringIO()
                with redirect_stderr(stderr):
                    self.assertEqual(checker.main(['--root', directory]), 2)
                self.assertIn(path, stderr.getvalue())
                self.assertNotIn('Traceback', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
