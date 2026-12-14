"""Exercise documented deployment outcomes without touching the host firewall."""
import ast
import contextlib
import io
import pathlib
import re
import types
import unittest


class FirewallZoneTest(unittest.TestCase):
    def test_query_results(self):
        for name in ['native_mesh_server.py', 'native_mesh_vm.py']:
            source = pathlib.Path(__file__).resolve().parents[1] / 'tools' / name
            tree = ast.parse(source.read_text())
            function = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'firewall_zone')
            module = ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[]))
            for code, answer, diagnostic, default, expected in [
                (0, 'trusted\n', '', 'public', 'trusted'),
                (2, 'no zone\n', '', 'public', 'public'),
                (0, 'no zone\n', '', 'public', 'public'),
                (2, 'unexpected failure', '', 'public', None),
                (252, '', 'test error', 'public', None),
                (2, 'no zone', '', '', None),
                (2, 'no zone', '', 'public\nuntrusted', None),
                (2, '', 'no zone\n', 'public', 'public'),
                (2, '', 'other error', 'public', None),
                (2, 'unexpected', 'no zone', 'public', None),
            ]:
                with self.subTest(helper=name, code=code, answer=answer, default=default):
                    queries = []

                    def run(args, **kwargs):
                        queries.append(args)
                        return types.SimpleNamespace(returncode=code, stdout=answer, stderr=diagnostic)

                    def out(*args):
                        queries.append(list(args))
                        return default

                    scope = {'subprocess': types.SimpleNamespace(run=run), 'out': out, 're': re}
                    exec(compile(module, str(source), 'exec'), scope)
                    with contextlib.redirect_stdout(io.StringIO()):
                        if expected is None:
                            with self.assertRaises((RuntimeError, AssertionError)):
                                scope['firewall_zone']('podman20')
                        else:
                            self.assertEqual(scope['firewall_zone']('podman20'), expected)
                    self.assertEqual(queries[0], ['firewall-cmd', '--get-zone-of-interface=podman20'])
                    if code == 0 and answer.strip() == 'trusted':
                        self.assertEqual(len(queries), 1)


if __name__ == '__main__':
    unittest.main()
