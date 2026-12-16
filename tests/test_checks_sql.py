import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from django.test import SimpleTestCase

from nai_security.checks_sql import check_hand_built_sql, hand_built_sql

RISKY = {
    'f-string': 'cursor.execute(f"SELECT * FROM t WHERE id = {pk}")',
    'percent': 'cursor.execute("SELECT * FROM t WHERE name = \'%s\'" % name)',
    'plus': 'Model.objects.raw("SELECT * FROM t WHERE name = \'" + name + "\'")',
    'format': 'cursor.executemany("INSERT INTO t VALUES ({})".format(v), rows)',
    'rawsql': 'qs.annotate(x=RawSQL(f"SELECT {col} FROM t", []))',
    'extra': 'qs.extra(where=["name = \'%s\'" % name])',
    'extra-constant': 'qs.extra(select={"n": "LENGTH(name)"})',
}

SAFE = {
    'params': 'cursor.execute("SELECT * FROM t WHERE id = %s", [pk])',
    'raw-params': 'Model.objects.raw("SELECT * FROM t WHERE name = %s", [name])',
    'constant-join': 'cursor.execute("SELECT 1 " "FROM t")',
    'constant-plus': 'cursor.execute("SELECT 1 " + "FROM t")',
    'f-string-without-values': 'cursor.execute(f"SELECT 1")',
    'other-call': 'logger.info(f"user {pk} logged in")',
    'extra-params-only': 'qs.extra(params=[1])',
}


def lines(body):
    return hand_built_sql(
        f"def view(request, cursor, qs, pk, name, v, rows, col, Model, RawSQL, logger):\n    {body}\n"
    )


class HandBuiltSqlTest(SimpleTestCase):
    def test_text_built_sql_is_found(self):
        for label, body in RISKY.items():
            with self.subTest(label):
                self.assertEqual(lines(body), [2])

    def test_parameters_and_constants_pass(self):
        for label, body in SAFE.items():
            with self.subTest(label):
                self.assertEqual(lines(body), [])

    def test_a_variable_built_earlier_in_the_function(self):
        source = 'def view(cursor, pk):\n    sql = f"DELETE FROM t WHERE id = {pk}"\n    cursor.execute(sql)\n'
        self.assertEqual(hand_built_sql(source), [3])

    def test_a_constant_variable_passes(self):
        source = 'def view(cursor, pk):\n    sql = "DELETE FROM t WHERE id = %s"\n    sql += " AND 1 = 1"\n    cursor.execute(sql, [pk])\n'
        self.assertEqual(hand_built_sql(source), [])

    def test_a_reviewed_line_is_left_out(self):
        source = 'def view(cursor, table):\n    cursor.execute(\n        f"TRUNCATE {table}"\n    )  # nosec\n'
        self.assertEqual(hand_built_sql(source), [])

    def test_unparseable_source_is_skipped(self):
        self.assertEqual(hand_built_sql('def broken(:\n'), [])


class CheckHandBuiltSqlTest(SimpleTestCase):
    def app(self, files):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return SimpleNamespace(path=os.fspath(root))

    def run_check(self, *configs):
        with mock.patch('nai_security.checks_sql.apps.get_app_configs', return_value=configs):
            return check_hand_built_sql(None)

    def test_warns_with_file_and_line(self):
        app = self.app({'views.py': 'def v(c, pk):\n    c.execute(f"SELECT {pk}")\n'})
        [warning] = self.run_check(app)
        self.assertEqual(warning.id, 'nai_security.W029')
        self.assertIn('views.py:2', warning.msg)

    def test_tests_migrations_and_installed_packages_are_skipped(self):
        risky = 'def v(c, pk):\n    c.execute(f"SELECT {pk}")\n'
        app = self.app(
            {'tests/test_x.py': risky, 'migrations/0001.py': risky, 'test_views.py': risky, '.venv/x.py': risky}
        )
        package = self.app({'site-packages/lib/views.py': risky})
        package.path = os.path.join(package.path, 'site-packages', 'lib')
        self.assertEqual(self.run_check(app, package), [])

    def test_clean_project(self):
        app = self.app({'views.py': 'def v(c, pk):\n    c.execute("SELECT %s", [pk])\n'})
        self.assertEqual(self.run_check(app), [])
