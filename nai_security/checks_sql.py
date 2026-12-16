"""W029: SQL built from text in the project's own code, where request data can become SQL."""

import ast
import os
from pathlib import Path

from django.apps import apps
from django.core.checks import Tags, Warning, register

# Methods that send their first argument to the database as SQL.
SQL_METHODS = frozenset({'raw', 'execute', 'executemany'})
SQL_CLASSES = frozenset({'RawSQL'})
# QuerySet.extra(): any of these arguments is raw SQL.
EXTRA_ARGUMENTS = frozenset({'select', 'where', 'tables', 'order_by'})
SKIPPED_DIRS = frozenset({'migrations', 'tests', 'node_modules', 'site-packages', 'dist-packages', '__pycache__'})
REVIEWED = '# nosec'
SHOWN = 10


def _built(node, names) -> bool:
    """Text put together at run time: an f-string with a value in it, `%` or `+` on a string,
    `.format()`, or a name this function assigned one of those to."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return not (isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'format':
        return True
    return isinstance(node, ast.Name) and node.id in names


def _called(call) -> str:
    func = call.func
    return func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ''


def _built_names(scope) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign) and _built(node.value, names):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
        elif (
            isinstance(node, ast.AugAssign)
            and isinstance(node.target, ast.Name)
            and not isinstance(node.value, ast.Constant)
        ):
            names.add(node.target.id)
    return names


def hand_built_sql(source: str) -> list[int]:
    """Line numbers where SQL is put together from text, in one module's source."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    lines = source.splitlines()
    found = set()
    scopes = [tree, *(node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)))]
    for scope in scopes:
        names = _built_names(scope) if scope is not tree else set()
        for call in ast.walk(scope):
            if not isinstance(call, ast.Call):
                continue
            name = _called(call)
            if name in SQL_METHODS or name in SQL_CLASSES:
                risky = bool(call.args) and _built(call.args[0], names)
            elif name == 'extra':
                risky = any(keyword.arg in EXTRA_ARGUMENTS for keyword in call.keywords)
            else:
                continue
            if risky and not any(REVIEWED in line for line in lines[call.lineno - 1 : call.end_lineno]):
                found.add(call.lineno)
    return sorted(found)


def _project_files():
    """Python files of the installed apps that are not installed packages, without tests or migrations."""
    for config in apps.get_app_configs():
        if SKIPPED_DIRS & set(Path(config.path).parts):
            continue
        for folder, dirs, files in os.walk(config.path):
            dirs[:] = [name for name in dirs if name not in SKIPPED_DIRS and not name.startswith('.')]
            for name in files:
                if name.endswith('.py') and not name.startswith('test_') and name != 'tests.py':
                    yield Path(folder) / name


@register(Tags.security, deploy=True)
def check_hand_built_sql(app_configs, **kwargs):
    found = []
    for path in _project_files():
        try:
            source = path.read_text(errors='replace')
        except OSError:
            continue
        found.extend(f"{path}:{line}" for line in hand_built_sql(source))
    if not found:
        return []
    shown = ', '.join(found[:SHOWN]) + (f" and {len(found) - SHOWN} more" if len(found) > SHOWN else '')
    return [
        Warning(
            f"{len(found)} place(s) build SQL from text: {shown}",
            hint="A value pasted into SQL with an f-string, %, + or .format() is run as SQL when it holds "
            "a quote, which is SQL injection. Pass values as parameters instead: "
            "cursor.execute('... WHERE id = %s', [value]), Model.objects.raw('... %s', [value]), or the "
            "ORM. QuerySet.extra() is flagged whenever it is given SQL; use annotate() or RawSQL with params. "
            f"After review, end the line with '{REVIEWED}' to leave it out.",
            id='nai_security.W029',
        )
    ]
