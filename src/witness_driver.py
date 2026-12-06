import ast
import signal
import sys

PROBES = {
    "path": ("notes.txt", "../secret", ["/tmp/other", "a\0b"]),
    "digit": ("42", "4x2", ["²"]),
    "float": ("3.14", "abc", ["nan", "inf"]),
}

VALIDATOR_WORDS = (
    "safe",
    "valid",
    "traversal",
    "sanitiz",
    "allowed",
    "check_",
    "ensure_",
    "parse_",
    "reject",
    "forbidden",
)

PATH_WORDS = ("path", "traversal", "file", "dir", "vault")
DIGIT_METHODS = frozenset({"is" + "digit", "is" + "numeric", "is" + "decimal"})

SAFE_ASSIGN_NODES = (
    ast.Constant,
    ast.Tuple,
    ast.List,
    ast.Set,
    ast.Dict,
    ast.Load,
    ast.Name,
    ast.Store,
    ast.Assign,
    ast.AnnAssign,
)


def classify_sink(fn, body):
    name = fn.name.lower()
    if not any(word in name for word in VALIDATOR_WORDS):
        return None
    if any(word in name for word in PATH_WORDS) or '".."' in body or "'..'" in body:
        return "path"
    called_attrs = {
        node.func.attr
        for node in ast.walk(fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    if called_attrs & DIGIT_METHODS:
        return "digit"
    if "float(" in body:
        return "float"
    return None


def takes_one_required(fn):
    args = fn.args
    positional = args.posonlyargs + args.args
    required_kw = sum(default is None for default in args.kw_defaults)
    return len(positional) - len(args.defaults) == 1 and required_kw == 0


def is_loadable_node(node):
    if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef)):
        return True
    if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
        return all(isinstance(leaf, SAFE_ASSIGN_NODES) for leaf in ast.walk(node))
    return False


def on_alarm(_signum, _frame):
    raise TimeoutError("witness probe timed out")


def invoke_validator(fn, value, path, lines):
    signal.alarm(1)
    try:
        result = fn(value)
        return "ret", "1" if result else "0", repr(result)[:80]
    except (
        ValueError,
        TypeError,
        LookupError,
        ArithmeticError,
        OSError,
        RuntimeError,
        TimeoutError,
        AssertionError,
    ) as error:
        frame = error.__traceback__
        while frame is not None and frame.tb_next is not None:
            frame = frame.tb_next
        is_own = frame is not None and frame.tb_frame.f_code.co_filename == path
        lineno = frame.tb_lineno if frame is not None else 0
        line_text = lines[lineno - 1].lstrip() if 0 < lineno <= len(lines) else ""
        deliberate = is_own and line_text.startswith("raise")
        kind = "raise" if deliberate else "crash"
        return kind, "0", type(error).__name__
    finally:
        signal.alarm(0)


def run_file(path):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    lines = source.splitlines()

    targets = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not takes_one_required(node):
            continue
        segment = ast.get_source_segment(source, node) or ""
        kind = classify_sink(node, segment)
        if kind is not None:
            targets.append((node, kind))

    if not targets:
        return

    tree.body = [node for node in tree.body if is_loadable_node(node)]
    namespace = {"__name__": "_loki_witness"}
    exec(compile(tree, path, "exec"), namespace)

    signal.signal(signal.SIGALRM, on_alarm)
    for fn_node, kind in targets:
        callable_fn = namespace.get(fn_node.name)
        if callable_fn is None:
            continue
        benign, control, hostile = PROBES[kind]
        cases = [("benign", benign), ("control", control)]
        cases.extend(("hostile", item) for item in hostile)
        for label, value in cases:
            outcome = invoke_validator(callable_fn, value, path, lines)
            row = (fn_node.name, str(fn_node.lineno), label, repr(value)) + outcome
            print("\t".join(row))


if len(sys.argv) >= 2:
    try:
        run_file(sys.argv[1])
    except (OSError, SyntaxError, ImportError, ValueError):
        sys.exit(0)
