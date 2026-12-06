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

SIDE_EFFECT_WORDS = (
    "remove",
    "delete",
    "unlink",
    "mkdir",
    "rmdir",
    "write",
    "ensure_dir",
    "create",
    "save",
    "touch",
    "open",
    "exec",
    "run_",
    "dirname",
    "basename",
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
    if any(word in name for word in SIDE_EFFECT_WORDS):
        return None
    if not any(word in name for word in VALIDATOR_WORDS):
        return None
    called_attrs = {
        node.func.attr
        for node in ast.walk(fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    if called_attrs & DIGIT_METHODS:
        return "digit"
    if any(word in name for word in PATH_WORDS) or '".."' in body or "'..'" in body:
        return "path"
    if "float(" in body:
        return "float"
    return None


def accepts_one_positional(fn):
    args = fn.args
    positional = args.posonlyargs + args.args
    required_pos = len(positional) - len(args.defaults)
    required_kw = sum(default is None for default in args.kw_defaults)
    return required_pos <= 1 <= len(positional) and required_kw == 0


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
        if isinstance(result, bool):
            return "bool", "1" if result else "0", repr(result)
        return "ret", "1" if result else "0", repr(result)[:80]
    except TimeoutError:
        return "timeout", "0", "TimeoutError"
    except (
        ValueError,
        TypeError,
        LookupError,
        ArithmeticError,
        OSError,
        RuntimeError,
        AssertionError,
    ) as error:
        frame = error.__traceback__
        while frame is not None and frame.tb_next is not None:
            frame = frame.tb_next
        is_own = frame is not None and frame.tb_frame.f_code.co_filename == path
        lineno = frame.tb_lineno if frame is not None else 0
        line_text = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
        deliberate = is_own and "raise " in line_text
        kind = "raise" if deliberate else "crash"
        return kind, "0", type(error).__name__
    finally:
        signal.alarm(0)


def run_file(path, nonce):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    lines = source.splitlines()

    targets = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not accepts_one_positional(node):
            continue
        segment = ast.get_source_segment(source, node) or ""
        kind = classify_sink(node, segment)
        if kind is not None:
            targets.append((node, kind))

    if not targets:
        return

    tree.body = [node for node in tree.body if is_loadable_node(node)]
    namespace = {"__name__": "_loki_witness"}
    signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(1)
    try:
        exec(compile(tree, path, "exec"), namespace)
    finally:
        signal.alarm(0)

    for fn_node, kind in targets:
        callable_fn = namespace.get(fn_node.name)
        if callable_fn is None:
            continue
        benign, control, hostile = PROBES[kind]
        cases = [("benign", benign), ("control", control)]
        cases.extend(("hostile", item) for item in hostile)
        for label, value in cases:
            outcome = invoke_validator(callable_fn, value, path, lines)
            row = (nonce, fn_node.name, str(fn_node.lineno), label, repr(value)) + outcome
            print("\t".join(row))


if len(sys.argv) >= 3:
    try:
        run_file(sys.argv[1], sys.argv[2])
    except (OSError, SyntaxError, ImportError, ValueError, TypeError, TimeoutError):
        sys.exit(0)
