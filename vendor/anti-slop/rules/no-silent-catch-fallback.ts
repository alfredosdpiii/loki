import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

function isTrivialFallbackArg(arg: ESTree.Expression | null | undefined): boolean {
  if (!arg) return true;
  if (arg.type === "Literal") {
    return arg.value === null || arg.value === "" || arg.value === false || arg.value === 0;
  }
  if (arg.type === "Identifier" && arg.name === "undefined") return true;
  if (arg.type === "ArrayExpression" && arg.elements.length === 0) return true;
  if (arg.type === "ObjectExpression" && arg.properties.length === 0) return true;
  return false;
}

function isConsoleCall(stmt: ESTree.Statement): boolean {
  if (stmt.type !== "ExpressionStatement") return false;
  const expr = stmt.expression;
  if (expr.type !== "CallExpression" || expr.callee.type !== "MemberExpression") return false;
  return expr.callee.object.type === "Identifier" && expr.callee.object.name === "console";
}

function isSilentCatchBody(body: ESTree.BlockStatement): boolean {
  const stmts = body.body;
  if (stmts.length === 0) return true;
  if (stmts.length === 1) {
    const only = stmts[0];
    if (only.type === "ReturnStatement") return isTrivialFallbackArg(only.argument);
    return isConsoleCall(only);
  }
  if (stmts.length === 2) {
    const [first, second] = stmts;
    return isConsoleCall(first) && second.type === "ReturnStatement" && isTrivialFallbackArg(second.argument);
  }
  return false;
}

/** Disallow catch blocks that silently swallow errors or return empty fallback values. */
export const noSilentCatchFallbackRule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description:
        "Disallow catch blocks that only log or return empty fallback values (null, undefined, [], {}, false).",
    },
    messages: {
      silentCatch:
        "This catch block silently converts an error into an empty fallback or log-only no-op. Propagate, rethrow, or return a typed error result.",
    },
  },
  createOnce(context) {
    return {
      CatchClause(node: ESTree.CatchClause) {
        if (isSilentCatchBody(node.body)) {
          context.report({ node, messageId: "silentCatch" });
        }
      },
    };
  },
});
