import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

type FnNode =
  | ESTree.FunctionDeclaration
  | ESTree.FunctionExpression
  | ESTree.ArrowFunctionExpression;

function isTrivialPredicateExpr(expr: ESTree.Expression | null | undefined): boolean {
  if (!expr) return true;
  if (expr.type === "Literal" && typeof expr.value === "boolean") return true;
  if (expr.type === "Identifier") return true;
  if (
    expr.type === "CallExpression" &&
    expr.callee.type === "Identifier" &&
    expr.callee.name === "Boolean"
  ) {
    return true;
  }
  if (
    expr.type === "UnaryExpression" &&
    expr.operator === "!" &&
    expr.argument.type === "UnaryExpression" &&
    expr.argument.operator === "!"
  ) {
    return true;
  }
  if (
    expr.type === "BinaryExpression" &&
    (expr.operator === "!=" || expr.operator === "!==") &&
    ((expr.right.type === "Literal" && expr.right.value === null) ||
      (expr.right.type === "Identifier" && expr.right.name === "undefined"))
  ) {
    return true;
  }
  return false;
}

function hasTrivialBody(node: FnNode): boolean {
  if (node.body.type !== "BlockStatement") {
    return isTrivialPredicateExpr(node.body);
  }
  if (node.body.body.length !== 1) return false;
  const only = node.body.body[0];
  return only.type === "ReturnStatement" && isTrivialPredicateExpr(only.argument);
}

/** Disallow TypeScript type predicates (`x is T`) whose body performs no real structural check. */
export const noTypePredicateWithoutCheckRule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description:
        "Disallow type predicate functions (`x is T`) that only check truthiness (`Boolean(x)`, `!!x`, `x != null`) or return a boolean literal.",
    },
    messages: {
      weakPredicate:
        "Type predicate `x is T` performs only a trivial truthiness/null check and lies to the type checker. Verify the target shape or use a schema parser.",
    },
  },
  createOnce(context) {
    const check = (node: FnNode) => {
      if (node.returnType?.typeAnnotation.type !== "TSTypePredicate") return;
      if (hasTrivialBody(node)) {
        context.report({ node, messageId: "weakPredicate" });
      }
    };
    return {
      FunctionDeclaration: check,
      FunctionExpression: check,
      ArrowFunctionExpression: check,
    };
  },
});
