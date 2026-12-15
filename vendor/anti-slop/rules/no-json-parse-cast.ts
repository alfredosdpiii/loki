import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

type Assertion = ESTree.TSAsExpression | ESTree.TSTypeAssertion;

function unwrap(expr: ESTree.Expression): ESTree.Expression {
  let cur = expr;
  while (cur.type === "ParenthesizedExpression" || cur.type === "AwaitExpression") {
    cur = cur.type === "ParenthesizedExpression" ? cur.expression : cur.argument;
  }
  return cur;
}

function isUntrustedJsonCall(expr: ESTree.Expression): boolean {
  const inner = unwrap(expr);
  if (inner.type !== "CallExpression" || inner.callee.type !== "MemberExpression") return false;
  const { object, property, computed } = inner.callee;
  if (computed || property.type !== "Identifier") return false;
  if (property.name === "parse" && object.type === "Identifier" && object.name === "JSON") {
    return true;
  }
  return property.name === "json" && inner.arguments.length === 0;
}

function isSafeTarget(node: Assertion): boolean {
  const { typeAnnotation } = node;
  if (typeAnnotation.type === "TSUnknownKeyword") return true;
  return (
    typeAnnotation.type === "TSTypeReference" &&
    typeAnnotation.typeName.type === "Identifier" &&
    typeAnnotation.typeName.name === "const"
  );
}

/** Disallow casting JSON.parse() or res.json() directly to a domain type without runtime validation. */
export const noJsonParseCastRule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description:
        "Disallow casting JSON.parse() or .json() results directly with `as Type`; parse at the boundary with a schema.",
    },
    messages: {
      jsonCast:
        "Do not cast unvalidated JSON directly with `as Type`. Parse it with a schema (Zod, Valibot, Effect Schema) or narrow from `unknown`.",
    },
  },
  createOnce(context) {
    const check = (node: Assertion) => {
      if (isSafeTarget(node) || !isUntrustedJsonCall(node.expression)) return;
      context.report({ node, messageId: "jsonCast" });
    };
    return {
      TSAsExpression: check,
      TSTypeAssertion: check,
    };
  },
});
