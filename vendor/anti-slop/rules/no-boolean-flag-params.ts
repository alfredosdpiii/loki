import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

type FnNode =
  | ESTree.FunctionDeclaration
  | ESTree.FunctionExpression
  | ESTree.ArrowFunctionExpression;

function isBooleanParam(param: ESTree.ParamPattern): boolean {
  const target = param.type === "AssignmentPattern" ? param.left : param;
  if (target.type === "Identifier" && target.typeAnnotation?.typeAnnotation.type === "TSBooleanKeyword") {
    return true;
  }
  return (
    param.type === "AssignmentPattern" &&
    param.right.type === "Literal" &&
    typeof param.right.value === "boolean"
  );
}

/** Disallow functions with 2 or more boolean flag parameters. */
export const noBooleanFlagParamsRule = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description:
        "Disallow functions with two or more boolean flag parameters; use a discriminated union or named options object.",
    },
    messages: {
      flags:
        "Functions with 2+ boolean flag parameters create unreadable call sites (e.g. `fn(x, true, false)`). Use a named options object or discriminated union.",
    },
  },
  createOnce(context) {
    const check = (node: FnNode) => {
      const boolCount = node.params.filter(isBooleanParam).length;
      if (boolCount >= 2) {
        context.report({ node, messageId: "flags" });
      }
    };
    return {
      FunctionDeclaration: check,
      FunctionExpression: check,
      ArrowFunctionExpression: check,
    };
  },
});
