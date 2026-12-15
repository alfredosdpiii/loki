import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

function isAllowedReturnType(annotation: ESTree.TSType): boolean {
  if (
    annotation.type === "TSTypePredicate" ||
    annotation.type === "TSNeverKeyword" ||
    annotation.type === "TSUnknownKeyword"
  ) {
    return true;
  }
  if (
    annotation.type === "TSTypeReference" &&
    annotation.typeName.type === "Identifier" &&
    (annotation.typeName.name === "Promise" || annotation.typeName.name === "PromiseLike") &&
    annotation.typeArguments?.params.length === 1 &&
    annotation.typeArguments.params[0]?.type === "TSUnknownKeyword"
  ) {
    return true;
  }
  return false;
}

export const noExplicitReturnTypes = defineRule({
  meta: {
    type: "suggestion",
    schema: [],
    docs: {
      description: "Infer return types on function implementations.",
    },
    messages: {
      noExplicitReturnType:
        "Remove the explicit return type and let it be inferred; pin a contract with a typed variable or `satisfies` at the return site instead.",
    },
  },
  create(context) {
    function check(node: ESTree.Function | ESTree.ArrowFunctionExpression) {
      if (
        node.body !== null &&
        node.returnType !== undefined &&
        node.returnType !== null &&
        !isAllowedReturnType(node.returnType.typeAnnotation)
      ) {
        context.report({
          node: node.returnType,
          messageId: "noExplicitReturnType",
        });
      }
    }

    return {
      FunctionDeclaration: check,
      FunctionExpression: check,
      ArrowFunctionExpression: check,
    };
  },
});
