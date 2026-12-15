import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

/** Disallow dynamic `delete obj[key]` mutations on objects. */
export const noDynamicDeleteRule = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description:
        "Disallow `delete obj[key]` computed property deletion; use a `Map` or immutable object destructuring instead.",
    },
    messages: {
      dynamicDelete:
        "Avoid `delete obj[key]`, which mutates object shapes and deoptimizes hidden classes. Use a `Map` or object rest destructuring.",
    },
  },
  createOnce(context) {
    return {
      UnaryExpression(node: ESTree.UnaryExpression) {
        if (
          node.operator === "delete" &&
          node.argument.type === "MemberExpression" &&
          node.argument.computed
        ) {
          context.report({ node, messageId: "dynamicDelete" });
        }
      },
    };
  },
});
