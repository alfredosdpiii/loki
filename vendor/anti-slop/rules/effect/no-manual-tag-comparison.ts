import { defineRule } from "../../../oxlint-shim.ts";
import type { ESTree } from "../../../oxlint-shim.ts";

function isTagAccess(node: ESTree.Expression | ESTree.PrivateIdentifier): boolean {
  return (
    node.type === "MemberExpression" &&
    !node.computed &&
    node.property.type === "Identifier" &&
    node.property.name === "_tag"
  );
}

/** Disallow manual `x._tag === "..."` comparisons in Effect codebases. */
export const noManualTagComparisonRule = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description:
        "Disallow manual `._tag ===` / `._tag !==` comparisons; use Effect.catchTag, Match.tag, or Schema.is.",
    },
    messages: {
      manualTagCmp:
        "Avoid manual `._tag` comparisons. Use `Effect.catchTag`, `Match.tag`, or `Match.value` for exhaustive tag discrimination.",
    },
  },
  createOnce(context) {
    return {
      BinaryExpression(node: ESTree.BinaryExpression) {
        if (
          (node.operator === "===" || node.operator === "!==" || node.operator === "==" || node.operator === "!=") &&
          (isTagAccess(node.left) || isTagAccess(node.right))
        ) {
          context.report({ node, messageId: "manualTagCmp" });
        }
      },
    };
  },
});
