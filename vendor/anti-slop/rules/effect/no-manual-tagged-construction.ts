import { defineRule } from "../../../oxlint-shim.ts";
import type { ESTree } from "../../../oxlint-shim.ts";

/** Disallow hand-constructed `{ _tag: "Foo", ... }` object literals. */
export const noManualTaggedConstructionRule = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description:
        "Disallow object literals with a string `_tag` property; construct tagged values via Data.TaggedClass, Data.tagged, or Schema.TaggedStruct.",
    },
    messages: {
      manualTagged:
        "Avoid constructing `{ _tag: ... }` object literals by hand. Use `Data.TaggedClass`, `Data.tagged`, or `Schema.TaggedStruct`.",
    },
  },
  createOnce(context) {
    return {
      ObjectExpression(node: ESTree.ObjectExpression) {
        for (const prop of node.properties) {
          if (
            prop.type === "Property" &&
            !prop.computed &&
            prop.key.type === "Identifier" &&
            prop.key.name === "_tag" &&
            prop.value.type === "Literal" &&
            typeof prop.value.value === "string"
          ) {
            context.report({ node: prop, messageId: "manualTagged" });
          }
        }
      },
    };
  },
});
