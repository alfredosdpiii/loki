import { defineRule } from "../../../oxlint-shim.ts";
import type { ESTree } from "../../../oxlint-shim.ts";

/** Prefer Effect `Match.value` / `Match.tagsExhaustive` over `switch (x._tag)`. */
export const preferEffectMatchRule = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description:
        "Disallow `switch (x._tag)` statements; use Effect `Match.value(...).pipe(Match.tagsExhaustive(...))`.",
    },
    messages: {
      preferMatch:
        "Avoid `switch (x._tag)`. Use `Match.value(x).pipe(Match.tagsExhaustive(...))` for exhaustive, expression-oriented matching.",
    },
  },
  createOnce(context) {
    return {
      SwitchStatement(node: ESTree.SwitchStatement) {
        const disc = node.discriminant;
        if (
          disc.type === "MemberExpression" &&
          !disc.computed &&
          disc.property.type === "Identifier" &&
          disc.property.name === "_tag"
        ) {
          context.report({ node, messageId: "preferMatch" });
        }
      },
    };
  },
});
