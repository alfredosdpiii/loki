import { defineRule } from "../../../oxlint-shim.ts";
import type { ESTree } from "../../../oxlint-shim.ts";

function isTagProp(member: ESTree.ClassElement): boolean {
  return (
    member.type === "PropertyDefinition" &&
    !member.computed &&
    member.key.type === "Identifier" &&
    member.key.name === "_tag"
  );
}

/** Disallow hand-rolling `readonly _tag = "..."` on Error classes instead of Data.TaggedError / Schema.TaggedError. */
export const noManualEffectErrorTagRule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description:
        "Disallow manual `_tag` properties on classes extending Error; use Data.TaggedError or Schema.TaggedError.",
    },
    messages: {
      manualErrorTag:
        "Do not hand-roll `_tag` on Error subclasses. Extend `Data.TaggedError(...)` or `Schema.TaggedError(...)` instead.",
    },
  },
  createOnce(context) {
    return {
      ClassDeclaration(node: ESTree.ClassDeclaration) {
        if (node.superClass?.type !== "Identifier" || node.superClass.name !== "Error") return;
        for (const member of node.body.body) {
          if (isTagProp(member)) {
            context.report({ node: member, messageId: "manualErrorTag" });
          }
        }
      },
    };
  },
});
