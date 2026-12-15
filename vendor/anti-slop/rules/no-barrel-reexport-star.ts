import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

/** Disallow wildcard barrel re-exports (`export * from "..."`). */
export const noBarrelReexportStarRule = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description:
        "Disallow `export * from` wildcard re-exports that obscure symbol origins, hurt tree-shaking, and encourage circular imports.",
    },
    messages: {
      starExport:
        "Avoid `export * from` wildcard re-exports. Re-export explicit named symbols or import from the source module directly.",
    },
  },
  createOnce(context) {
    return {
      ExportAllDeclaration(node: ESTree.ExportAllDeclaration) {
        if (!node.exported) {
          context.report({ node, messageId: "starExport" });
        }
      },
    };
  },
});
