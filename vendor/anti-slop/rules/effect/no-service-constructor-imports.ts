import { defineRule } from "../../../oxlint-shim.ts";
import type { ESTree } from "../../../oxlint-shim.ts";

const CONCRETE_SUFFIX = /(?:ServiceImpl|ClientImpl|RepositoryImpl|LiveService)$/;

/** Disallow importing concrete `*ServiceImpl` / `*LiveService` constructors instead of Effect Context tags/Layers. */
export const noServiceConstructorImportsRule = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description:
        "Disallow importing concrete service constructor classes (`*ServiceImpl`, `*LiveService`); depend on Effect Context tags and Layers.",
    },
    messages: {
      serviceCtor:
        "Do not import concrete service implementations directly. Depend on the Effect Context.Tag interface and wire implementations via Layer.",
    },
  },
  createOnce(context) {
    return {
      ImportSpecifier(node: ESTree.ImportSpecifier) {
        if (node.importKind === "type") return;
        const imported = node.imported.type === "Identifier" ? node.imported.name : node.imported.value;
        if (CONCRETE_SUFFIX.test(imported)) {
          context.report({ node, messageId: "serviceCtor" });
        }
      },
    };
  },
});
