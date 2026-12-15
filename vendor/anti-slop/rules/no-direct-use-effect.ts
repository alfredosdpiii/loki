import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

function isDirectUseEffectCall(node: ESTree.CallExpression): boolean {
  const { callee } = node;
  if (callee.type === "Identifier" && callee.name === "useEffect") return true;
  return (
    callee.type === "MemberExpression" &&
    !callee.computed &&
    callee.object.type === "Identifier" &&
    callee.object.name === "React" &&
    callee.property.type === "Identifier" &&
    callee.property.name === "useEffect"
  );
}

function isInsideUseMountEffect(node: ESTree.Node): boolean {
  let cur: ESTree.Node | null | undefined = node.parent;
  while (cur) {
    if (cur.type === "FunctionDeclaration" && cur.id?.name === "useMountEffect") return true;
    if (
      cur.type === "VariableDeclarator" &&
      cur.id.type === "Identifier" &&
      cur.id.name === "useMountEffect"
    ) {
      return true;
    }
    cur = cur.parent;
  }
  return false;
}

/** Disallow direct `useEffect(...)` calls outside a dedicated `useMountEffect` wrapper. */
export const noDirectUseEffectRule = defineRule({
  meta: {
    type: "problem",
    docs: {
      description:
        "Disallow direct React `useEffect` calls; derive state during render, use query libraries or event handlers, reset with `key`, or wrap mount-only sync in `useMountEffect`.",
    },
    messages: {
      noUseEffect:
        "Avoid direct `useEffect`. Derive state during render, fetch with a query library, act in event handlers, reset with `key`, or wrap mount-only external sync in `useMountEffect`.",
    },
  },
  createOnce(context) {
    return {
      CallExpression(node: ESTree.CallExpression) {
        if (!isDirectUseEffectCall(node) || isInsideUseMountEffect(node)) return;
        context.report({ node, messageId: "noUseEffect" });
      },
    };
  },
});
