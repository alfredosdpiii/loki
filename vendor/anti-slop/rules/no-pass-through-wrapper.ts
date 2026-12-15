import { defineRule } from "../../oxlint-shim.ts";
import type { ESTree } from "../../oxlint-shim.ts";

type FnNode =
  | ESTree.FunctionDeclaration
  | ESTree.FunctionExpression
  | ESTree.ArrowFunctionExpression;

function paramNames(params: ESTree.ParamPattern[]): string[] | null {
  const names: string[] = [];
  for (const param of params) {
    if (param.type !== "Identifier") return null;
    names.push(param.name);
  }
  return names;
}

function forwardedCall(node: FnNode): ESTree.CallExpression | null {
  if (node.body.type === "CallExpression") return node.body;
  if (node.body.type !== "BlockStatement" || node.body.body.length !== 1) return null;
  const only = node.body.body[0];
  if (only.type === "ReturnStatement" && only.argument?.type === "CallExpression") {
    return only.argument;
  }
  return null;
}

function forwardsIdentically(params: string[], call: ESTree.CallExpression): boolean {
  if (params.length === 0 || call.arguments.length !== params.length) return false;
  return call.arguments.every(
    (arg, i) => arg.type === "Identifier" && arg.name === params[i],
  );
}

/** Disallow 1-line pass-through wrapper functions that forward identical arguments to another call. */
export const noPassThroughWrapperRule = defineRule({
  meta: {
    type: "suggestion",
    docs: {
      description:
        "Disallow trivial pass-through wrapper functions that only forward their exact parameters to another call.",
    },
    messages: {
      wrapper:
        "This function is a trivial pass-through wrapper that adds indirection without transforming inputs or outputs. Call the target directly.",
    },
  },
  createOnce(context) {
    const check = (node: FnNode) => {
      if (node.async || node.generator) return;
      const names = paramNames(node.params);
      if (!names) return;
      const call = forwardedCall(node);
      if (!call || !forwardsIdentically(names, call)) return;
      context.report({ node, messageId: "wrapper" });
    };
    return {
      FunctionDeclaration: check,
      FunctionExpression: check,
      ArrowFunctionExpression: check,
    };
  },
});
