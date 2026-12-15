import { defineRule, eslintCompatPlugin } from "../oxlint-shim.ts";
import type { ESTree } from "../oxlint-shim.ts";

type EffectFn = ESTree.ArrowFunctionExpression | ESTree.FunctionExpression;

function getUseEffectCallback(node: ESTree.CallExpression): EffectFn | null {
  const { callee } = node;
  const isEffect =
    (callee.type === "Identifier" && callee.name === "useEffect") ||
    (callee.type === "MemberExpression" &&
      !callee.computed &&
      callee.object.type === "Identifier" &&
      callee.object.name === "React" &&
      callee.property.type === "Identifier" &&
      callee.property.name === "useEffect");
  if (!isEffect) return null;
  const cb = node.arguments[0];
  if (cb && (cb.type === "ArrowFunctionExpression" || cb.type === "FunctionExpression")) {
    return cb;
  }
  return null;
}

function isSetterCall(stmt: ESTree.Statement): ESTree.CallExpression | null {
  if (stmt.type !== "ExpressionStatement" || stmt.expression.type !== "CallExpression") return null;
  const { callee } = stmt.expression;
  if (callee.type === "Identifier" && /^set[A-Z]/.test(callee.name)) return stmt.expression;
  return null;
}

function isResetLiteral(arg: ESTree.Expression | ESTree.SpreadElement | undefined): boolean {
  if (!arg || arg.type === "SpreadElement") return false;
  if (arg.type === "Literal") return arg.value === null || arg.value === "" || arg.value === false || arg.value === 0;
  if (arg.type === "ArrayExpression" && arg.elements.length === 0) return true;
  if (arg.type === "ObjectExpression" && arg.properties.length === 0) return true;
  return arg.type === "Identifier" && arg.name === "undefined";
}

function hasEmptyDeps(node: ESTree.CallExpression): boolean {
  const deps = node.arguments[1];
  return deps?.type === "ArrayExpression" && deps.elements.length === 0;
}

const noEmptyEffectRule = defineRule({
  meta: {
    type: "suggestion",
    docs: { description: "Disallow empty useEffect callbacks." },
    messages: { empty: "Remove this empty `useEffect`." },
  },
  createOnce(context) {
    return {
      CallExpression(node: ESTree.CallExpression) {
        const cb = getUseEffectCallback(node);
        if (cb?.body.type === "BlockStatement" && cb.body.body.length === 0) {
          context.report({ node, messageId: "empty" });
        }
      },
    };
  },
});

const noDerivedStateRule = defineRule({
  meta: {
    type: "problem",
    docs: { description: "Disallow syncing derived state inside useEffect." },
    messages: {
      derived:
        "Do not sync derived state in `useEffect`. Compute the value directly during render instead.",
    },
  },
  createOnce(context) {
    return {
      CallExpression(node: ESTree.CallExpression) {
        const cb = getUseEffectCallback(node);
        if (!cb || cb.body.type !== "BlockStatement" || cb.body.body.length !== 1 || hasEmptyDeps(node)) return;
        const call = isSetterCall(cb.body.body[0]);
        if (call && !isResetLiteral(call.arguments[0])) {
          context.report({ node, messageId: "derived" });
        }
      },
    };
  },
});

const noInitializeStateRule = defineRule({
  meta: {
    type: "problem",
    docs: { description: "Disallow initializing state in a mount-only useEffect." },
    messages: {
      init: "Pass the initial value directly to `useState(initialValue)` instead of setting it in `useEffect(..., [])`.",
    },
  },
  createOnce(context) {
    return {
      CallExpression(node: ESTree.CallExpression) {
        const cb = getUseEffectCallback(node);
        if (!cb || cb.body.type !== "BlockStatement" || cb.body.body.length !== 1 || !hasEmptyDeps(node)) return;
        if (isSetterCall(cb.body.body[0])) {
          context.report({ node, messageId: "init" });
        }
      },
    };
  },
});

const noResetAllStateOnPropChangeRule = defineRule({
  meta: {
    type: "problem",
    docs: { description: "Disallow resetting state in useEffect when props change; use a React `key`." },
    messages: {
      reset:
        "Do not reset state inside `useEffect` on prop changes. Pass a `key={id}` prop to the component to reset cleanly.",
    },
  },
  createOnce(context) {
    return {
      CallExpression(node: ESTree.CallExpression) {
        const cb = getUseEffectCallback(node);
        if (!cb || cb.body.type !== "BlockStatement" || cb.body.body.length === 0 || hasEmptyDeps(node)) return;
        const allResets = cb.body.body.every((stmt) => {
          const call = isSetterCall(stmt);
          return call !== null && isResetLiteral(call.arguments[0]);
        });
        if (allResets) {
          context.report({ node, messageId: "reset" });
        }
      },
    };
  },
});

const noChainStateUpdatesRule = defineRule({
  meta: {
    type: "problem",
    docs: { description: "Disallow chaining multiple state setters inside a single useEffect." },
    messages: {
      chain:
        "Avoid chaining multiple state updates inside `useEffect`. Compute derived values during render or update state in the event handler.",
    },
  },
  createOnce(context) {
    return {
      CallExpression(node: ESTree.CallExpression) {
        const cb = getUseEffectCallback(node);
        if (!cb || cb.body.type !== "BlockStatement") return;
        const setters = cb.body.body.filter((s) => isSetterCall(s) !== null).length;
        if (setters >= 2 && setters === cb.body.body.length) {
          context.report({ node, messageId: "chain" });
        }
      },
    };
  },
});

const noEventHandlerRule = defineRule({
  meta: {
    type: "problem",
    docs: { description: "Disallow using useEffect with a flag guard as an event handler relay." },
    messages: {
      handler:
        "Avoid using `useEffect` with an `if (flag)` guard as an event relay. Execute the side effect directly inside the event handler.",
    },
  },
  createOnce(context) {
    return {
      CallExpression(node: ESTree.CallExpression) {
        const cb = getUseEffectCallback(node);
        if (!cb || cb.body.type !== "BlockStatement" || cb.body.body.length !== 1 || hasEmptyDeps(node)) return;
        const only = cb.body.body[0];
        if (only.type === "IfStatement" && only.test.type === "Identifier" && !only.alternate) {
          context.report({ node, messageId: "handler" });
        }
      },
    };
  },
});

/** Oxlint plugin modeled on eslint-plugin-react-you-might-not-need-an-effect. */
const reactYouMightNotNeedAnEffectPlugin = eslintCompatPlugin({
  meta: { name: "react-you-might-not-need-an-effect" },
  rules: {
    "no-empty-effect": noEmptyEffectRule,
    "no-derived-state": noDerivedStateRule,
    "no-initialize-state": noInitializeStateRule,
    "no-reset-all-state-on-prop-change": noResetAllStateOnPropChangeRule,
    "no-chain-state-updates": noChainStateUpdatesRule,
    "no-event-handler": noEventHandlerRule,
  },
});

export default reactYouMightNotNeedAnEffectPlugin;
