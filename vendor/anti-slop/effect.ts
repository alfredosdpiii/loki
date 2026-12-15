import { eslintCompatPlugin } from "../oxlint-shim.ts";

import { noManualEffectErrorTagRule } from "./rules/effect/no-manual-effect-error-tag.ts";
import { noManualTagComparisonRule } from "./rules/effect/no-manual-tag-comparison.ts";
import { noManualTaggedConstructionRule } from "./rules/effect/no-manual-tagged-construction.ts";
import { noServiceConstructorImportsRule } from "./rules/effect/no-service-constructor-imports.ts";
import { preferEffectMatchRule } from "./rules/effect/prefer-effect-match.ts";

/** Effect-TS Oxlint rules rejecting manual tag boilerplate and concrete service coupling. */
const antiSlopEffectPlugin = eslintCompatPlugin({
	meta: { name: "anti-slop-effect" },
	rules: {
		"no-manual-effect-error-tag": noManualEffectErrorTagRule,
		"no-manual-tag-comparison": noManualTagComparisonRule,
		"no-manual-tagged-construction": noManualTaggedConstructionRule,
		"no-service-constructor-imports": noServiceConstructorImportsRule,
		"prefer-effect-match": preferEffectMatchRule,
	},
});

export default antiSlopEffectPlugin;
