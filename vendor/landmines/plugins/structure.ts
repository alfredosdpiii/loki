import { definePlugin } from "../../oxlint-shim.ts";

import { colocatedTests } from "../rules/colocated-tests.ts";
import { packageExports } from "../rules/package-exports.ts";
import { testFileNames } from "../rules/test-file-names.ts";

const plugin = definePlugin({
  meta: { name: "landmines-structure" },
  rules: {
    "colocated-tests": colocatedTests,
    "package-exports": packageExports,
    "test-file-names": testFileNames,
  },
});

// oxlint-disable-next-line import/no-default-export
export default plugin;
