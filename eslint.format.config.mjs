import tsParser from "@typescript-eslint/parser";

export default [{
  files: ["**/*.{js,mjs,cjs,jsx,ts,tsx,mts,cts}"],
  languageOptions: { parser: tsParser },
  linterOptions: { noInlineConfig: true },
  rules: {
    "no-trailing-spaces": "error",
    "no-tabs": ["error", { allowIndentationTabs: false }],
    "eol-last": ["error", "always"],
  },
}];
