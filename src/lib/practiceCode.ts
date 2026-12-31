export const CODE_PRESETS = [
  { name: "Runtime", language: "dockerfile", fileName: "Dockerfile", code: "FROM node:24-slim\nWORKDIR /app\nCOPY . .\nUSER node\nCMD [\"node\", \"server.js\"]" },
  { name: "Checkout", language: "typescript", fileName: "checkout.ts", code: "export function total(cents: number, discount: number) {\n  return Math.max(0, cents - discount);\n}" },
  { name: "Search", language: "typescript", fileName: "search.ts", code: "export function search(items: string[], query: string) {\n  return items.filter(item => item.includes(query.trim()));\n}" },
  { name: "Receipt", language: "typescript", fileName: "receipt.ts", code: "export function receipt(order: string) {\n  return 'Order ' + order.trim();\n}" },
];

export const BATCH_PRESET_FILES = CODE_PRESETS.slice(1).map(({ fileName, language, code }) =>
  ({ path: "src/" + fileName, language, content: code }));

export function isPracticeCode(content: string) {
  const normalized = content.trim().replaceAll("\r\n", "\n");
  return CODE_PRESETS.some(preset => preset.code === normalized);
}
