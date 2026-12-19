/** Display only a bounded numeric framework diagnostic reference, never a raw exception. */
export function safeErrorReference(value: unknown): string | null {
  return typeof value === "string" && /^[0-9]{1,20}$/.test(value) ? value : null;
}
