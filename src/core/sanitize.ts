/**
 * One sanitizer for the whole tool (loopholes E and J). Strips control
 * characters — including ESC, so ANSI escape sequences in file names or
 * code snippets render as inert text — and caps the length.
 */
export function sanitize(value: string, maxLen = 300): string {
  // eslint-disable-next-line no-control-regex
  const stripped = value.replace(/[\x00-\x1F\x7F]/g, "");
  return stripped.length > maxLen ? stripped.slice(0, maxLen) : stripped;
}
