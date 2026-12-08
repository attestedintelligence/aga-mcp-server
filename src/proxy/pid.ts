/**
 * Read a pid file strictly (PF-17 d). parseInt accepted "-1", "0" and "12abc"; process.kill(-1)
 * signals every process the user may signal, and process.kill(0) the whole process group. Only a
 * positive decimal integer, with optional surrounding whitespace, is a pid.
 */
export function parsePidFile(text: string): number | null {
  const m = /^\s*([1-9][0-9]{0,9})\s*$/.exec(text);
  if (!m) return null;
  const pid = Number(m[1]);
  return Number.isSafeInteger(pid) && pid <= 0x7fffffff ? pid : null;
}
