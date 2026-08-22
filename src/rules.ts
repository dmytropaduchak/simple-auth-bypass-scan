export type Severity = "high" | "medium" | "low";
export type Finding = {
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  file: string;
  line?: number;
};

export function parseDiffHunks(diff: string): Array<{ file: string; line: number; text: string }> {
  const out: Array<{ file: string; line: number; text: string }> = [];
  let file = "unknown";
  let newLine = 0;
  for (const raw of diff.split(/\r?\n/)) {
    if (raw.startsWith("+++ b/")) {
      file = raw.slice(6).trim() || "unknown";
      continue;
    }
    if (raw.startsWith("@@")) {
      const m = raw.match(/\+(\d+)/);
      newLine = m ? Number(m[1]) : 0;
      continue;
    }
    if (raw.startsWith("+") && !raw.startsWith("+++")) {
      out.push({ file, line: newLine, text: raw.slice(1) });
      newLine += 1;
      continue;
    }
    if (raw.startsWith("-") && !raw.startsWith("---")) continue;
    if (!raw.startsWith("\\") && !raw.startsWith("diff ") && !raw.startsWith("index ")) newLine += 1;
  }
  return out;
}

export function changedFiles(diff: string): string[] {
  const files = new Set<string>();
  for (const line of diff.split(/\r?\n/)) {
    if (!line.startsWith("+++ b/")) continue;
    const file = line.slice(6).trim();
    if (file && file !== "/dev/null") files.add(file);
  }
  return [...files];
}


const RULES: Array<[RegExp, string]> = [
  [/\bAUTH_DISABLED\b/, "auth-disabled"],
  [/\bSKIP_AUTH\b/i, "skip-auth"],
  [/\bskipAuth\b/, "skip-auth"],
  [/\bdangerouslyAllow\w*\b/, "dangerously-allow"],
  [/\ballowUnauthorized\b/i, "allow-unauthorized"],
  [/\bdisableAuth\b/i, "disable-auth"],
  [/\bnoAuth\s*:\s*true\b/i, "no-auth-true"],
  [/\binsecureSkipVerify\s*:\s*true\b/i, "insecure-skip-verify"],
];

export function scan(diff: string): Finding[] {
  const findings: Finding[] = [];
  for (const row of parseDiffHunks(diff)) {
    if (/\.(md|lock|svg)$/i.test(row.file)) continue;
    for (const [re, ruleId] of RULES) {
      if (!re.test(row.text)) continue;
      findings.push({
        ruleId,
        severity: "high",
        title: `Auth bypass pattern: ${ruleId}`,
        detail: row.text.trim().slice(0, 120),
        file: row.file,
        line: row.line,
      });
    }
  }
  return findings;
}
