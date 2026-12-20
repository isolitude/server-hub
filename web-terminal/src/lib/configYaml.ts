export interface WebTerminalConfig {
  hubOrigin?: string;
}

/**
 * Minimal zero-dependency YAML parser for web-terminal's read-only /config.yaml.
 * Supports top-level `hub_origin` (preferred) or `hubOrigin` scalar values.
 */
export function parseConfigYAML(raw: string): WebTerminalConfig {
  const cfg: WebTerminalConfig = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = trimmed.slice(0, colonIdx).trim();
    let value = trimmed.slice(colonIdx + 1).trim();

    // Strip inline comments when value is unquoted.
    if (!value.startsWith('"') && !value.startsWith("'")) {
      const hashIdx = value.indexOf(' #');
      if (hashIdx >= 0) {
        value = value.slice(0, hashIdx).trim();
      }
    }
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1).trim();
    }

    if (key === 'hub_origin' || key === 'hubOrigin') {
      cfg.hubOrigin = value;
    }
  }
  return cfg;
}
