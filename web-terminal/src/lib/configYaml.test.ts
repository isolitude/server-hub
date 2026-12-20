import { describe, expect, it } from 'vitest';
import { parseConfigYAML } from './configYaml';

describe('parseConfigYAML', () => {
  it('parses double-quoted hub_origin with comments', () => {
    const yaml = `
# web-terminal config
hub_origin: "https://monitor.example.com"
`;
    expect(parseConfigYAML(yaml)).toEqual({ hubOrigin: 'https://monitor.example.com' });
  });

  it('parses single-quoted and unquoted values with inline comments', () => {
    expect(parseConfigYAML("hub_origin: 'https://m.example.com'\n")).toEqual({
      hubOrigin: 'https://m.example.com',
    });
    expect(parseConfigYAML('hub_origin: https://m.example.com # locked origin\n')).toEqual({
      hubOrigin: 'https://m.example.com',
    });
  });

  it('supports empty values and legacy hubOrigin key', () => {
    expect(parseConfigYAML('hub_origin: ""\n')).toEqual({ hubOrigin: '' });
    expect(parseConfigYAML('hubOrigin: "https://legacy.example.com"\n')).toEqual({
      hubOrigin: 'https://legacy.example.com',
    });
  });
});
