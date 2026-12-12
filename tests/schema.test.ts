import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = process.cwd();

function readJson<T>(relPath: string): T {
  return JSON.parse(readFileSync(join(ROOT, relPath), 'utf-8')) as T;
}

function collectFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (entry === 'node_modules' || entry === 'dist' || entry === '.git') continue;
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...collectFiles(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

describe('.actor schemas & repo hygiene', () => {
  it('validates actor.json, pay_per_event.json, and input_schema.json', () => {
    const actorJson = readJson<{
      actorSpecification: number;
      name: string;
      title: string;
      usesStandbyMode: boolean;
      webServerMcpPath: string;
      minMemoryMbytes: number;
      maxMemoryMbytes: number;
    }>('.actor/actor.json');

    expect(actorJson.actorSpecification).toBe(1);
    expect(actorJson.name).toBe('domain-email-enricher');
    expect(actorJson.title.length).toBeLessThanOrEqual(63);
    expect(actorJson.usesStandbyMode).toBe(true);
    expect(actorJson.webServerMcpPath).toBe('/mcp');
    expect(actorJson.minMemoryMbytes).toBe(128);
    expect(actorJson.maxMemoryMbytes).toBe(512);

    const ppe = readJson<Record<string, { eventPriceUsd: number }>>('.actor/pay_per_event.json');
    expect(ppe['actor-start'].eventPriceUsd).toBe(0.002);
    expect(ppe['domain-enriched'].eventPriceUsd).toBe(0.008);
    expect(ppe['email-checked'].eventPriceUsd).toBe(0.005);

    const inputRaw = readFileSync(join(ROOT, '.actor/input_schema.json'), 'utf-8');
    expect(inputRaw).not.toContain('helloWorld');
  });

  it('has English-only README.md >= 600 words and zero Chinese characters in repo', () => {
    const readme = readFileSync(join(ROOT, 'README.md'), 'utf-8');
    const words = readme.trim().split(/\s+/).filter(Boolean);
    expect(words.length).toBeGreaterThanOrEqual(600);
    expect(readme).toContain('actor-start');
    expect(readme).toContain('domain-enriched');
    expect(readme).toContain('email-checked');
    expect(readme).toContain('/mcp');

    const cjkRegex = /[\u4e00-\u9fff]/;
    for (const file of collectFiles(ROOT)) {
      const content = readFileSync(file, 'utf-8');
      expect(cjkRegex.test(content), `Unexpected CJK char in ${file}`).toBe(false);
    }
  });
});
